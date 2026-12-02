// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	portalsv1 "github.com/gke-labs/service-portals/pkg/portals/v1"
	"github.com/gke-labs/service-portals/pkg/scoped"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const defaultPushTimeout = time.Minute

// ErrTimeout indicates a push timed out before being accepted by the node.
var ErrTimeout = fmt.Errorf("timed out waiting for node acceptance: %w", context.DeadlineExceeded)

// ErrPodNotScheduled indicates the pod is not scheduled to any node.
var ErrPodNotScheduled = errors.New("pod not scheduled to any node")

// ErrNodeDisconnected indicates the pod's node stream is not connected.
var ErrNodeDisconnected = errors.New("node stream not connected")

// PodLookup returns the node running the specified pod UID.
type PodLookup interface {
	NodeForPod(ctx context.Context, podUID string) (string, error)
}

// IdentityFunc resolves the authenticated node and credential expiry for a stream.
type IdentityFunc func(ctx context.Context) (node string, expiry time.Time, err error)

// ServerConfig configures the Server.
type ServerConfig struct {
	Lookup      PodLookup
	Identity    IdentityFunc
	PushTimeout time.Duration
}

type pendingPush struct {
	push       *portalsv1.ControllerPush
	podUID     string
	sentStream *nodeStream
	sentNode   string
	dropped    bool
	timer      *time.Timer
	answerCh   chan *portalsv1.PushAnswer
}

type pendingGet struct {
	stream   *nodeStream
	answerCh chan *portalsv1.GetAnswer
}

type nodeStream struct {
	node   string
	sendCh chan *pendingPush
	getCh  chan *portalsv1.ControllerGet
	done   chan struct{}
	pods   map[string]bool
}

// Server serves NodeStreamService and routes pushes to pods' nodes.
type Server struct {
	portalsv1.UnimplementedNodeStreamServiceServer
	lookup      PodLookup
	identity    IdentityFunc
	pushTimeout time.Duration

	mu      sync.Mutex
	nodes   map[string]*nodeStream
	pending map[string][]*pendingPush
	byID    map[string]*pendingPush
	gets    map[string]*pendingGet
	nextID  uint64
}

// NewServer creates a new Server.
func NewServer(cfg ServerConfig) *Server {
	timeout := cfg.PushTimeout
	if timeout <= 0 {
		timeout = defaultPushTimeout
	}
	return &Server{
		lookup:      cfg.Lookup,
		identity:    cfg.Identity,
		pushTimeout: timeout,
		nodes:       make(map[string]*nodeStream),
		pending:     make(map[string][]*pendingPush),
		byID:        make(map[string]*pendingPush),
		gets:        make(map[string]*pendingGet),
	}
}

func (s *Server) Stream(stream portalsv1.NodeStreamService_StreamServer) error {
	node, expiry, err := s.identity(stream.Context())
	if err != nil {
		return err
	}
	if node == "" {
		return status.Error(codes.Unauthenticated, "missing node identity")
	}

	ctx := stream.Context()
	if !expiry.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, expiry)
		defer cancel()
	}

	ns := &nodeStream{node: node, sendCh: make(chan *pendingPush, 64), getCh: make(chan *portalsv1.ControllerGet, 64), done: make(chan struct{}), pods: make(map[string]bool)}
	s.mu.Lock()
	if old, ok := s.nodes[node]; ok {
		s.resetStreamLocked(old)
	}
	s.nodes[node] = ns
	s.mu.Unlock()
	log := scoped.Log(ctx)
	log.Info("controller: node stream connected", "node", node)

	defer func() {
		s.mu.Lock()
		if s.nodes[node] == ns {
			delete(s.nodes, node)
			s.resetStreamLocked(ns)
		}
		s.mu.Unlock()
		log.Info("controller: node stream disconnected", "node", node)
	}()

	s.drainPending(ns, "")

	errCh := make(chan error, 1)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				errCh <- err
				return
			}
			s.handleMessage(ctx, ns, msg)
		}
	}()

	for {
		select {
		case <-ns.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errCh:
			return err
		case g := <-ns.getCh:
			if err := stream.Send(&portalsv1.ControllerMessage{Payload: &portalsv1.ControllerMessage_Get{Get: g}}); err != nil {
				return err
			}
		case p := <-ns.sendCh:
			s.mu.Lock()
			dropped, push := p.dropped || p.sentStream != ns, p.push
			s.mu.Unlock()
			if !dropped && push != nil {
				if err := stream.Send(&portalsv1.ControllerMessage{Payload: &portalsv1.ControllerMessage_Push{Push: push}}); err != nil {
					return err
				}
			}
			s.deliverPod(p.podUID)
			s.drainPending(ns, p.podUID)
		}
	}
}

func (s *Server) drainPending(ns *nodeStream, skipUID string) {
	if len(ns.sendCh) == cap(ns.sendCh) {
		return
	}
	s.mu.Lock()
	var uids []string
	for uid, pushes := range s.pending {
		if uid != skipUID && slices.ContainsFunc(pushes, func(p *pendingPush) bool { return p.sentStream == nil && !p.dropped }) {
			uids = append(uids, uid)
		}
	}
	s.mu.Unlock()
	for _, uid := range uids {
		if len(ns.sendCh) == cap(ns.sendCh) {
			return
		}
		s.deliverPod(uid)
	}
}

func (s *Server) resetStreamLocked(ns *nodeStream) {
	close(ns.done)
	for _, pushes := range s.pending {
		for _, p := range pushes {
			if p.sentStream == ns {
				p.sentStream = nil
			}
		}
	}
	for id, pg := range s.gets {
		if pg.stream == ns {
			delete(s.gets, id)
			close(pg.answerCh)
		}
	}
}

func (s *Server) handleMessage(ctx context.Context, ns *nodeStream, msg *portalsv1.NodeMessage) {
	var uids []string
	s.mu.Lock()
	switch p := msg.GetPayload().(type) {
	case *portalsv1.NodeMessage_Declaration:
		if s.nodes[ns.node] == ns {
			ns.pods = make(map[string]bool, len(p.Declaration.GetPodUids()))
			for _, uid := range p.Declaration.GetPodUids() {
				ns.pods[uid] = true
				if len(s.pending[uid]) > 0 {
					uids = append(uids, uid)
				}
			}
		}
	case *portalsv1.NodeMessage_Update:
		if s.nodes[ns.node] == ns {
			for _, uid := range p.Update.GetAddedPodUids() {
				ns.pods[uid] = true
				if len(s.pending[uid]) > 0 {
					uids = append(uids, uid)
				}
			}
			for _, uid := range p.Update.GetRemovedPodUids() {
				delete(ns.pods, uid)
			}
		}
	case *portalsv1.NodeMessage_Answer:
		ans := p.Answer
		cur := s.byID[ans.GetPushId()]
		if cur != nil && cur.sentStream == ns && s.nodes[ns.node] == ns && ans.GetPodUid() == cur.podUID {
			s.dropPendingLocked(cur)
			select {
			case cur.answerCh <- ans:
			default:
			}
			scoped.Log(ctx).Info("controller: push outcome", "node", ns.node, "podUID", ans.GetPodUid(), "pushID", ans.GetPushId(), "status", ans.GetStatus().String())
		}
	case *portalsv1.NodeMessage_GetAnswer_:
		ans := p.GetAnswer_
		if pg := s.gets[ans.GetRequestId()]; pg != nil && pg.stream == ns && s.nodes[ns.node] == ns {
			delete(s.gets, ans.GetRequestId())
			pg.answerCh <- ans
		}
	}
	s.mu.Unlock()
	for _, uid := range uids {
		s.deliverPod(uid)
	}
}

// Get queries the pod's node agent for its current binding state.
func (s *Server) Get(ctx context.Context, podUID string) (*portalsv1.GetResponse, error) {
	node, err := s.lookup.NodeForPod(ctx, podUID)
	if err != nil {
		return nil, err
	}
	if node == "" {
		return nil, ErrPodNotScheduled
	}

	reqID := fmt.Sprintf("get-%d", atomic.AddUint64(&s.nextID, 1))
	s.mu.Lock()
	ns, ok := s.nodes[node]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNodeDisconnected
	}
	pg := &pendingGet{stream: ns, answerCh: make(chan *portalsv1.GetAnswer, 1)}
	s.gets[reqID] = pg
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.gets, reqID)
		s.mu.Unlock()
	}()

	timer := time.NewTimer(s.pushTimeout)
	defer timer.Stop()
	select {
	case ns.getCh <- &portalsv1.ControllerGet{RequestId: reqID, PodUid: podUID}:
	case <-ns.done:
		return nil, ErrNodeDisconnected
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, ErrTimeout
	}
	select {
	case ans, ok := <-pg.answerCh:
		if !ok {
			return nil, ErrNodeDisconnected
		}
		if ans.GetError() != "" {
			return nil, errors.New(ans.GetError())
		}
		return ans.GetResponse(), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, ErrTimeout
	}
}

// PodChanged notifies the server that a pod's lookup information changed.
func (s *Server) PodChanged(podUID string) {
	s.deliverPod(podUID)
}

func (s *Server) Push(ctx context.Context, push *portalsv1.ControllerPush, wait bool) (*portalsv1.PushAnswer, error) {
	uid := podUID(push)
	if uid == "" {
		return nil, errors.New("missing pod UID")
	}
	if push.GetPushId() == "" {
		push.PushId = fmt.Sprintf("push-%d", atomic.AddUint64(&s.nextID, 1))
	}
	pushID := push.GetPushId()
	p := &pendingPush{push: push, podUID: uid, answerCh: make(chan *portalsv1.PushAnswer, 1)}
	p.timer = time.AfterFunc(s.pushTimeout, func() {
		s.mu.Lock()
		if !p.dropped {
			s.dropPendingLocked(p)
			select {
			case p.answerCh <- nil:
			default:
			}
			scoped.Log(ctx).Info("controller: push outcome timed out", "node", p.sentNode, "podUID", p.podUID, "pushID", pushID, "status", "timed out")
		}
		s.mu.Unlock()
	})

	s.mu.Lock()
	s.pending[uid] = append(s.pending[uid], p)
	s.byID[push.GetPushId()] = p
	s.mu.Unlock()

	s.deliverPod(uid)

	if !wait {
		return &portalsv1.PushAnswer{PushId: push.GetPushId(), PodUid: uid, Status: portalsv1.AcceptanceStatus_ACCEPTANCE_STATUS_PENDING}, nil
	}
	select {
	case ans := <-p.answerCh:
		if ans == nil {
			return nil, ErrTimeout
		}
		return ans, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) deliverPod(podUID string) {
	s.mu.Lock()
	if len(s.pending[podUID]) == 0 {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	node, err := s.lookup.NodeForPod(context.Background(), podUID)
	if err != nil || node == "" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	ns, ok := s.nodes[node]
	if !ok {
		return
	}
	for _, p := range s.pending[podUID] {
		if p.sentStream == nil && !p.dropped {
			select {
			case ns.sendCh <- p:
				p.sentStream = ns
				p.sentNode = node
			default:
				return
			}
		}
	}
}

func (s *Server) dropPendingLocked(p *pendingPush) {
	p.dropped = true
	p.timer.Stop()
	if p.push != nil {
		delete(s.byID, p.push.GetPushId())
		p.push = nil
	}
	s.pending[p.podUID] = slices.DeleteFunc(s.pending[p.podUID], func(cur *pendingPush) bool { return cur == p })
	if len(s.pending[p.podUID]) == 0 {
		delete(s.pending, p.podUID)
	}
}

func podUID(p *portalsv1.ControllerPush) string {
	switch a := p.GetAction().(type) {
	case *portalsv1.ControllerPush_Policy:
		return a.Policy.GetPodUid()
	case *portalsv1.ControllerPush_Secrets:
		return a.Secrets.GetPodUid()
	case *portalsv1.ControllerPush_Unbind:
		return a.Unbind.GetPodUid()
	}
	return ""
}
