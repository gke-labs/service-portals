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

package portals

import (
	"context"
	"os"
	"slices"
	"strings"
	"time"

	portalsv1 "github.com/gke-labs/service-portals/pkg/portals/v1"
	"github.com/gke-labs/service-portals/pkg/scoped"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type controllerClientConfig struct {
	addr       string
	tokenPath  string
	caCertPath string
	pm         *PodMap
	store      *portalsv1.BindingStore
	activity   *activityStore
}

func runControllerClient(ctx context.Context, cfg controllerClientConfig) {
	log := scoped.Log(ctx)
	creds, err := credentials.NewClientTLSFromFile(cfg.caCertPath, "")
	if err != nil {
		log.Error(err, "controller: failed to load CA cert", "path", cfg.caCertPath)
		return
	}

	conn, err := grpc.NewClient(cfg.addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		log.Error(err, "controller: failed to create gRPC client", "address", cfg.addr)
		return
	}
	defer func() {
		if cErr := conn.Close(); cErr != nil {
			log.Error(cErr, "closing controller connection")
		}
	}()

	client := portalsv1.NewNodeStreamServiceClient(conn)
	changeCh := make(chan struct{}, 1)
	unwatch := cfg.pm.Watch(changeCh)
	defer unwatch()

	backoff := 50 * time.Millisecond
	maxBackoff := 5 * time.Second

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		tokenBytes, err := os.ReadFile(cfg.tokenPath)
		if err != nil {
			log.Error(err, "controller: failed to read token file")
			sleepBackoff(ctx, &backoff, maxBackoff)
			continue
		}
		token := strings.TrimSpace(string(tokenBytes))

		streamCtx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token))
		stream, err := client.Stream(streamCtx)
		if err != nil {
			cancel()
			log.Error(err, "controller: failed to open stream", "address", cfg.addr)
			sleepBackoff(ctx, &backoff, maxBackoff)
			continue
		}

	drain:
		for {
			select {
			case <-changeCh:
			default:
				break drain
			}
		}

		if err := sendDeclaration(stream, cfg.pm); err != nil {
			cancel()
			log.Error(err, "controller: failed to send declaration", "address", cfg.addr)
			sleepBackoff(ctx, &backoff, maxBackoff)
			continue
		}

		log.Info("controller: stream connected", "address", cfg.addr)

		backoff = 50 * time.Millisecond
		err = handleStream(streamCtx, stream, cfg, changeCh)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Error(err, "controller: stream ended", "address", cfg.addr)
			sleepBackoff(ctx, &backoff, maxBackoff)
		}
	}
}

func sendDeclaration(stream portalsv1.NodeStreamService_StreamClient, pm *PodMap) error {
	return stream.Send(&portalsv1.NodeMessage{
		Payload: &portalsv1.NodeMessage_Declaration{
			Declaration: &portalsv1.PodDeclaration{PodUids: pm.PodUIDs()},
		},
	})
}

func sleepBackoff(ctx context.Context, backoff *time.Duration, max time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(*backoff):
	}
	if *backoff *= 2; *backoff > max {
		*backoff = max
	}
}

func handleStream(ctx context.Context, stream portalsv1.NodeStreamService_StreamClient, cfg controllerClientConfig, changeCh <-chan struct{}) error {
	sendCh := make(chan *portalsv1.NodeMessage, 64)
	errCh := make(chan error, 1)

	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				errCh <- err
				return
			}
			var out *portalsv1.NodeMessage
			switch p := msg.GetPayload().(type) {
			case *portalsv1.ControllerMessage_Push:
				if p.Push == nil {
					continue
				}
				out = &portalsv1.NodeMessage{Payload: &portalsv1.NodeMessage_Answer{Answer: handlePush(ctx, cfg.store, p.Push)}}
			case *portalsv1.ControllerMessage_Get:
				if p.Get == nil {
					continue
				}
				out = &portalsv1.NodeMessage{Payload: &portalsv1.NodeMessage_GetAnswer_{GetAnswer_: handleGet(ctx, cfg.pm, cfg.store, p.Get)}}
			case *portalsv1.ControllerMessage_GetActivity:
				if p.GetActivity == nil {
					continue
				}
				out = &portalsv1.NodeMessage{Payload: &portalsv1.NodeMessage_GetActivityAnswer{GetActivityAnswer: handleGetActivity(cfg.activity, p.GetActivity)}}
			default:
				continue
			}
			select {
			case sendCh <- out:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errCh:
			return err
		case <-changeCh:
			if err := sendDeclaration(stream, cfg.pm); err != nil {
				return err
			}
		case out := <-sendCh:
			if err := stream.Send(out); err != nil {
				return err
			}
		}
	}
}

func handleGet(ctx context.Context, pm *PodMap, store *portalsv1.BindingStore, req *portalsv1.ControllerGet) *portalsv1.GetAnswer {
	ans := &portalsv1.GetAnswer{RequestId: req.GetRequestId()}
	resp, err := store.Get(ctx, &portalsv1.GetRequest{PodUid: req.GetPodUid()})
	if err != nil {
		ans.Error = status.Convert(err).Message()
		return ans
	}
	if pm != nil {
		if pod, ok := pm.podByUID(req.GetPodUid()); ok {
			resp.SandboxPresent = true
			resp.Namespace = pod.Namespace
			resp.Name = pod.Name
			resp.Ips = slices.Clone(pod.IPs)
		}
	}
	ans.Response = resp
	return ans
}

func handleGetActivity(activity *activityStore, req *portalsv1.ControllerGetActivity) *portalsv1.GetActivityAnswer {
	ans := &portalsv1.GetActivityAnswer{RequestId: req.GetRequestId()}
	resp, err := getActivityResponse(activity, req.GetRequest())
	if err != nil {
		ans.Error = status.Convert(err).Message()
		return ans
	}
	ans.Response = resp
	return ans
}

func getActivityResponse(activity *activityStore, req *portalsv1.GetActivityRequest) (*portalsv1.GetActivityResponse, error) {
	if req == nil || req.GetPodUid() == "" {
		return nil, status.Error(codes.InvalidArgument, "pod_uid cannot be empty")
	}
	if req.GetLimit() < 0 {
		return nil, status.Error(codes.InvalidArgument, "limit cannot be negative")
	}
	resp := &portalsv1.GetActivityResponse{PodUid: req.GetPodUid()}
	if activity == nil {
		return resp, nil
	}
	entries, nextSeq, dropped := activity.Query(req.GetPodUid(), req.GetSinceSeq(), int(req.GetLimit()))
	resp.NextSeq, resp.DroppedCount = nextSeq, dropped
	if len(entries) > 0 {
		resp.Entries = make([]*portalsv1.ActivityEntry, len(entries))
		for i, e := range entries {
			pe := &portalsv1.ActivityEntry{
				Seq:           e.Seq,
				Protocol:      e.Protocol,
				Action:        e.Action,
				Method:        e.Method,
				Url:           e.URL,
				StatusCode:    int32(e.StatusCode),
				ResponseBytes: e.ResponseBytes,
				BackendUrl:    e.BackendURL,
				Reason:        e.Reason,
				DnsName:       e.DNSName,
				DnsType:       e.DNSType,
				Metadata:      e.Metadata,
			}
			if !e.Timestamp.IsZero() {
				pe.Timestamp = timestamppb.New(e.Timestamp)
			}
			if e.Duration != 0 {
				pe.Duration = durationpb.New(e.Duration)
			}
			resp.Entries[i] = pe
		}
	}
	return resp, nil
}

func extractPodUID(push *portalsv1.ControllerPush) string {
	switch act := push.GetAction().(type) {
	case *portalsv1.ControllerPush_Policy:
		if act.Policy != nil {
			return act.Policy.GetPodUid()
		}
	case *portalsv1.ControllerPush_Secrets:
		if act.Secrets != nil {
			return act.Secrets.GetPodUid()
		}
	case *portalsv1.ControllerPush_Unbind:
		if act.Unbind != nil {
			return act.Unbind.GetPodUid()
		}
	}
	return ""
}

func handlePush(ctx context.Context, store *portalsv1.BindingStore, push *portalsv1.ControllerPush) *portalsv1.PushAnswer {
	podUID := extractPodUID(push)
	if podUID == "" {
		return pushRefused(ctx, push.GetPushId(), "", "missing pod UID")
	}

	var err error
	switch act := push.GetAction().(type) {
	case *portalsv1.ControllerPush_Policy:
		_, err = store.Bind(ctx, act.Policy)
	case *portalsv1.ControllerPush_Secrets:
		_, err = store.InjectSecrets(ctx, act.Secrets)
	case *portalsv1.ControllerPush_Unbind:
		if _, err = store.Unbind(ctx, act.Unbind); err == nil {
			scoped.Log(ctx).Info("controller push: accepted unbind", "podUID", podUID, "pushID", push.GetPushId(), "status", portalsv1.AcceptanceStatus_ACCEPTANCE_STATUS_ACCEPTED.String())
			return &portalsv1.PushAnswer{PushId: push.GetPushId(), PodUid: podUID, Status: portalsv1.AcceptanceStatus_ACCEPTANCE_STATUS_ACCEPTED}
		}
	}
	if err != nil {
		return pushRefused(ctx, push.GetPushId(), podUID, status.Convert(err).Message())
	}
	accStatus, missing := store.Acceptance(podUID)
	scoped.Log(ctx).Info("controller push: outcome", "podUID", podUID, "pushID", push.GetPushId(), "status", accStatus.String())
	return &portalsv1.PushAnswer{PushId: push.GetPushId(), PodUid: podUID, Status: accStatus, MissingSecrets: missing}
}

func pushRefused(ctx context.Context, pushID, podUID, reason string) *portalsv1.PushAnswer {
	scoped.Log(ctx).Info("controller push: refused", "podUID", podUID, "pushID", pushID, "status", portalsv1.AcceptanceStatus_ACCEPTANCE_STATUS_REFUSED.String(), "reason", reason)
	return &portalsv1.PushAnswer{PushId: pushID, PodUid: podUID, Status: portalsv1.AcceptanceStatus_ACCEPTANCE_STATUS_REFUSED, RefusalReason: reason}
}
