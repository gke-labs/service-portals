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
	"bufio"
	"errors"
	"log"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultActivityMaxEntries    = 1000
	defaultActivityExitedTTL     = 5 * time.Minute
	defaultActivityMaxExitedPods = 64
	maxActivityURLLen            = 4096

	portalHeaderPrefix       = "x-service-portal-"
	maxPortalMetadataHeaders = 16
	maxPortalMetadataKeyLen  = 128
	maxPortalMetadataValLen  = 256
	maxPortalMetadataBytes   = 2048
)

// ActivityEntry records a single HTTP, HTTPS, or DNS event for a pod.
type ActivityEntry struct {
	Seq           uint64
	Timestamp     time.Time
	Protocol      string // "http", "https", or "dns"
	Action        string // "allow", "deny", "drop", or "nxdomain"
	Reason        string
	Method        string
	URL           string
	StatusCode    int
	Duration      time.Duration
	ResponseBytes int64
	BackendURL    string
	PortalHeaders map[string]string
	DNSName       string
	DNSType       string
}

type podActivity struct {
	entries  []ActivityEntry
	head     int
	nextSeq  uint64
	dropped  uint64
	exitedAt time.Time
}

// ActivityStore maintains bounded per-pod ring buffers of recent network activity.
type ActivityStore struct {
	mu            sync.Mutex
	pods          map[string]*podActivity
	exitedOrder   []string
	maxEntries    int
	exitedTTL     time.Duration
	maxExitedPods int
	now           func() time.Time
}

// NewActivityStore creates an ActivityStore with default per-pod and post-exit bounds.
func NewActivityStore() *ActivityStore {
	return &ActivityStore{
		pods:          make(map[string]*podActivity),
		maxEntries:    defaultActivityMaxEntries,
		exitedTTL:     defaultActivityExitedTTL,
		maxExitedPods: defaultActivityMaxExitedPods,
		now:           time.Now,
	}
}

// Record appends entry to podUID's ring buffer, assigning a monotonic sequence number.
func (s *ActivityStore) Record(podUID string, entry ActivityEntry) {
	if podUID == "" {
		return
	}
	if len(entry.URL) > maxActivityURLLen {
		entry.URL = entry.URL[:maxActivityURLLen]
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.pruneExitedLocked(now)
	p := s.pods[podUID]
	if p == nil {
		p = &podActivity{nextSeq: 1}
		s.pods[podUID] = p
	}
	entry.Seq = p.nextSeq
	p.nextSeq++
	if entry.Timestamp.IsZero() {
		entry.Timestamp = now
	}
	if len(p.entries) < s.maxEntries {
		p.entries = append(p.entries, entry)
	} else {
		p.entries[p.head] = entry
		p.head = (p.head + 1) % s.maxEntries
		p.dropped++
	}
}

// Query returns entries for podUID with Seq >= sinceSeq, up to limit (0 means all),
// along with the next sequence number and total dropped entries.
func (s *ActivityStore) Query(podUID string, sinceSeq uint64, limit int) ([]ActivityEntry, uint64, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExitedLocked(s.now())
	p := s.pods[podUID]
	if p == nil {
		return nil, 0, 0
	}
	var entries []ActivityEntry
	for i := range len(p.entries) {
		e := p.entries[(p.head+i)%len(p.entries)]
		if e.Seq < sinceSeq {
			continue
		}
		e.PortalHeaders = maps.Clone(e.PortalHeaders)
		entries = append(entries, e)
		if limit > 0 && len(entries) == limit {
			break
		}
	}
	nextSeq := p.nextSeq
	if len(entries) > 0 {
		nextSeq = entries[len(entries)-1].Seq + 1
	}
	return entries, nextSeq, p.dropped
}

func (s *ActivityStore) markPodExited(podUID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if p := s.pods[podUID]; p != nil && p.exitedAt.IsZero() {
		p.exitedAt = now
		s.exitedOrder = append(s.exitedOrder, podUID)
	}
	s.pruneExitedLocked(now)
}

func (s *ActivityStore) pruneExited(now time.Time, isActive func(string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if isActive != nil {
		for uid, p := range s.pods {
			if p.exitedAt.IsZero() && !isActive(uid) {
				p.exitedAt = now
				s.exitedOrder = append(s.exitedOrder, uid)
			}
		}
	}
	s.pruneExitedLocked(now)
}

func (s *ActivityStore) pruneExitedLocked(now time.Time) {
	drop := 0
	for ; drop < len(s.exitedOrder); drop++ {
		p := s.pods[s.exitedOrder[drop]]
		if p != nil && !p.exitedAt.IsZero() && now.Sub(p.exitedAt) < s.exitedTTL && len(s.exitedOrder)-drop <= s.maxExitedPods {
			break
		}
		delete(s.pods, s.exitedOrder[drop])
	}
	if drop > 0 {
		clear(s.exitedOrder[:drop])
		s.exitedOrder = s.exitedOrder[drop:]
	}
}

type activityResponseWriter struct {
	http.ResponseWriter
	capturePortalHeaders bool
	wroteHeader          bool
	status               int
	bytes                int64
	portalHeaders        map[string]string
	portalHeaderBytes    int
}

func (w *activityResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader, w.status = true, code
	w.FilterResponseHeaders(w.Header())
	w.ResponseWriter.WriteHeader(code)
}

func (w *activityResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *activityResponseWriter) Flush() {
	if err := http.NewResponseController(w.ResponseWriter).Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		log.Printf("Error flushing response: %v", err)
	}
}

func (w *activityResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.status = http.StatusSwitchingProtocols
	}
	return conn, brw, err
}

func (w *activityResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *activityResponseWriter) FilterResponseHeaders(h http.Header) {
	for k, vv := range h {
		if !strings.HasPrefix(strings.ToLower(k), portalHeaderPrefix) {
			continue
		}
		delete(h, k)
		if !w.capturePortalHeaders || len(vv) == 0 {
			continue
		}
		ck, v := http.CanonicalHeaderKey(k), strings.Join(vv, ", ")
		if len(v) > maxPortalMetadataValLen {
			v = v[:maxPortalMetadataValLen]
		}
		old, exists := w.portalHeaders[ck]
		delta := len(ck) + len(v)
		if exists {
			delta = len(v) - len(old)
		}
		if len(ck) > maxPortalMetadataKeyLen || (!exists && len(w.portalHeaders) >= maxPortalMetadataHeaders) || w.portalHeaderBytes+delta > maxPortalMetadataBytes {
			continue
		}
		if w.portalHeaders == nil {
			w.portalHeaders = make(map[string]string)
		}
		w.portalHeaders[ck] = v
		w.portalHeaderBytes += delta
	}
}
