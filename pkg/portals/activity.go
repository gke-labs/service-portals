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
	"cmp"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultActivityPerPodCap     = 1000
	defaultActivityMaxExitedPods = 128
	defaultActivityRetentionTTL  = 5 * time.Minute
	maxActivityURLLen            = 4096
	maxActivityMetadataEntries   = 16
	maxActivityMetadataKeyLen    = 128
	maxActivityMetadataValLen    = 512
)

// activityEntry and activityStore stay unexported within package portals; data
// fields and Record/Query stay capitalized until follow-on PRs add non-test
// callers in package portals (ap-lint's unused analyzer ignores //nolint).
type activityEntry struct {
	Seq                      uint64
	Timestamp                time.Time
	Protocol, Action, Reason string
	Method, URL, BackendURL  string
	StatusCode               int
	Duration                 time.Duration
	ResponseBytes            int64
	DNSName, DNSType         string
	Metadata                 map[string]string
}

type podActivity struct {
	entries  []activityEntry
	head     int
	dropped  uint64
	exitedAt time.Time
}

type activityStore struct {
	mu                       sync.RWMutex
	pods                     map[string]*podActivity
	perPodCap, maxExitedPods int
	retentionTTL             time.Duration
	now                      func() time.Time
}

func newActivityStore() *activityStore {
	return &activityStore{pods: make(map[string]*podActivity), perPodCap: defaultActivityPerPodCap, maxExitedPods: defaultActivityMaxExitedPods, retentionTTL: defaultActivityRetentionTTL, now: time.Now}
}

func (s *activityStore) Record(podUID string, e activityEntry) {
	if podUID == "" {
		return
	}
	e.URL, e.Metadata = capString(e.URL, maxActivityURLLen), boundMetadata(e.Metadata)
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.Timestamp.IsZero() {
		e.Timestamp = s.now()
	}
	p := s.pods[podUID]
	if p == nil {
		p = &podActivity{}
		s.pods[podUID] = p
	}
	e.Seq = p.dropped + uint64(len(p.entries)) + 1
	if len(p.entries) < s.perPodCap {
		p.entries = append(p.entries, e)
		return
	}
	p.entries[p.head], p.head = e, (p.head+1)%s.perPodCap
	p.dropped++
}

// Query returns entries with Seq >= sinceSeq (up to limit if > 0), nextSeq, and dropped count.
func (s *activityStore) Query(podUID string, sinceSeq uint64, limit int) ([]activityEntry, uint64, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.pods[podUID]
	if p == nil || (!p.exitedAt.IsZero() && p.exitedAt.Before(s.now().Add(-s.retentionTTL))) {
		return nil, 0, 0
	}
	n := len(p.entries)
	nextSeq := p.dropped + uint64(n) + 1
	if n == 0 || sinceSeq >= nextSeq {
		return nil, nextSeq, p.dropped
	}
	start := int(max(sinceSeq, p.dropped+1) - (p.dropped + 1))
	count := n - start
	if limit > 0 {
		count = min(count, limit)
	}
	out := make([]activityEntry, count)
	for i := range count {
		out[i] = p.entries[(p.head+start+i)%n]
		out[i].Metadata = maps.Clone(out[i].Metadata)
	}
	return out, out[count-1].Seq + 1, p.dropped
}

func (s *activityStore) markExited(podUIDs ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, uid := range podUIDs {
		if p := s.pods[uid]; p != nil && p.exitedAt.IsZero() {
			p.exitedAt = now
		}
	}
	s.evictExitedLocked(now)
}

func (s *activityStore) prune(now time.Time, active func(string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if active != nil {
		for uid, p := range s.pods {
			if active(uid) {
				p.exitedAt = time.Time{}
			} else if p.exitedAt.IsZero() {
				p.exitedAt = now
			}
		}
	}
	s.evictExitedLocked(now)
}

func (s *activityStore) evictExitedLocked(now time.Time) {
	cutoff := now.Add(-s.retentionTTL)
	var exited []string
	for uid, p := range s.pods {
		if !p.exitedAt.IsZero() {
			if p.exitedAt.Before(cutoff) {
				delete(s.pods, uid)
			} else {
				exited = append(exited, uid)
			}
		}
	}
	if len(exited) <= s.maxExitedPods {
		return
	}
	slices.SortFunc(exited, func(a, b string) int {
		return cmp.Or(s.pods[a].exitedAt.Compare(s.pods[b].exitedAt), strings.Compare(a, b))
	})
	for _, uid := range exited[:len(exited)-s.maxExitedPods] {
		delete(s.pods, uid)
	}
}

func capString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	for maxLen > 0 && !utf8.RuneStart(s[maxLen]) {
		maxLen--
	}
	return strings.Clone(s[:maxLen]) // avoid pinning oversized backing string
}

func boundMetadata(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	keys := slices.Sorted(maps.Keys(in))
	keys = keys[:min(len(keys), maxActivityMetadataEntries)]
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		out[capString(k, maxActivityMetadataKeyLen)] = capString(in[k], maxActivityMetadataValLen)
	}
	return out
}
