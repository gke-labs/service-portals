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
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestActivityStore_RingBufferPagingAndBounds(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := newActivityStore()
	s.perPodCap, s.now = 3, func() time.Time { return now }

	if got, next, dropped := s.Query("missing", 0, 10); len(got) != 0 || next != 0 || dropped != 0 {
		t.Fatalf("missing pod = (%d, %d, %d), want (0, 0, 0)", len(got), next, dropped)
	}
	meta := map[string]string{"a-" + strings.Repeat("€", maxActivityMetadataKeyLen): strings.Repeat("€", maxActivityMetadataValLen)}
	for i := range maxActivityMetadataEntries + 5 {
		meta[fmt.Sprintf("k%02d", i)] = "val"
	}
	for _, e := range []activityEntry{
		{Protocol: "http", Method: "GET", URL: "http://a.test/1", Action: "allow", StatusCode: 200, Duration: time.Millisecond, ResponseBytes: 10},
		{Protocol: "https", Method: "POST", URL: "https://a.test/2?q=1", Action: "deny", Reason: "policy", BackendURL: "http://backend"},
		{Protocol: "dns", DNSName: "a.test", DNSType: "A", Action: "allow"},
		{Protocol: "dns", DNSName: "b.test", DNSType: "AAAA", Action: "nxdomain", Reason: "denied"},
		{Protocol: "https", Method: "GET", URL: strings.Repeat("a", maxActivityURLLen-1) + "€z", Action: "allow", StatusCode: 204, Metadata: meta},
	} {
		s.Record("pod-1", e)
	}
	meta["k00"] = "mutated"

	p1, next, dropped := s.Query("pod-1", 0, 2)
	if len(p1) != 2 || p1[0].Seq != 3 || p1[1].Seq != 4 || next != 5 || dropped != 2 || p1[0].Timestamp != now {
		t.Fatalf("page1 = (%+v, next=%d, dropped=%d)", p1, next, dropped)
	}
	p2, next, dropped := s.Query("pod-1", next, 2)
	if len(p2) != 1 || p2[0].Seq != 5 || next != 6 || dropped != 2 || len(p2[0].URL) != maxActivityURLLen-1 || !utf8.ValidString(p2[0].URL) || len(p2[0].Metadata) != maxActivityMetadataEntries {
		t.Fatalf("page2 = (%+v, next=%d, dropped=%d)", p2, next, dropped)
	}
	for k, v := range p2[0].Metadata {
		if len(k) > maxActivityMetadataKeyLen || len(v) > maxActivityMetadataValLen || !utf8.ValidString(k) || !utf8.ValidString(v) || v == "mutated" {
			t.Fatalf("invalid metadata entry len=(%d,%d) val=%q", len(k), len(v), v)
		}
	}
	p2[0].Metadata["k00"] = "mutated-out"
	if again, _, _ := s.Query("pod-1", 5, 1); again[0].Metadata["k00"] == "mutated-out" {
		t.Fatal("output metadata mutation leaked into store")
	}
	if empty, next2, _ := s.Query("pod-1", next, 2); len(empty) != 0 || next2 != 6 {
		t.Fatalf("caught-up poll = (len=%d, next=%d), want (0, 6)", len(empty), next2)
	}
}

func TestActivityStore_PostExitRetentionAndPodMapGC(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	act := newActivityStore()
	act.maxExitedPods, act.retentionTTL, act.now = 2, 5*time.Minute, func() time.Time { return now }
	pm := NewPodMap()
	pm.setActivityStore(act)

	for _, uid := range []string{"active", "p1", "p2", "p3", "late"} {
		pm.AddOrUpdatePod(&PodInfo{UID: uid})
		if uid != "late" {
			act.Record(uid, activityEntry{Protocol: "http", Method: "GET", URL: "http://example.com/" + uid, Action: "allow"})
		}
	}
	count := func(uid string) int { got, _, _ := act.Query(uid, 0, 0); return len(got) }

	pm.RemovePod("p1")
	now = now.Add(time.Second)
	pm.SynchronizePods([]PodInfo{{UID: "active"}, {UID: "p3"}, {UID: "late"}})
	if count("p1") != 1 || count("p2") != 1 {
		t.Fatalf("post-exit retention failed: p1=%d p2=%d", count("p1"), count("p2"))
	}

	// Third exited pod exceeds maxExitedPods=2 and evicts oldest-exited p1.
	now = now.Add(time.Second)
	pm.RemovePod("p3")
	if count("p1") != 0 || count("p2") != 1 || count("p3") != 1 {
		t.Fatalf("maxExitedPods cap failed: p1=%d p2=%d p3=%d", count("p1"), count("p2"), count("p3"))
	}

	// Re-adding p2 clears stale exitedAt on GC; late record after RemovePod is marked exited and pruned after TTL.
	pm.AddOrUpdatePod(&PodInfo{UID: "p2"})
	pm.RemovePod("late")
	act.Record("late", activityEntry{Protocol: "dns", DNSName: "late.test", DNSType: "A", Action: "allow"})
	pm.gcOnce(t.Context(), act.retentionTTL, now)
	if !act.pods["p2"].exitedAt.IsZero() || act.pods["late"].exitedAt.IsZero() || count("late") != 1 {
		t.Fatalf("gcOnce marking failed: p2Exited=%v lateExited=%v lateCount=%d", act.pods["p2"].exitedAt, act.pods["late"].exitedAt, count("late"))
	}

	now = now.Add(act.retentionTTL + time.Second)
	if count("p3") != 0 {
		t.Fatal("expired p3 should not be queryable before GC")
	}
	pm.gcOnce(t.Context(), act.retentionTTL, now)
	if act.pods["p3"] != nil || act.pods["late"] != nil || count("active") != 1 || count("p2") != 1 {
		t.Fatalf("post-TTL GC failed: hasP3=%v hasLate=%v active=%d p2=%d", act.pods["p3"] != nil, act.pods["late"] != nil, count("active"), count("p2"))
	}
}
