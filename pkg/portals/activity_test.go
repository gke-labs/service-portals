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
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gke-labs/service-portals/pkg/dns"
	portalsv1 "github.com/gke-labs/service-portals/pkg/portals/v1"
	"golang.org/x/net/dns/dnsmessage"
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

func checkErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func closeCheck(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close: %v", err)
	}
}

func newActivityTestEnv(t *testing.T) (*EgressHandler, *activityStore, string) {
	t.Helper()
	write := func(w io.Writer, s string) {
		if _, err := io.WriteString(w, s); err != nil {
			t.Errorf("write: %v", err)
		}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/trailer":
			w.Header().Set("Trailer", "X-Service-Portal-Cache, X-Normal-Trailer")
			write(w, "stream")
			w.Header().Set("X-Service-Portal-Cache", "miss")
			w.Header().Set("X-Normal-Trailer", "keep")
		case "/upgrade":
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer closeCheck(t, conn)
			write(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Service-Portal-Cache: bypass\r\nX-Ordinary: up\r\n\r\nhi\n")
			if err := brw.Flush(); err != nil {
				t.Errorf("upstream flush: %v", err)
			}
		default:
			w.Header().Set("X-Service-Portal-Cache", "hit-l1")
			w.Header().Set("x-service-portal-meta", "m1")
			w.Header().Set("X-Ordinary", "ok")
			write(w, "hello")
		}
	}))
	t.Cleanup(upstream.Close)
	pm, store := newTestEnv(t)
	act := newActivityStore()
	pm.AddOrUpdatePod(&PodInfo{UID: "pod-bound", IPs: []string{"10.0.0.10", "127.0.0.1", "::1"}})
	pm.AddOrUpdatePod(&PodInfo{UID: "pod-unbound", IPs: []string{"10.0.0.20"}})
	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: "pod-bound", Policy: &portalsv1.EgressPolicy{Rules: []*portalsv1.EgressRule{
		{Http: &portalsv1.HttpRule{Hostnames: []string{"portal.test"}, Effects: &portalsv1.HttpRuleEffects{BackendUrl: upstream.URL}}},
		{Https: &portalsv1.HttpsRule{Hostnames: []string{"direct.test"}}},
	}}})
	checkErr(t, err)
	direct := dialRoutingTransport(upstream.Listener.Addr().String(), nil)
	h := NewEgressHandler(pm, store, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		r2 := req.Clone(req.Context())
		r2.URL.Scheme = "http"
		return direct.RoundTrip(r2)
	}), nil)
	h.setActivityStore(act)
	return h, act, upstream.URL
}

func assertActivity(t *testing.T, act *activityStore, podUID string, want []activityEntry) {
	t.Helper()
	got, _, _ := act.Query(podUID, 0, 0)
	if len(got) != len(want) {
		t.Fatalf("%s entries = %d (%+v), want %d", podUID, len(got), got, len(want))
	}
	for i, w := range want {
		if g := got[i]; g.Protocol != w.Protocol || g.Action != w.Action || g.Reason != w.Reason || g.Method != w.Method || g.URL != w.URL || g.BackendURL != w.BackendURL || g.StatusCode != w.StatusCode || g.DNSName != w.DNSName || g.DNSType != w.DNSType || !maps.Equal(g.Metadata, w.Metadata) || (w.ResponseBytes > 0 && g.ResponseBytes != w.ResponseBytes) {
			t.Errorf("%s[%d] = %+v, want %+v", podUID, i, g, w)
		}
	}
}

func TestEgressHandler_RecordsHTTPActivity(t *testing.T) {
	h, act, backendURL := newActivityTestEnv(t)
	serve := func(ctx context.Context, method, target, remote string, isTLS bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil).WithContext(ctx)
		req.RemoteAddr = remote
		if isTLS {
			req.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	ctx := t.Context()
	if r := serve(ctx, "GET", "http://portal.test/headers?a=1&b=2", "10.0.0.10:1", false); r.Code != 200 || !r.Flushed || r.Header().Get("X-Service-Portal-Cache") != "" || r.Header().Get("X-Ordinary") != "ok" {
		t.Fatalf("backend headers: code=%d flushed=%v hdr=%v", r.Code, r.Flushed, r.Header())
	}
	r2 := serve(ctx, "GET", "http://portal.test/trailer?t=1", "10.0.0.10:2", false)
	res2 := r2.Result()
	closeCheck(t, res2.Body)
	if r2.Code != 200 || res2.Trailer.Get("X-Service-Portal-Cache") != "" || res2.Trailer.Get("X-Normal-Trailer") != "keep" {
		t.Fatalf("backend trailer: code=%d trailer=%v", r2.Code, res2.Trailer)
	}
	if r := serve(ctx, "GET", "https://direct.test/headers?k=v", "10.0.0.10:3", true); r.Code != 200 || r.Header().Get("X-Service-Portal-Cache") != "" {
		t.Fatalf("direct https: code=%d hdr=%v", r.Code, r.Header())
	}
	if serve(ctx, "GET", "http://denied.test/x?p=1", "10.0.0.10:4", false).Code != 403 || serve(ctx, "CONNECT", "example.com:443", "10.0.0.10:5", false).Code != 405 || serve(ctx, "GET", "http://portal.test/headers", "10.0.0.99:6", false).Code != 403 {
		t.Fatalf("unexpected deny/CONNECT/unknown status")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	serve(cctx, "GET", "http://portal.test/wait?x=1", "10.0.0.20:7", false)
	assertActivity(t, act, "pod-bound", []activityEntry{
		{Protocol: "http", Action: "allow", Method: "GET", URL: "http://portal.test/headers?a=1&b=2", BackendURL: backendURL, StatusCode: 200, ResponseBytes: 5, Metadata: map[string]string{"X-Service-Portal-Cache": "hit-l1", "X-Service-Portal-Meta": "m1"}},
		{Protocol: "http", Action: "allow", Method: "GET", URL: "http://portal.test/trailer?t=1", BackendURL: backendURL, StatusCode: 200, ResponseBytes: 6, Metadata: map[string]string{"X-Service-Portal-Cache": "miss"}},
		{Protocol: "https", Action: "allow", Method: "GET", URL: "https://direct.test/headers?k=v", StatusCode: 200, ResponseBytes: 5},
		{Protocol: "http", Action: "deny", Reason: "no matching rule", Method: "GET", URL: "http://denied.test/x?p=1", StatusCode: 403},
		{Protocol: "http", Action: "deny", Reason: "CONNECT not allowed", Method: "CONNECT", URL: "http://example.com:443", StatusCode: 405},
	})
	assertActivity(t, act, "pod-unbound", []activityEntry{{Protocol: "http", Action: "drop", Reason: "pod has no policy", Method: "GET", URL: "http://portal.test/wait?x=1"}})
	if len(act.pods) != 2 {
		t.Fatalf("tracked pods = %d, want 2", len(act.pods))
	}
}

func TestEgressHandler_RecordsUpgradeActivity(t *testing.T) {
	h, act, backendURL := newActivityTestEnv(t)
	wsDone := make(chan struct{})
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { defer close(wsDone); h.ServeHTTP(w, r) }))
	defer wsSrv.Close()
	c, err := net.Dial("tcp", wsSrv.Listener.Addr().String())
	checkErr(t, err)
	defer closeCheck(t, c)
	checkErr(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.WriteString(c, "GET /upgrade?u=1 HTTP/1.1\r\nHost: portal.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	checkErr(t, err)
	br := bufio.NewReader(c)
	wsResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	checkErr(t, err)
	closeCheck(t, wsResp.Body)
	if wsResp.StatusCode != 101 || wsResp.Header.Get("X-Service-Portal-Cache") != "" || wsResp.Header.Get("X-Ordinary") != "up" {
		t.Fatalf("upgrade resp = %+v", wsResp)
	}
	if line, err := br.ReadString('\n'); err != nil || line != "hi\n" {
		t.Fatalf("upgrade payload = %q (err=%v)", line, err)
	}
	closeCheck(t, c)
	<-wsDone
	assertActivity(t, act, "pod-bound", []activityEntry{{Protocol: "http", Action: "allow", Method: "GET", URL: "http://portal.test/upgrade?u=1", BackendURL: backendURL, StatusCode: 101, Metadata: map[string]string{"X-Service-Portal-Cache": "bypass"}}})
}

func TestEgressHandler_RecordsDNSActivity(t *testing.T) {
	h, act, _ := newActivityTestEnv(t)
	for _, tc := range []struct {
		host, addr string
		qtype      dnsmessage.Type
		want       dns.QueryDecision
	}{
		{"portal.test.", "10.0.0.10:5300", dnsmessage.TypeA, dns.DecisionAllow},
		{"blocked.test.", "10.0.0.10:5301", dnsmessage.TypeAAAA, dns.DecisionNXDomain},
		{"portal.test.", "10.0.0.20:5302", dnsmessage.TypeA, dns.DecisionDrop},
		{"portal.test.", "10.0.0.99:5303", dnsmessage.TypeA, dns.DecisionDrop},
	} {
		if got := h.EvaluateQuery(t.Context(), tc.host, tc.qtype, parseRemoteAddr(tc.addr)); got != tc.want {
			t.Fatalf("EvaluateQuery(%s, %s) = %v, want %v", tc.host, tc.addr, got, tc.want)
		}
	}
	assertActivity(t, act, "pod-bound", []activityEntry{
		{Protocol: "dns", Action: "allow", DNSName: "portal.test", DNSType: "A"},
		{Protocol: "dns", Action: "nxdomain", Reason: "name not in policy", DNSName: "blocked.test", DNSType: "AAAA"},
	})
	assertActivity(t, act, "pod-unbound", []activityEntry{{Protocol: "dns", Action: "drop", Reason: "pod has no policy", DNSName: "portal.test", DNSType: "A"}})
	if len(act.pods) != 2 {
		t.Fatalf("tracked pods = %d, want 2", len(act.pods))
	}
}

func TestActivityStore_DiskPersistenceAndPerPodCap(t *testing.T) {
	dir, now := filepath.Join(t.TempDir(), "activity"), time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s, err := openActivityStore(dir)
	checkErr(t, err)
	s.now = func() time.Time { return now }
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0700 {
		t.Fatalf("activity dir stat = (%v, %v), want 0700", fi, err)
	}

	sample := activityEntry{Protocol: "https", Action: "allow", Method: strings.Repeat("X", maxActivityLineBytes+16), URL: "https://api.test/v1?tok=secret&i=0", StatusCode: 200, Duration: 2 * time.Millisecond, ResponseBytes: 42, Metadata: map[string]string{"X-Service-Portal-Cache": "hit"}}
	s.Record("pod/1", sample)
	s.Record("pod/1.1", activityEntry{Protocol: "dns", Action: "allow", DNSName: "dot1.test", DNSType: "A"})
	p := s.pods["pod/1"]
	if len(p.entries) != 0 {
		t.Fatalf("disk-backed store retained %d entries in RAM", len(p.entries))
	}
	if fi, err := os.Stat(s.podPath("pod/1", activityFileSuffix)); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("pod file stat = (%v, %v), want 0600", fi, err)
	}
	s.perPodMaxBytes = p.curSize * 4 // ~2 entries per segment, 4 across active + rotated
	for i := 1; i < 6; i++ {
		e := sample
		e.Method, e.URL = "GET", fmt.Sprintf("https://api.test/v1?tok=secret&i=%d", i)
		s.Record("pod/1", e)
		if i == 1 {
			if got, _, _ := s.Query("pod/1", 0, 0); len(got) != 2 || len(got[0].Method) != maxActivityMethodLen || got[1].Seq != 2 {
				t.Fatalf("oversized method cap/read = %+v", got)
			}
		}
	}
	if got := s.pods["pod/1"].curSize + s.pods["pod/1"].prevSize; got > s.perPodMaxBytes {
		t.Fatalf("pod bytes = %d > perPodMaxBytes=%d", got, s.perPodMaxBytes)
	}
	// Simulate crash mid-write (partial trailing line without '\n') before reopening.
	f, err := os.OpenFile(s.podPath("pod/1", activityFileSuffix), os.O_APPEND|os.O_WRONLY, 0600)
	checkErr(t, err)
	_, err = f.WriteString(`{"seq":999,"ts":"2026-01-01T12:00:00Z","url":"truncated`)
	checkErr(t, err)
	checkErr(t, f.Close())

	s2, err := openActivityStore(dir)
	checkErr(t, err)
	s2.perPodMaxBytes, s2.now = s.perPodMaxBytes, func() time.Time { return now }
	if dot1, _, _ := s2.Query("pod/1.1", 0, 0); len(dot1) != 1 || dot1[0].DNSName != "dot1.test" {
		t.Fatalf("pod/1.1 collided with rotated pod/1: %+v", dot1)
	}
	p1, next, dropped := s2.Query("pod/1", 0, 2)
	if len(p1) != 2 || dropped == 0 || p1[0].Seq != dropped+1 || next != p1[1].Seq+1 || p1[0].Metadata["X-Service-Portal-Cache"] != "hit" {
		t.Fatalf("reopened page1 = (%+v, next=%d, dropped=%d)", p1, next, dropped)
	}
	s2.Record("pod/1", activityEntry{Protocol: "dns", Action: "allow", DNSName: "api.test", DNSType: "A"})
	rest, next2, dropped2 := s2.Query("pod/1", next, 0)
	if len(rest) == 0 || rest[len(rest)-1].Seq != 7 || rest[len(rest)-1].DNSName != "api.test" || next2 != 8 || dropped2 < dropped {
		t.Fatalf("post-restart append/query = (%+v, next=%d, dropped=%d)", rest, next2, dropped2)
	}
	if empty, next3, _ := s2.Query("pod/1", next2, 10); len(empty) != 0 || next3 != 8 {
		t.Fatalf("caught-up poll = (len=%d, next=%d), want (0, 8)", len(empty), next3)
	}
}

func TestActivityStore_DiskPermissions(t *testing.T) {
	badDir := filepath.Join(t.TempDir(), "bad")
	checkErr(t, os.Mkdir(badDir, 0755))
	checkErr(t, os.Chmod(badDir, 0755))
	if _, err := openActivityStore(badDir); err == nil {
		t.Fatal("expected error for 0755 activity dir")
	}

	dir := filepath.Join(t.TempDir(), "activity")
	checkErr(t, os.Mkdir(dir, 0700))
	linkDir := filepath.Join(t.TempDir(), "link")
	checkErr(t, os.Symlink(dir, linkDir))
	if _, err := openActivityStore(linkDir); err == nil {
		t.Fatal("expected error for symlinked activity dir")
	}

	insecure := filepath.Join(dir, "insecure.jsonl")
	checkErr(t, os.WriteFile(insecure, []byte(`{"seq":1,"ts":"2026-01-01T12:00:00Z","protocol":"dns"}`+"\n"), 0644))
	checkErr(t, os.Chmod(insecure, 0644))
	if _, err := openActivityStore(dir); err != nil {
		t.Fatalf("openActivityStore: %v", err)
	}
	if _, err := os.Stat(insecure); !os.IsNotExist(err) {
		t.Fatalf("expected insecure file removed, stat err = %v", err)
	}
}

func TestActivityStore_DiskCapAndTTLPruning(t *testing.T) {
	dir, now := filepath.Join(t.TempDir(), "activity"), time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	act, err := openActivityStore(dir)
	checkErr(t, err)
	act.now, act.retentionTTL = func() time.Time { return now }, 5*time.Minute

	pm := NewPodMap()
	pm.setActivityStore(act)
	for _, uid := range []string{"exited", "active1", "active2"} {
		pm.AddOrUpdatePod(&PodInfo{UID: uid})
		act.Record(uid, activityEntry{Protocol: "http", Action: "allow", Method: "GET", URL: "http://example.com/" + uid})
		now = now.Add(time.Second)
	}
	pm.RemovePod("exited")

	// Total disk cap evicts exited pod first, then oldest active pod while preserving seq/dropped.
	act.maxTotalBytes = act.pods["active2"].curSize * 3
	act.Record("active2", activityEntry{Protocol: "http", Action: "allow", Method: "GET", URL: "http://example.com/active2/2"})
	if _, err := os.Stat(act.podPath("exited", activityFileSuffix)); !os.IsNotExist(err) {
		t.Fatalf("expected exited pod evicted under total cap, err=%v", err)
	}
	act.maxTotalBytes = act.pods["active2"].curSize
	act.Record("active2", activityEntry{Protocol: "http", Action: "allow", Method: "GET", URL: "http://example.com/active2/3"})
	if act.totalBytes > act.maxTotalBytes {
		t.Fatalf("totalBytes=%d > maxTotalBytes=%d", act.totalBytes, act.maxTotalBytes)
	}
	if got, next, dropped := act.Query("active1", 0, 0); len(got) != 0 || next != 2 || dropped != 1 {
		t.Fatalf("evicted active1 = (len=%d, next=%d, dropped=%d), want (0, 2, 1)", len(got), next, dropped)
	}

	// Late in-flight write for absent pod is discovered via PodMap.HasPod and pruned after TTL.
	act.maxTotalBytes = defaultActivityMaxTotalBytes
	act.Record("late", activityEntry{Protocol: "dns", Action: "allow", DNSName: "late.test", DNSType: "A"})
	latePath := act.podPath("late", activityFileSuffix)
	pm.gcOnce(t.Context(), act.retentionTTL, now)
	if _, err := os.Stat(latePath); err != nil {
		t.Fatalf("late pod file should remain within TTL: %v", err)
	}
	now = now.Add(act.retentionTTL + time.Second)
	pm.gcOnce(t.Context(), act.retentionTTL, now)
	if _, err := os.Stat(latePath); !os.IsNotExist(err) {
		t.Fatalf("expected late pod file pruned after TTL, err=%v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
