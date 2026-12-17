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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	portalsv1 "github.com/gke-labs/service-portals/pkg/portals/v1"
	"golang.org/x/net/dns/dnsmessage"
)

func TestActivityStore_RingBufferAndPostExitRetention(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := NewActivityStore()
	s.maxEntries, s.exitedTTL, s.maxExitedPods = 3, time.Minute, 2
	s.now = func() time.Time { return now }

	for i := 1; i <= 5; i++ {
		s.Record("pod-a", ActivityEntry{Protocol: "http", URL: fmt.Sprintf("http://a/%d", i)})
	}
	s.Record("pod-url", ActivityEntry{URL: "http://a/?" + strings.Repeat("q", maxActivityURLLen+50)})
	if got, _, _ := s.Query("pod-url", 0, 0); len(got) != 1 || len(got[0].URL) != maxActivityURLLen {
		t.Fatalf("URL not capped: %+v", got)
	}
	p1, n1, dropped := s.Query("pod-a", 0, 2)
	if len(p1) != 2 || p1[0].Seq != 3 || p1[1].Seq != 4 || n1 != 5 || dropped != 2 {
		t.Fatalf("page1=(len=%d) next=%d dropped=%d", len(p1), n1, dropped)
	}
	if p2, n2, _ := s.Query("pod-a", n1, 2); len(p2) != 1 || p2[0].Seq != 5 || n2 != 6 {
		t.Fatalf("page2=%+v next=%d", p2, n2)
	}

	pm := NewPodMap()
	pm.SetActivityStore(s)
	for _, uid := range []string{"pod-a", "pod-b", "pod-c", "pod-inflight"} {
		pm.AddOrUpdatePod(&PodInfo{UID: uid, IPs: []string{"10.0.0.1"}})
		if uid != "pod-inflight" {
			s.Record(uid, ActivityEntry{Protocol: "dns", DNSName: uid + ".example.com"})
		}
	}
	pm.RemovePod("pod-a")
	if got, _, _ := s.Query("pod-a", 0, 0); len(got) == 0 {
		t.Fatal("pod-a should be retained right after RemovePod")
	}
	now = now.Add(30 * time.Second)
	pm.RemovePod("pod-b")
	pm.RemovePod("pod-c") // exceeds maxExitedPods=2, evicts pod-a
	if got, _, _ := s.Query("pod-a", 0, 0); len(got) != 0 {
		t.Fatal("pod-a should be evicted by maxExitedPods")
	}
	// In-flight request finishes after RemovePod: pruneExited marks & expires it.
	pm.RemovePod("pod-inflight")
	s.Record("pod-inflight", ActivityEntry{Protocol: "http", Action: "drop"})
	s.pruneExited(now, pm.HasPod)
	now = now.Add(time.Minute)
	s.pruneExited(now, pm.HasPod)
	if got, _, _ := s.Query("pod-inflight", 0, 0); len(got) != 0 {
		t.Fatalf("pod-inflight should expire via pruneExited, got %d", len(got))
	}
}

func newActivityTestHandler(t *testing.T, backendURL string, tr http.RoundTripper) (*EgressHandler, *ActivityStore) {
	t.Helper()
	pm, store := newTestEnv(t)
	act := NewActivityStore()
	pm.SetActivityStore(act)
	pm.AddOrUpdatePod(&PodInfo{UID: "pod-1", IPs: []string{"10.0.0.1", "127.0.0.1"}})
	pm.AddOrUpdatePod(&PodInfo{UID: "pod-unbound", IPs: []string{"10.0.0.2"}})
	if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: "pod-1",
		Policy: &portalsv1.EgressPolicy{Rules: []*portalsv1.EgressRule{
			{Http: &portalsv1.HttpRule{Hostnames: []string{"cached.example.com"}, Ports: &portalsv1.Ports{Numbers: []int32{80}}, Effects: &portalsv1.HttpRuleEffects{BackendUrl: backendURL}}},
			{Https: &portalsv1.HttpsRule{Hostnames: []string{"direct.example.com"}, Ports: &portalsv1.Ports{Numbers: []int32{443}}}},
		}},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	h := NewEgressHandler(pm, store, tr, nil)
	h.SetActivityStore(act)
	return h, act
}

func TestEgressHandler_ActivityHTTPAndHeaderStripping(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/flood" {
			for i := range maxPortalMetadataHeaders + 5 {
				w.Header().Set(fmt.Sprintf("X-Service-Portal-H%02d", i), strings.Repeat("x", maxPortalMetadataValLen+50))
			}
		} else {
			w.Header().Set("X-Service-Portal-Cache", "hit-l1")
		}
		w.Header().Set("X-Normal", "kept")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("payload"))
	}))
	defer upstream.Close()

	tr := dialRoutingTransport(upstream.Listener.Addr().String(), nil)
	h, act := newActivityTestHandler(t, upstream.URL, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		r2 := req.Clone(req.Context())
		r2.URL.Scheme, r2.URL.Host = "http", upstream.Listener.Addr().String()
		return tr.RoundTrip(r2)
	}))
	do := func(r *http.Request, addr string) *httptest.ResponseRecorder {
		r.RemoteAddr = addr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	if rec := do(httptest.NewRequest(http.MethodGet, "http://cached.example.com/pkg?v=1&a=2", nil), "10.0.0.1:1"); rec.Header().Get("X-Service-Portal-Cache") != "" || rec.Header().Get("X-Normal") != "kept" {
		t.Fatalf("unexpected headers: %v", rec.Header())
	}
	for k := range do(httptest.NewRequest(http.MethodGet, "http://cached.example.com/flood", nil), "10.0.0.1:1").Header() {
		if strings.HasPrefix(strings.ToLower(k), portalHeaderPrefix) {
			t.Fatalf("leaked portal header %q", k)
		}
	}
	directReq := httptest.NewRequest(http.MethodPost, "https://direct.example.com/v1?q=secret", nil)
	directReq.TLS = &tls.ConnectionState{}
	if rec := do(directReq, "10.0.0.1:2"); rec.Header().Get("X-Service-Portal-Cache") != "" {
		t.Fatal("portal header leaked on direct rule")
	}
	do(httptest.NewRequest(http.MethodGet, "http://blocked.example.com/x?k=v", nil), "10.0.0.1:3")
	connReq, _ := http.ReadRequest(bufio.NewReader(strings.NewReader(strings.Join([]string{"CONNECT tunnel.example.com:443 HTTP/1.1", "Host: tunnel.example.com:443", "", ""}, "\r\n"))))
	do(connReq, "10.0.0.1:4")
	do(httptest.NewRequest(http.MethodGet, "http://cached.example.com/", nil), "10.0.0.99:5")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	do(httptest.NewRequest(http.MethodGet, "http://cached.example.com/wait?t=1", nil).WithContext(ctx), "10.0.0.2:6")

	got, _, _ := act.Query("pod-1", 0, 0)
	if len(got) != 5 || got[0].URL != "http://cached.example.com/pkg?v=1&a=2" || got[0].ResponseBytes != 7 || got[0].BackendURL != upstream.URL || got[0].PortalHeaders["X-Service-Portal-Cache"] != "hit-l1" {
		t.Fatalf("unexpected backend entry: %+v", got)
	}
	if len(got[1].PortalHeaders) == 0 || len(got[1].PortalHeaders) > maxPortalMetadataHeaders || got[2].Protocol != "https" || len(got[2].PortalHeaders) != 0 || got[3].Action != "deny" || got[4].URL != "tunnel.example.com:443" {
		t.Fatalf("unexpected entries: %+v", got[1:])
	}
	if ub, _, _ := act.Query("pod-unbound", 0, 0); len(ub) != 1 || ub[0].Action != "drop" || ub[0].URL != "http://cached.example.com/wait?t=1" {
		t.Fatalf("unexpected unbound entries: %+v", ub)
	}
}

func TestEgressHandler_ActivityTrailersAndUpgrade(t *testing.T) {
	crlf := "\r\n"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(brw, strings.Join([]string{"HTTP/1.1 101 Switching Protocols", "Connection: Upgrade", "Upgrade: websocket", "X-Service-Portal-Cache: bypass", "", ""}, crlf))
			_ = brw.Flush()
			return
		}
		w.Header().Set("Trailer", "X-Service-Portal-Cache, X-Keep")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body"))
		w.Header().Set("X-Service-Portal-Cache", "hit-trailer")
		w.Header().Set("X-Keep", "ok")
	}))
	defer upstream.Close()

	h, act := newActivityTestHandler(t, upstream.URL, upstream.Client().Transport)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/trail", nil)
	req.Host = "cached.example.com"
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /trail: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if _, leaked := resp.Trailer["X-Service-Portal-Cache"]; leaked || resp.Trailer.Get("X-Keep") != "ok" {
		t.Fatalf("unexpected trailers: %v", resp.Trailer)
	}

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, strings.Join([]string{"GET /ws?room=1 HTTP/1.1", "Host: cached.example.com", "Connection: Upgrade", "Upgrade: websocket", "", ""}, crlf))
	upResp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil || upResp.StatusCode != http.StatusSwitchingProtocols || upResp.Header.Get("X-Service-Portal-Cache") != "" {
		t.Fatalf("upgrade resp=%v err=%v", upResp, err)
	}
	_ = conn.Close()

	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if got, _, _ := act.Query("pod-1", 0, 0); len(got) == 2 {
			if got[0].PortalHeaders["X-Service-Portal-Cache"] != "hit-trailer" || got[1].StatusCode != http.StatusSwitchingProtocols || got[1].PortalHeaders["X-Service-Portal-Cache"] != "bypass" {
				t.Fatalf("unexpected trailer/upgrade activity: %+v", got)
			}
			return
		}
	}
	t.Fatal("timed out waiting for trailer and upgrade activity entries")
}

func TestEgressHandler_ActivityDNS(t *testing.T) {
	h, act := newActivityTestHandler(t, "http://127.0.0.1:1", nil)
	h.EvaluateQuery(t.Context(), "cached.example.com", dnsmessage.TypeA, parseRemoteAddr("10.0.0.1:5000"))
	h.EvaluateQuery(t.Context(), "evil.example.com", dnsmessage.TypeAAAA, parseRemoteAddr("10.0.0.1:5001"))
	h.EvaluateQuery(t.Context(), "cached.example.com", dnsmessage.TypeA, parseRemoteAddr("10.0.0.2:5002"))
	h.EvaluateQuery(t.Context(), "cached.example.com", dnsmessage.TypeA, parseRemoteAddr("10.0.0.99:5003"))

	if got, _, _ := act.Query("pod-1", 0, 0); len(got) != 2 || got[0].Action != "allow" || got[0].DNSType != "A" || got[1].Action != "nxdomain" || got[1].DNSType != "AAAA" || got[1].Reason == "" {
		t.Fatalf("unexpected pod-1 DNS entries: %+v", got)
	}
	if ub, _, _ := act.Query("pod-unbound", 0, 0); len(ub) != 1 || ub[0].Action != "drop" || ub[0].Protocol != "dns" {
		t.Fatalf("unexpected unbound DNS entries: %+v", ub)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
