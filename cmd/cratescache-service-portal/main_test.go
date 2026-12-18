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

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/httpcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
)

type testPortal struct{ h http.Handler }

func newTestPortal(t *testing.T, upstreamHandler http.HandlerFunc) *testPortal {
	t.Helper()
	upstream := httptest.NewTLSServer(upstreamHandler)
	t.Cleanup(upstream.Close)

	allow, err := pullthrough.ParseAllowlist([]string{"static.crates.io", "crates.io", "index.crates.io"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	cache, err := diskcache.New(diskcache.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("diskcache.New: %v", err)
	}
	tr := upstream.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "127.0.0.1"
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch strings.ToLower(addr) {
		case "static.crates.io:443", "crates.io:443", "index.crates.io:443":
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		default:
			return nil, fmt.Errorf("unexpected dial %q", addr)
		}
	}
	cfg := newConfig()
	cfg.AllowedHosts, cfg.Store, cfg.Transport = allow, pullthrough.DiskStore(cache), tr
	h, err := httpcache.NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return &testPortal{h: h}
}

func (p *testPortal) do(t *testing.T, method, host, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://portal"+path, nil).WithContext(t.Context())
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	p.h.ServeHTTP(rec, req)
	return rec
}

func TestCrateCachingAndAliasSharing(t *testing.T) {
	var staticHits, apiHits atomic.Int32
	var lastUA atomic.Value
	p := newTestPortal(t, func(w http.ResponseWriter, r *http.Request) {
		lastUA.Store(r.Header.Get("User-Agent"))
		if r.Host == "static.crates.io" {
			n := staticHits.Add(1)
			w.Header().Set("Cache-Control", "max-age=0")
			_, _ = fmt.Fprintf(w, "crate:%s:%d", r.URL.Path, n)
			return
		}
		n := apiHits.Add(1)
		if r.URL.Path == "/api/v1/crates/tokio/1.0.0/download" {
			http.Redirect(w, r, "https://static.crates.io/crates/tokio/tokio-1.0.0.crate", http.StatusFound)
			return
		}
		_, _ = fmt.Fprintf(w, "samehost-%d", n)
	})

	rec := p.do(t, http.MethodGet, "static.crates.io", "/crates/serde/serde-1.0.0.crate", nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || body != "crate:/crates/serde/serde-1.0.0.crate:1" || rec.Header().Get(pullthrough.CacheHeader) != pullthrough.CacheMiss || lastUA.Load() != defaultUserAgent {
		t.Fatalf("serde miss = (%d, %q, cache=%q, ua=%q)", rec.Code, body, rec.Header().Get(pullthrough.CacheHeader), lastUA.Load())
	}
	for _, tc := range []struct{ method, host, path string }{
		{http.MethodGet, "static.crates.io", "/crates/serde/serde-1.0.0.crate"},
		{http.MethodGet, "STATIC.CRATES.IO:443", "/crates/serde/serde-1.0.0.crate"},
		{http.MethodGet, "crates.io", "/api/v1/crates/serde/1.0.0/download"},
		{http.MethodHead, "crates.io", "/api/v1/crates/serde/1.0.0/download"},
	} {
		r := p.do(t, tc.method, tc.host, tc.path, nil)
		wantBody := body
		if tc.method == http.MethodHead {
			wantBody = ""
		}
		if r.Code != http.StatusOK || r.Body.String() != wantBody || r.Header().Get(pullthrough.CacheHeader) != "hit" || r.Header().Get("Content-Length") != fmt.Sprint(len(body)) {
			t.Fatalf("%s %s%s = (%d, %q, cl=%q, cache=%q)", tc.method, tc.host, tc.path, r.Code, r.Body.String(), r.Header().Get("Content-Length"), r.Header().Get(pullthrough.CacheHeader))
		}
	}
	if staticHits.Load() != 1 || apiHits.Load() != 0 {
		t.Fatalf("after serde hits: static=%d api=%d, want (1, 0)", staticHits.Load(), apiHits.Load())
	}

	r := p.do(t, http.MethodGet, "crates.io", "/api/v1/crates/tokio/1.0.0/download", map[string]string{"User-Agent": "cargo 1.85.0"})
	if r.Code != http.StatusOK || r.Body.String() != "crate:/crates/tokio/tokio-1.0.0.crate:2" || lastUA.Load() != "cargo 1.85.0" {
		t.Fatalf("tokio download = (%d, %q, ua=%q)", r.Code, r.Body.String(), lastUA.Load())
	}
	if hit := p.do(t, http.MethodGet, "static.crates.io", "/crates/tokio/tokio-1.0.0.crate", nil); hit.Code != http.StatusOK || hit.Body.String() != r.Body.String() || hit.Header().Get(pullthrough.CacheHeader) != "hit" {
		t.Fatalf("tokio static hit = (%d, %q, cache=%q)", hit.Code, hit.Body.String(), hit.Header().Get(pullthrough.CacheHeader))
	}
	r1 := p.do(t, http.MethodGet, "crates.io", "/api/v1/crates/samehost/1.0.0/download", nil)
	r2 := p.do(t, http.MethodGet, "crates.io", "/api/v1/crates/samehost/1.0.0/download", nil)
	if r1.Body.String() == r2.Body.String() || r2.Header().Get(pullthrough.CacheHeader) != pullthrough.CacheBypass {
		t.Fatalf("samehost download cached: %q vs %q (cache=%q)", r1.Body.String(), r2.Body.String(), r2.Header().Get(pullthrough.CacheHeader))
	}
}

func TestUpstreamErrorsAndHeadDefaultUA(t *testing.T) {
	var hits atomic.Int32
	var lastUA atomic.Value
	p := newTestPortal(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		lastUA.Store(r.Header.Get("User-Agent"))
		if r.URL.Path == "/crates/boom/boom-1.0.0.crate" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		http.NotFound(w, r)
	})

	for _, tc := range []struct {
		path string
		want int
	}{{"/crates/missing/missing-1.0.0.crate", http.StatusNotFound}, {"/crates/boom/boom-1.0.0.crate", http.StatusInternalServerError}} {
		before := hits.Load()
		c1 := p.do(t, http.MethodGet, "static.crates.io", tc.path, nil)
		c2 := p.do(t, http.MethodGet, "static.crates.io", tc.path, nil)
		if c1.Code != tc.want || c2.Code != tc.want || hits.Load()-before != 2 {
			t.Fatalf("%s = (%d, %d, hits=%d)", tc.path, c1.Code, c2.Code, hits.Load()-before)
		}
	}
	lastUA.Store("")
	if r := p.do(t, http.MethodHead, "static.crates.io", "/crates/missing/missing-1.0.0.crate", nil); r.Code != http.StatusNotFound || lastUA.Load() != defaultUserAgent {
		t.Fatalf("HEAD miss = (%d, ua=%q)", r.Code, lastUA.Load())
	}
}

func TestSparseIndexRevalidation(t *testing.T) {
	var hits, notModified atomic.Int32
	p := newTestPortal(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("ETag", `"v1"`)
		if r.Header.Get("If-None-Match") == `"v1"` {
			notModified.Add(1)
			w.Header().Set("Cache-Control", "max-age=60")
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Cache-Control", "max-age=0")
		_, _ = fmt.Fprintf(w, "index:%s", r.URL.Path)
	})

	r1 := p.do(t, http.MethodGet, "index.crates.io", "/se/rd/serde", nil)
	r2 := p.do(t, http.MethodGet, "index.crates.io", "/se/rd/serde", nil)
	r3 := p.do(t, http.MethodGet, "index.crates.io", "/se/rd/serde", nil)
	if r1.Body.String() != "index:/se/rd/serde" || r2.Body.String() != r1.Body.String() || r3.Body.String() != r1.Body.String() || r3.Header().Get(pullthrough.CacheHeader) != "hit" || hits.Load() != 2 || notModified.Load() != 1 {
		t.Fatalf("revalidation = (%q/%q/%q, cache=%q, hits=%d, 304s=%d)", r1.Body.String(), r2.Body.String(), r3.Body.String(), r3.Header().Get(pullthrough.CacheHeader), hits.Load(), notModified.Load())
	}
	for _, path := range []string{"/config.json", "/1/a", "/2/cc", "/3/l/log"} {
		if r := p.do(t, http.MethodGet, "index.crates.io", path, nil); r.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, r.Code)
		}
	}
}

func TestRejectedMethodsAndRoutes(t *testing.T) {
	p := newTestPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected upstream request: %s %s%s", r.Method, r.Host, r.URL.RequestURI())
		http.Error(w, "unexpected", http.StatusInternalServerError)
	})

	for _, method := range []string{http.MethodPut, http.MethodPost, http.MethodDelete} {
		if r := p.do(t, method, "crates.io", "/api/v1/crates/new", nil); r.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s = %d, want 405", method, r.Code)
		}
	}
	for _, tc := range []struct {
		host, path string
		hdr        map[string]string
	}{
		{"evil.example.com", "/crates/serde/serde-1.0.0.crate", nil},
		{"static.crates.io:8443", "/crates/serde/serde-1.0.0.crate", nil},
		{"crates.io", "/api/v1/crates/serde", map[string]string{"Authorization": "Bearer secret"}},
		{"crates.io", "/api/v1/crates/serde/1.0.0/yank", nil},
		{"crates.io", "/api/v1/crates/serde/1.0.0/download?q=1", nil},
		{"static.crates.io", "/crates/serde/other-1.0.0.crate", nil},
		{"static.crates.io", "/crates/serde/serde-1.0.0.crate?q=1", nil},
		{"static.crates.io", "/crates/%2e%2e/%2e%2e-1.0.0.crate", nil},
		{"index.crates.io", "/ab/cd/serde", nil},
		{"index.crates.io", "/1/ab", nil},
		{"index.crates.io", "/2/..", nil},
		{"index.crates.io", "/se/rd/serde?v=1", nil},
	} {
		if r := p.do(t, http.MethodGet, tc.host, tc.path, tc.hdr); r.Code != http.StatusForbidden {
			t.Fatalf("GET %s%s = %d, want 403", tc.host, tc.path, r.Code)
		}
	}
}
