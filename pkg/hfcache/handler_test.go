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

package hfcache

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
)

const (
	commitA = "1111111111111111111111111111111111111111"
	commitB = "2222222222222222222222222222222222222222"
	etag1   = `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`
	etag2   = `"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"`
)

type testEnv struct {
	handler *Handler
	now     *time.Time
}

func newTestEnv(t *testing.T, allow []string, hosts map[string]http.Handler, customize func(*Config, *diskcache.Config)) *testEnv {
	t.Helper()

	hostAddrs := make(map[string]string, len(hosts))
	for host, h := range hosts {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		hostAddrs[strings.ToLower(host)] = srv.Listener.Addr().String()
	}

	var cacheCfg diskcache.Config
	cacheCfg.InitDefaults()
	cacheCfg.Dir = t.TempDir()

	allowed, err := pullthrough.ParseAllowlist(allow)
	if err != nil {
		t.Fatalf("ParseAllowlist(%v): %v", allow, err)
	}

	var cfg Config
	cfg.InitDefaults()
	cfg.AllowedHosts = allowed
	cfg.UpstreamScheme = "http"
	cfg.Client.AllowPrivateIPs = true
	if customize != nil {
		customize(&cfg, &cacheCfg)
	}

	dc, err := diskcache.New(cacheCfg)
	if err != nil {
		t.Fatalf("diskcache.New: %v", err)
	}
	cfg.Store = pullthrough.DiskStore(dc)

	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	if len(hostAddrs) > 0 {
		tr := h.client.Transport.(*http.Transport).Clone()
		origDial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if host, _, err := net.SplitHostPort(addr); err == nil {
				if mapped, ok := hostAddrs[strings.ToLower(host)]; ok {
					return origDial(ctx, network, mapped)
				}
			}
			return origDial(ctx, network, addr)
		}
		h.client.Transport = tr
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	return &testEnv{handler: h, now: &now}
}

func doReq(h http.Handler, method, host, rawPath string, hdr http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+host+rawPath, nil)
	req.Host = host
	for k, vals := range hdr {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestNewHandlerValidation(t *testing.T) {
	allowed, _ := pullthrough.ParseAllowlist([]string{"huggingface.co"})
	dc, err := diskcache.New(diskcache.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("diskcache.New: %v", err)
	}
	store := pullthrough.DiskStore(dc)

	tests := []struct {
		name string
		mod  func(*Config)
	}{
		{name: "nil store", mod: func(c *Config) { c.Store = nil }},
		{name: "nil allowlist", mod: func(c *Config) { c.AllowedHosts = nil }},
		{name: "invalid scheme", mod: func(c *Config) { c.UpstreamScheme = "ftp" }},
		{name: "negative ref TTL", mod: func(c *Config) { c.RefTTL = -time.Second }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			cfg.InitDefaults()
			cfg.AllowedHosts = allowed
			cfg.Store = store
			tc.mod(&cfg)
			if _, err := NewHandler(cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestMethodAndHostGating(t *testing.T) {
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{"huggingface.co": hub}, nil)

	rec := doReq(env.handler, http.MethodPost, "huggingface.co", "/api/models/gpt2", nil)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST got %d Allow=%q, want 405 GET, HEAD", rec.Code, rec.Header().Get("Allow"))
	}

	rec = doReq(env.handler, http.MethodHead, "evil.example.com", "/gpt2/resolve/main/config.json", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed host got %d, want 403", rec.Code)
	}

	emptyEnv := newTestEnv(t, nil, map[string]http.Handler{"huggingface.co": hub}, nil)
	rec = doReq(emptyEnv.handler, http.MethodGet, "huggingface.co", "/api/models/gpt2", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("empty allowlist got %d, want 403", rec.Code)
	}

	rec = doReq(env.handler, http.MethodGet, "HuggingFace.CO:80", "/api/models/gpt2", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("normalized allowed host got %d, want 200", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "http://huggingface.co/api", nil)
	req.Host = "huggingface.co"
	req.URL.Opaque = "opaque:path"
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("opaque URL got %d, want 400", rec.Code)
	}
}

func TestSSRFBlocksPrivateIPs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	env := newTestEnv(t, []string{"localhost"}, nil, func(cfg *Config, _ *diskcache.Config) {
		cfg.Client.AllowPrivateIPs = false
	})
	rec := doReq(env.handler, http.MethodHead, "localhost:"+port, "/gpt2/resolve/main/config.json", nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("loopback upstream with AllowPrivateIPs=false got %d, want 502", rec.Code)
	}
}

func TestParseResolveAndNonCanonicalPaths(t *testing.T) {
	tests := []struct {
		path    string
		wantRev string
		wantOK  bool
	}{
		{"/gpt2/resolve/main/config.json", "main", true},
		{"/meta-llama/Llama-3/resolve/main/sub/weights.safetensors", "main", true},
		{"/datasets/squad/resolve/main/train.parquet", "main", true},
		{"/datasets/HuggingFaceFW/fineweb/resolve/main/data/000.parquet", "main", true},
		{"/spaces/demo/resolve/main/app.py", "main", true},
		{"/spaces/gradio/demo/resolve/main/app.py", "main", true},
		{"/org/repo/resolve/refs%2Fpr%2F1/file%20name.bin", "refs%2Fpr%2F1", true},
		{"/", "", false},
		{"/api/models/gpt2", "", false},
		{"/api/resolve/main/file.txt", "", false},
		{"/datasets/resolve/main/file.txt", "", false},
		{"/org/repo/raw/main/file.txt", "", false},
		{"/org/repo/resolve/main/", "", false},
		{"/org/repo/resolve//file.txt", "", false},
		{"/org/repo/resolve/main/..%2Fsecret", "", false},
		{"/org/repo/resolve/..%2Fmain/file.txt", "", false},
		{"/org/repo/resolve/main/sub/../secret", "", false},
		{"/datasets%2Ffoo/resolve/main/file.txt", "", false},
	}
	for _, tc := range tests {
		rev, ok := parseResolve(tc.path)
		if ok != tc.wantOK || rev != tc.wantRev {
			t.Errorf("parseResolve(%q) = (%q, %v), want (%q, %v)", tc.path, rev, ok, tc.wantRev, tc.wantOK)
		}
	}

	// Non-canonical and traversal paths must pass straight through ServeHTTP without synthetic 301s.
	var hits atomic.Int32
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("X-Upstream-Seen", r.URL.EscapedPath())
		w.WriteHeader(http.StatusNotFound)
	})
	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{"huggingface.co": hub}, nil)
	nonCanonical := []string{
		"/org/repo/resolve/main/..%2Fsecret",
		"/org/repo/resolve/..%2Fmain/file.txt",
		"/org/repo/resolve//file.txt",
		"/org/repo/resolve/main/sub/../secret",
		"/api/foo//bar",
	}
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		for _, p := range nonCanonical {
			before := hits.Load()
			rec := doReq(env.handler, method, "huggingface.co", p, nil)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s %s got %d (Location=%q), want direct upstream 404 without synthetic 301",
					method, p, rec.Code, rec.Header().Get("Location"))
			}
			if hits.Load() != before+1 {
				t.Fatalf("%s %s did not reach upstream directly", method, p)
			}
		}
	}
}

func TestHeadResolveCachingAndHeaders(t *testing.T) {
	var hubHeads, cdnHits atomic.Int32
	cdn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hubHeads.Add(1)
		w.Header().Set("X-Repo-Commit", strings.ToUpper(commitA))
		w.Header().Set("X-Linked-ETag", etag1)
		w.Header().Set("X-Linked-Size", "4096")
		w.Header().Set("X-Xet-Hash", "xet-hash-value")
		w.Header().Set("X-Xet-Access-Token", "xet-secret")
		w.Header().Set("Link", `<https://cas-server.xethub.hf.co/auth>; rel="xet-auth"`)
		w.Header().Set("Set-Cookie", "session=drop")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Location", "http://cdn-lfs.hf.co/blobs/1?sig=ephemeral")
		w.WriteHeader(http.StatusFound)
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
		"huggingface.co": hub,
		"cdn-lfs.hf.co":  cdn,
	}, nil)

	// Cold HEAD resolves metadata without touching CDN and suppresses Location/Xet/Set-Cookie headers.
	rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/meta-llama/Llama-3/resolve/main/model.safetensors", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("cold HEAD status = %d, want 200", rec.Code)
	}
	if hubHeads.Load() != 1 || cdnHits.Load() != 0 {
		t.Fatalf("cold HEAD counts: hubHeads=%d cdnHits=%d, want 1, 0", hubHeads.Load(), cdnHits.Load())
	}
	assertHeadHeaders(t, rec.Header(), commitA, etag1, "4096", "application/octet-stream")

	// Warm HEAD hits cache with 0 upstream requests.
	rec = doReq(env.handler, http.MethodHead, "huggingface.co", "/meta-llama/Llama-3/resolve/main/model.safetensors", nil)
	if rec.Code != http.StatusOK || hubHeads.Load() != 1 {
		t.Fatalf("warm HEAD = %d heads=%d, want 200, 1", rec.Code, hubHeads.Load())
	}
	assertHeadHeaders(t, rec.Header(), commitA, etag1, "4096", "application/octet-stream")

	// Conditional HEAD with matching ETag returns 304 without upstream hit.
	rec = doReq(env.handler, http.MethodHead, "huggingface.co", "/meta-llama/Llama-3/resolve/main/model.safetensors", http.Header{
		"If-None-Match": {etag1},
	})
	if rec.Code != http.StatusNotModified || rec.Header().Get("X-Repo-Commit") != commitA || hubHeads.Load() != 1 {
		t.Fatalf("conditional HEAD = %d commit=%q heads=%d, want 304 %q 1", rec.Code, rec.Header().Get("X-Repo-Commit"), hubHeads.Load(), commitA)
	}
}

func assertHeadHeaders(t *testing.T, hdr http.Header, wantCommit, wantETag, wantSize, wantCT string) {
	t.Helper()
	if got := hdr.Get("X-Repo-Commit"); got != wantCommit {
		t.Fatalf("X-Repo-Commit = %q, want %q", got, wantCommit)
	}
	if got := hdr.Get("ETag"); got != wantETag {
		t.Fatalf("ETag = %q, want %q", got, wantETag)
	}
	if got := hdr.Get("Content-Length"); got != wantSize {
		t.Fatalf("Content-Length = %q, want %q", got, wantSize)
	}
	if got := hdr.Get("Accept-Ranges"); got != "bytes" {
		t.Fatalf("Accept-Ranges = %q, want bytes", got)
	}
	if got := hdr.Get("Content-Type"); got != wantCT {
		t.Fatalf("Content-Type = %q, want %q", got, wantCT)
	}
	for _, forbidden := range []string{"Location", "Set-Cookie", "X-Linked-Etag", "X-Linked-Size", "X-Xet-Hash", "X-Xet-Access-Token", "Link"} {
		if got := hdr.Get(forbidden); got != "" {
			t.Fatalf("%s should be suppressed, got %q", forbidden, got)
		}
	}
}

func TestAllRepoPathPatternsAndWeakETag(t *testing.T) {
	var heads atomic.Int32
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		heads.Add(1)
		w.Header().Set("X-Repo-Commit", commitA)
		if strings.Contains(r.URL.Path, "weak.txt") {
			w.Header().Set("ETag", `W/"weak"`)
		} else {
			w.Header().Set("ETag", etag1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "128")
		w.WriteHeader(http.StatusOK)
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{"huggingface.co": hub}, nil)
	paths := []string{
		"/gpt2/resolve/main/config.json",
		"/openai-community/gpt2/resolve/main/sub/tokenizer.json",
		"/datasets/squad/resolve/main/train.parquet",
		"/datasets/HuggingFaceFW/fineweb/resolve/main/data/000.parquet",
		"/spaces/demo/resolve/main/app.py",
		"/spaces/gradio/demo/resolve/main/app.py",
		"/org/repo/resolve/refs%2Fpr%2F1/file.txt",
		"/org/repo/resolve/main/weak.txt",
	}
	for _, p := range paths {
		before := heads.Load()
		rec1 := doReq(env.handler, http.MethodHead, "huggingface.co", p, nil)
		rec2 := doReq(env.handler, http.MethodHead, "huggingface.co", p, nil)
		if rec1.Code != http.StatusOK || rec2.Code != http.StatusOK {
			t.Fatalf("%s: rec1=%d rec2=%d", p, rec1.Code, rec2.Code)
		}
		if heads.Load() != before+1 {
			t.Fatalf("%s: expected 1 upstream HEAD, got %d", p, heads.Load()-before)
		}
		wantETag := etag1
		if strings.Contains(p, "weak.txt") {
			wantETag = ""
		}
		assertHeadHeaders(t, rec2.Header(), commitA, wantETag, "128", "application/json")
	}
}

func TestMutableRefTTLZeroAndImmutableCommit(t *testing.T) {
	var mu sync.Mutex
	curCommit, curETag, curSize := commitA, etag1, 100
	var heads atomic.Int32

	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		heads.Add(1)
		mu.Lock()
		c, e, sz := curCommit, curETag, curSize
		mu.Unlock()
		if !strings.Contains(r.URL.Path, commitB) {
			w.Header().Set("X-Repo-Commit", c)
		}
		w.Header().Set("X-Linked-ETag", e)
		w.Header().Set("X-Linked-Size", fmt.Sprintf("%d", sz))
		w.Header().Set("Location", "http://cdn-lfs.hf.co/obj")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{"huggingface.co": hub}, func(cfg *Config, _ *diskcache.Config) {
		cfg.RefTTL = 2 * time.Minute
	})

	// Mutable ref caches within TTL and revalidates after expiry.
	rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
	assertHeadHeaders(t, rec.Header(), commitA, etag1, "100", "application/octet-stream")
	*env.now = env.now.Add(1 * time.Minute)
	doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
	if heads.Load() != 1 {
		t.Fatalf("within TTL heads = %d, want 1", heads.Load())
	}

	mu.Lock()
	curCommit, curETag, curSize = commitB, etag2, 200
	mu.Unlock()
	*env.now = env.now.Add(2 * time.Minute)
	rec = doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
	assertHeadHeaders(t, rec.Header(), commitB, etag2, "200", "application/octet-stream")
	if heads.Load() != 2 {
		t.Fatalf("after expiry heads = %d, want 2", heads.Load())
	}

	// RefTTL == 0 must not be overwritten: mutable refs revalidate every time, immutable commits stay cached.
	zeroEnv := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{"huggingface.co": hub}, func(cfg *Config, _ *diskcache.Config) {
		cfg.RefTTL = 0
	})
	if zeroEnv.handler.cfg.RefTTL != 0 {
		t.Fatalf("NewHandler overwrote RefTTL=0 to %v", zeroEnv.handler.cfg.RefTTL)
	}
	before := heads.Load()
	doReq(zeroEnv.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
	doReq(zeroEnv.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
	if heads.Load() != before+2 {
		t.Fatalf("RefTTL=0 mutable ref heads = %d, want 2", heads.Load()-before)
	}

	// Immutable 40-hex commit SHA caches permanently even with RefTTL=0 and missing X-Repo-Commit header.
	before = heads.Load()
	r1 := doReq(zeroEnv.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/"+commitB+"/model.bin", nil)
	*zeroEnv.now = zeroEnv.now.Add(24 * time.Hour)
	r2 := doReq(zeroEnv.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/"+commitB+"/model.bin", nil)
	if heads.Load() != before+1 {
		t.Fatalf("RefTTL=0 immutable commit heads = %d, want 1", heads.Load()-before)
	}
	assertHeadHeaders(t, r1.Header(), commitB, etag2, "200", "application/octet-stream")
	assertHeadHeaders(t, r2.Header(), commitB, etag2, "200", "application/octet-stream")
}

func TestUnvalidatedCommitBypassesCache(t *testing.T) {
	tests := []struct {
		name   string
		commit string
	}{
		{name: "missing commit", commit: ""},
		{name: "non-hex commit", commit: "not-a-valid-commit-sha"},
		{name: "traversal commit", commit: "../evil"},
		{name: "short hex commit", commit: commitA[:39]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var heads atomic.Int32
			hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				heads.Add(1)
				if tc.commit != "" {
					w.Header().Set("X-Repo-Commit", tc.commit)
				}
				w.Header().Set("X-Linked-ETag", etag1)
				w.Header().Set("X-Linked-Size", "512")
				w.Header().Set("Location", "http://cdn-lfs.hf.co/unvalidated")
				w.WriteHeader(http.StatusFound)
			})
			env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{"huggingface.co": hub}, nil)

			for range 2 {
				rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/file.bin", nil)
				if rec.Code != http.StatusFound || rec.Header().Get("Location") != "http://cdn-lfs.hf.co/unvalidated" {
					t.Fatalf("got %d Location=%q, want 302 passthrough", rec.Code, rec.Header().Get("Location"))
				}
			}
			// Each request attempts resolveRef + direct fallback because invalid commit is never cached.
			if heads.Load() != 4 {
				t.Fatalf("upstream heads = %d, want 4 (no caching on invalid commit)", heads.Load())
			}
		})
	}
}

func TestSingleflightHeadDeduplication(t *testing.T) {
	var heads atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})

	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if heads.Add(1) == 1 {
			close(entered)
			<-release
		}
		w.Header().Set("X-Repo-Commit", commitA)
		w.Header().Set("ETag", etag1)
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusOK)
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{"huggingface.co": hub}, nil)
	const n = 5
	results := make([]*httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/shared.bin", nil)
		}(i)
	}
	<-entered
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()

	if heads.Load() != 1 {
		t.Fatalf("singleflight heads = %d, want 1", heads.Load())
	}
	for i, rec := range results {
		if rec.Code != http.StatusOK || rec.Header().Get("X-Repo-Commit") != commitA || rec.Header().Get("ETag") != etag1 {
			t.Fatalf("waiter %d: code=%d commit=%q etag=%q", i, rec.Code, rec.Header().Get("X-Repo-Commit"), rec.Header().Get("ETag"))
		}
	}
}

func TestAuthBypassAndPassthrough(t *testing.T) {
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			if r.URL.Path == "/org/repo/resolve/main/gated" {
				w.Header().Set("X-Repo-Commit", commitB)
				w.Header().Set("ETag", etag2)
				w.Header().Set("Content-Length", "20")
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("X-Repo-Commit", commitB)
			w.Header().Set("Location", "http://cdn-lfs.hf.co/private-signed")
			w.Header().Set("X-Xet-Hash", "keep-on-auth")
			w.WriteHeader(http.StatusFound)
			return
		}
		switch r.URL.Path {
		case "/api/models/gpt2":
			w.Header().Set("X-Hub-Header", "api-val")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"gpt2"}`))
		case "/org/repo/resolve/main/gated":
			w.WriteHeader(http.StatusUnauthorized)
		case "/org/repo/resolve/main/nostore":
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Repo-Commit", commitA)
			w.Header().Set("X-Linked-ETag", etag1)
			w.Header().Set("X-Linked-Size", "6")
			w.Header().Set("Location", "http://cdn-lfs.hf.co/nostore")
			w.WriteHeader(http.StatusFound)
		case "/org/repo/resolve/main/renamed":
			w.Header().Set("Location", "/new-org/repo/resolve/main/renamed")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/org/repo/resolve/main/nosize":
			w.Header().Set("X-Repo-Commit", commitA)
			w.Header().Set("X-Linked-ETag", etag2)
			w.Header().Set("Location", "http://cdn-lfs.hf.co/nosize")
			w.WriteHeader(http.StatusFound)
		default:
			if r.URL.RawQuery != "" {
				w.Header().Set("Content-Disposition", "attachment")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.Header().Set("X-Repo-Commit", commitA)
			w.Header().Set("ETag", etag1)
			w.Header().Set("Content-Length", "6")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("public"))
			}
		}
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{"huggingface.co": hub}, nil)

	// Warm public HEAD cache first.
	pub := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/file.bin", nil)
	if pub.Code != http.StatusOK {
		t.Fatalf("public HEAD = %d", pub.Code)
	}

	// Authorization and Cookie requests bypass shared cache and preserve redirects + Hub headers.
	for _, hdr := range []http.Header{
		{"Authorization": {"Bearer hf_secret"}},
		{"Cookie": {"session=abc"}},
	} {
		rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/file.bin", hdr)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "http://cdn-lfs.hf.co/private-signed" || rec.Header().Get("X-Xet-Hash") != "keep-on-auth" {
			t.Fatalf("auth HEAD got %d Location=%q X-Xet-Hash=%q", rec.Code, rec.Header().Get("Location"), rec.Header().Get("X-Xet-Hash"))
		}
	}

	// Authenticated 200 HEAD must not populate shared cache for unauthenticated callers.
	if rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/gated", http.Header{"Authorization": {"Bearer hf_secret"}}); rec.Code != http.StatusOK {
		t.Fatalf("auth gated = %d", rec.Code)
	}
	if rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/gated", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anon gated = %d, want 401", rec.Code)
	}

	// GET on /resolve/ (Part 1), /api/..., query-bearing /resolve/, and non-cacheable HEADs pass through directly.
	if rec := doReq(env.handler, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/file.bin", nil); rec.Code != http.StatusOK || rec.Body.String() != "public" {
		t.Fatalf("GET passthrough = %d %q", rec.Code, rec.Body.String())
	}
	if rec := doReq(env.handler, http.MethodGet, "huggingface.co", "/api/models/gpt2", nil); rec.Code != http.StatusOK || rec.Header().Get("X-Hub-Header") != "api-val" {
		t.Fatalf("/api passthrough = %d hdr=%q", rec.Code, rec.Header().Get("X-Hub-Header"))
	}
	if rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/file.bin?download=true", nil); rec.Code != http.StatusFound || rec.Header().Get("Content-Disposition") != "attachment" {
		t.Fatalf("query passthrough = %d cd=%q", rec.Code, rec.Header().Get("Content-Disposition"))
	}
	if rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/nostore", nil); rec.Code != http.StatusFound || rec.Header().Get("Location") != "http://cdn-lfs.hf.co/nostore" {
		t.Fatalf("no-store passthrough = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/renamed", nil); rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "/new-org/repo/resolve/main/renamed" {
		t.Fatalf("rename 307 passthrough = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := doReq(env.handler, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/nosize", nil); rec.Code != http.StatusFound || rec.Header().Get("Location") != "http://cdn-lfs.hf.co/nosize" {
		t.Fatalf("nosize HEAD passthrough = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestStrongETagAndCommitSHA(t *testing.T) {
	etagTests := []struct {
		in, want string
	}{
		{`"abc123"`, `"abc123"`},
		{`  "abc123"  `, `"abc123"`},
		{`abc123`, `"abc123"`},
		{`W/"abc123"`, ``},
		{`w/"abc123"`, ``},
		{`""`, ``},
		{`"abc`, ``},
		{`abc"`, ``},
		{`"a"b"`, ``},
		{`bad etag`, ``},
		{``, ``},
	}
	for _, tc := range etagTests {
		if got := strongETag(tc.in); got != tc.want {
			t.Errorf("strongETag(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if !isCommitSHA(commitA) || !isCommitSHA("ABCDEF0123456789abcdef0123456789abcdef01") {
		t.Fatalf("expected valid 40-hex commit SHAs")
	}
	for _, bad := range []string{"main", "v1.0", commitA + "0", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"} {
		if isCommitSHA(bad) {
			t.Errorf("isCommitSHA(%q) = true, want false", bad)
		}
	}
}
