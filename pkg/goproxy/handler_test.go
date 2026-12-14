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

package goproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestProxyWithConfig(t *testing.T, upstream http.Handler, customize func(*Config)) (*httptest.Server, *time.Time) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)

	now := time.Now().Truncate(time.Second)
	var cfg Config
	cfg.InitDefaults()
	cfg.UpstreamURL = up.URL
	cfg.CacheDir = t.TempDir()
	if customize != nil {
		customize(&cfg)
	}
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	h.retryDelay = time.Millisecond
	h.now = func() time.Time { return now }

	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	return proxySrv, &now
}

func newTestProxy(t *testing.T, upstream http.Handler, mutableTTL time.Duration) (*httptest.Server, *time.Time) {
	t.Helper()
	return newTestProxyWithConfig(t, upstream, func(cfg *Config) {
		if mutableTTL > 0 {
			cfg.MutableTTL = mutableTTL
		}
	})
}

func doReq(t *testing.T, method, url string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		t.Fatalf("reading response body: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("closing response body: %v", closeErr)
	}
	return resp.StatusCode, resp.Header, string(body)
}

func TestClassifyPathAndInvalidRejection(t *testing.T) {
	for _, tc := range []struct {
		path      string
		cacheable bool
		mutable   bool
		ct        string
	}{
		{"/example.com/mod/@v/v1.0.0.info", true, false, "application/json"},
		{"/example.com/mod/@v/v1.0.0.mod", true, false, "text/plain; charset=utf-8"},
		{"/example.com/mod/@v/v1.0.0.zip", true, false, "application/zip"},
		{"/example.com/mod/@v/list", true, true, "text/plain; charset=utf-8"},
		{"/example.com/mod/@latest", true, true, "application/json"},
		{"/@latest", false, false, ""},
		{"/@v/list", false, false, ""},
		{"/@v/v1.0.0.zip", false, false, ""},
		{"/example.com/mod/@v/.zip", false, false, ""},
		{"/example.com/mod/@v/.mod", false, false, ""},
		{"/example.com/mod/@v/.info", false, false, ""},
		{"/example.com/mod/@v/sub/v1.0.0.zip", false, false, ""},
		{"/example.com/mod/@v/v1.0.0.txt", false, false, ""},
		{"/example.com/mod/README", false, false, ""},
	} {
		gotCacheable, gotMutable, gotCT := classifyPath(tc.path)
		if gotCacheable != tc.cacheable || (tc.cacheable && (gotMutable != tc.mutable || gotCT != tc.ct)) {
			t.Errorf("classifyPath(%q) = (%v, %v, %q), want (%v, %v, %q)",
				tc.path, gotCacheable, gotMutable, gotCT, tc.cacheable, tc.mutable, tc.ct)
		}
	}

	for _, badURL := range []string{"", "ftp://proxy.golang.org", "https://", "://bad"} {
		var cfg Config
		cfg.InitDefaults()
		cfg.UpstreamURL = badURL
		cfg.CacheDir = t.TempDir()
		if _, err := NewHandler(cfg); err == nil {
			t.Errorf("NewHandler accepted invalid UpstreamURL %q, want error", badURL)
		}
	}

	// Non-cacheable paths and requests with query parameters bypass the cache.
	var hits atomic.Int32
	srv, _ := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if _, err := io.WriteString(w, "direct"); err != nil {
			t.Errorf("upstream write: %v", err)
		}
	}), 5*time.Minute)

	for _, p := range []string{
		"/example.com/mod/@v/v1.0.0.txt",
		"/example.com/mod/@v/v1.0.0.info?bypass=1",
	} {
		before := hits.Load()
		for range 2 {
			code, _, body := doReq(t, http.MethodGet, srv.URL+p)
			if code != http.StatusOK || body != "direct" {
				t.Fatalf("GET %s = (%d, %q), want (200, direct)", p, code, body)
			}
		}
		if got := hits.Load() - before; got != 2 {
			t.Fatalf("non-cacheable GET %s hits = %d, want 2", p, got)
		}
	}
}

func TestMutableTTLExpiry(t *testing.T) {
	var hits atomic.Int32
	var version atomic.Int32
	version.Store(1)

	const (
		listV1   = "v1.0.0"
		listV2   = "v1.0.0,v1.1.0"
		latestV1 = `{"Version":"v1.0.0"}`
		latestV2 = `{"Version":"v1.1.0"}`
	)

	srv, now := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		v := version.Load()
		var body string
		if r.URL.Path == "/example.com/mod/@latest" {
			if v == 1 {
				body = latestV1
			} else {
				body = latestV2
			}
		} else {
			if v == 1 {
				body = listV1
			} else {
				body = listV2
			}
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Errorf("upstream write: %v", err)
		}
	}), 10*time.Second)

	for _, tc := range []struct {
		path  string
		want1 string
		want2 string
	}{
		{"/example.com/mod/@v/list", listV1, listV2},
		{"/example.com/mod/@latest", latestV1, latestV2},
	} {
		version.Store(1)
		before := hits.Load()

		code, _, body := doReq(t, http.MethodGet, srv.URL+tc.path)
		if code != http.StatusOK || body != tc.want1 {
			t.Fatalf("first GET %s = (%d, %q), want (200, %q)", tc.path, code, body, tc.want1)
		}

		// Repeated hits within TTL serve from cache and must not extend expiry.
		version.Store(2)
		for range 2 {
			*now = now.Add(4 * time.Second)
			code, _, body = doReq(t, http.MethodGet, srv.URL+tc.path)
			if code != http.StatusOK || body != tc.want1 {
				t.Fatalf("within-TTL GET %s = (%d, %q), want (200, %q)", tc.path, code, body, tc.want1)
			}
		}
		if got := hits.Load() - before; got != 1 {
			t.Fatalf("within-TTL hits for %s = %d, want 1", tc.path, got)
		}

		// 11s since initial write (3s since last hit): must expire and re-fetch.
		*now = now.Add(3 * time.Second)
		code, _, body = doReq(t, http.MethodGet, srv.URL+tc.path)
		if code != http.StatusOK || body != tc.want2 {
			t.Fatalf("expired GET %s = (%d, %q), want (200, %q)", tc.path, code, body, tc.want2)
		}
		code, _, body = doReq(t, http.MethodGet, srv.URL+tc.path)
		if code != http.StatusOK || body != tc.want2 {
			t.Fatalf("re-cached GET %s = (%d, %q), want (200, %q)", tc.path, code, body, tc.want2)
		}
		if got := hits.Load() - before; got != 2 {
			t.Fatalf("post-expiry hits for %s = %d, want 2", tc.path, got)
		}
	}
}

func TestRetryOnTransientUpstreamErrors(t *testing.T) {
	t.Run("5xx recovers", func(t *testing.T) {
		var hits atomic.Int32
		srv, _ := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) < 3 {
				http.Error(w, "temporary failure", http.StatusServiceUnavailable)
				return
			}
			if _, err := io.WriteString(w, "module ok"); err != nil {
				t.Errorf("upstream write: %v", err)
			}
		}), 5*time.Minute)

		code, _, body := doReq(t, http.MethodGet, srv.URL+"/example.com/mod/@v/v1.0.0.mod")
		if code != http.StatusOK || body != "module ok" {
			t.Fatalf("GET = (%d, %q), want (200, module ok)", code, body)
		}
		if got := hits.Load(); got != 3 {
			t.Fatalf("upstream hits = %d, want 3", got)
		}
		// Recovered response must now be cached.
		code, _, body = doReq(t, http.MethodGet, srv.URL+"/example.com/mod/@v/v1.0.0.mod")
		if code != http.StatusOK || body != "module ok" || hits.Load() != 3 {
			t.Fatalf("cached GET = (%d, %q, hits=%d), want cached 200", code, body, hits.Load())
		}
	})

	t.Run("connection drop EOF recovers", func(t *testing.T) {
		var hits atomic.Int32
		srv, _ := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Errorf("ResponseWriter does not implement http.Hijacker")
					return
				}
				conn, _, err := hj.Hijack()
				if err != nil {
					t.Errorf("Hijack: %v", err)
					return
				}
				if err := conn.Close(); err != nil {
					t.Errorf("closing hijacked conn: %v", err)
				}
				return
			}
			if _, err := io.WriteString(w, `{"Version":"v1.0.0"}`); err != nil {
				t.Errorf("upstream write: %v", err)
			}
		}), 5*time.Minute)

		code, _, body := doReq(t, http.MethodGet, srv.URL+"/example.com/mod/@v/v1.0.0.info")
		if code != http.StatusOK || body != `{"Version":"v1.0.0"}` {
			t.Fatalf("GET = (%d, %q), want 200", code, body)
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("upstream hits = %d, want 2", got)
		}
	})

	t.Run("partial body EOF recovers", func(t *testing.T) {
		var hits atomic.Int32
		srv, _ := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(http.StatusOK)
				if _, err := io.WriteString(w, "partial"); err != nil {
					t.Errorf("partial write: %v", err)
				}
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				panic(http.ErrAbortHandler)
			}
			if _, err := io.WriteString(w, "complete-zip"); err != nil {
				t.Errorf("upstream write: %v", err)
			}
		}), 5*time.Minute)

		code, _, body := doReq(t, http.MethodGet, srv.URL+"/example.com/mod/@v/v1.0.0.zip")
		if code != http.StatusOK || body != "complete-zip" {
			t.Fatalf("GET = (%d, %q), want (200, complete-zip)", code, body)
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("upstream hits = %d, want 2", got)
		}
	})
}

func TestPartialAndFailedResponsesNotCached(t *testing.T) {
	t.Run("404 not retried and not cached", func(t *testing.T) {
		var hits atomic.Int32
		srv, _ := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Error(w, "not found", http.StatusNotFound)
		}), 5*time.Minute)

		code, _, _ := doReq(t, http.MethodGet, srv.URL+"/example.com/missing/@v/v1.0.0.info")
		if code != http.StatusNotFound || hits.Load() != 1 {
			t.Fatalf("first 404 = (%d, hits=%d), want (404, 1)", code, hits.Load())
		}
		code, _, _ = doReq(t, http.MethodGet, srv.URL+"/example.com/missing/@v/v1.0.0.info")
		if code != http.StatusNotFound || hits.Load() != 2 {
			t.Fatalf("second 404 = (%d, hits=%d), want (404, 2)", code, hits.Load())
		}
	})

	t.Run("persistent 500 not cached", func(t *testing.T) {
		var hits atomic.Int32
		srv, _ := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Error(w, "boom", http.StatusInternalServerError)
		}), 5*time.Minute)

		code, _, _ := doReq(t, http.MethodGet, srv.URL+"/example.com/fail/@v/v1.0.0.mod")
		if code != http.StatusInternalServerError || hits.Load() != maxAttempts {
			t.Fatalf("500 = (%d, hits=%d), want (500, %d)", code, hits.Load(), maxAttempts)
		}
		code, _, _ = doReq(t, http.MethodGet, srv.URL+"/example.com/fail/@v/v1.0.0.mod")
		if code != http.StatusInternalServerError || hits.Load() != 2*maxAttempts {
			t.Fatalf("second 500 = (%d, hits=%d), want (500, %d)", code, hits.Load(), 2*maxAttempts)
		}
	})

	t.Run("persistent partial body not cached", func(t *testing.T) {
		var hits atomic.Int32
		srv, _ := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			if _, err := io.WriteString(w, "short"); err != nil {
				t.Errorf("partial write: %v", err)
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			panic(http.ErrAbortHandler)
		}), 5*time.Minute)

		code, _, _ := doReq(t, http.MethodGet, srv.URL+"/example.com/trunc/@v/v1.0.0.zip")
		if code != http.StatusBadGateway || hits.Load() != maxAttempts {
			t.Fatalf("truncated = (%d, hits=%d), want (502, %d)", code, hits.Load(), maxAttempts)
		}
	})

	t.Run("POST is neither cached nor retried", func(t *testing.T) {
		var hits atomic.Int32
		srv, _ := newTestProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}), 5*time.Minute)

		code, _, _ := doReq(t, http.MethodPost, srv.URL+"/example.com/mod/@v/v1.0.0.info")
		if code != http.StatusServiceUnavailable || hits.Load() != 1 {
			t.Fatalf("POST = (%d, hits=%d), want (503, 1)", code, hits.Load())
		}
	})
}

func TestOversizedArtifact(t *testing.T) {
	smallPath := "/example.com/small/@v/v1.0.0.zip"
	bigPath := "/example.com/big/@v/v1.0.0.zip"
	chunkedBigPath := "/example.com/chunked/@v/v1.0.0.zip"
	smallBody := "small"
	bigBody := strings.Repeat("B", 50)

	var smallHits atomic.Int32
	srv, _ := newTestProxyWithConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case smallPath:
			smallHits.Add(1)
			_, _ = io.WriteString(w, smallBody)
		case bigPath:
			_, _ = io.WriteString(w, bigBody)
		case chunkedBigPath:
			w.WriteHeader(http.StatusOK)
			for i := 0; i < len(bigBody); i += 10 {
				_, _ = io.WriteString(w, bigBody[i:i+10])
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
		default:
			http.NotFound(w, r)
		}
	}), func(cfg *Config) {
		cfg.MaxCacheBytes = 20
	})

	// Cache a small entry first.
	code, _, body := doReq(t, http.MethodGet, srv.URL+smallPath)
	if code != http.StatusOK || body != smallBody {
		t.Fatalf("GET %s = (%d, %q), want (200, %q)", smallPath, code, body, smallBody)
	}

	// Both Content-Length and chunked oversized artifacts fall back to direct streaming
	// without evicting existing cache entries.
	for _, p := range []string{bigPath, chunkedBigPath} {
		code, _, body = doReq(t, http.MethodGet, srv.URL+p)
		if code != http.StatusOK || body != bigBody {
			t.Fatalf("GET %s = (%d, len=%d), want (200, len=%d)", p, code, len(body), len(bigBody))
		}
	}

	// Small entry must still be served from cache.
	code, _, body = doReq(t, http.MethodGet, srv.URL+smallPath)
	if code != http.StatusOK || body != smallBody || smallHits.Load() != 1 {
		t.Fatalf("GET %s after oversized = (%d, %q, hits=%d), want cached", smallPath, code, body, smallHits.Load())
	}
}
