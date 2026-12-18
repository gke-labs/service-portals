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

package httpcache

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
)

type testEnv struct {
	handler  *Handler
	proxy    *httptest.Server
	cacheDir string
	now      *time.Time
}

func newTestEnv(t *testing.T, routes map[string]string, customize func(*Config, *diskcache.Config)) *testEnv {
	t.Helper()
	cacheDir := t.TempDir()
	var cacheCfg diskcache.Config
	cacheCfg.InitDefaults()
	cacheCfg.Dir = cacheDir

	allow, err := pullthrough.ParseAllowlist([]string{"origin.example.com", "apt.example.com", "*.pkg.example.com"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}

	var cfg Config
	cfg.InitDefaults()
	cfg.AllowedHosts = allow
	if customize != nil {
		customize(&cfg, &cacheCfg)
	}
	if cfg.Store == nil {
		c, err := diskcache.New(cacheCfg)
		if err != nil {
			t.Fatalf("diskcache.New: %v", err)
		}
		cfg.Store = pullthrough.DiskStore(c)
	}

	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }

	if routes != nil {
		tr := h.client.Transport.(*http.Transport)
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			target, ok := routes[strings.ToLower(addr)]
			if !ok {
				return nil, fmt.Errorf("unexpected dial to %q", addr)
			}
			return dialer.DialContext(ctx, network, target)
		}
	}

	proxy := httptest.NewServer(h)
	t.Cleanup(proxy.Close)
	return &testEnv{handler: h, proxy: proxy, cacheDir: cacheDir, now: &now}
}

func doProxyReq(t *testing.T, proxyURL, method, host, path string, headers map[string]string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, proxyURL+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s (Host=%s): %v", method, path, host, err)
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		t.Fatalf("reading body: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("closing body: %v", closeErr)
	}
	return resp.StatusCode, resp.Header, string(body)
}

func TestConfigValidationAndDefaults(t *testing.T) {
	var cfg Config
	cfg.InitDefaults()
	if cfg.DefaultTTL != 5*time.Minute {
		t.Fatalf("DefaultTTL = %v, want 5m", cfg.DefaultTTL)
	}
	if cfg.MaxStaleIfError != time.Hour {
		t.Fatalf("MaxStaleIfError = %v, want 1h", cfg.MaxStaleIfError)
	}
	if cfg.MaxObjectBytes != 0 {
		t.Fatalf("MaxObjectBytes = %d, want 0", cfg.MaxObjectBytes)
	}
	if cfg.UpstreamScheme != "https" {
		t.Fatalf("UpstreamScheme = %q, want https", cfg.UpstreamScheme)
	}
	if cfg.Client.AllowPrivateIPs || cfg.Client.MaxRedirects != 10 {
		t.Fatalf("unexpected Client defaults: %+v", cfg.Client)
	}

	cache, err := diskcache.New(diskcache.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("diskcache.New: %v", err)
	}
	store := pullthrough.DiskStore(cache)
	allow, err := pullthrough.ParseAllowlist([]string{"origin.example.com"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"nil store", func(c *Config) { c.Store = nil }},
		{"nil allowlist", func(c *Config) { c.AllowedHosts = nil }},
		{"bad scheme", func(c *Config) { c.UpstreamScheme = "ftp" }},
		{"empty scheme", func(c *Config) { c.UpstreamScheme = "" }},
		{"negative TTL", func(c *Config) { c.DefaultTTL = -time.Second }},
		{"negative MaxStaleIfError", func(c *Config) { c.MaxStaleIfError = -time.Second }},
		{"negative PathMaxStaleIfError", func(c *Config) { c.PathMaxStaleIfError = map[string]time.Duration{"/index": -time.Second} }},
		{"invalid PathMaxStaleIfError pattern", func(c *Config) { c.PathMaxStaleIfError = map[string]time.Duration{"GET /index": time.Minute} }},
		{"bad PathMaxStaleIfError wildcard", func(c *Config) { c.PathMaxStaleIfError = map[string]time.Duration{"/bad/{unclosed": time.Minute} }},
		{"negative MaxObjectBytes", func(c *Config) { c.MaxObjectBytes = -1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var c Config
			c.InitDefaults()
			c.Store = store
			c.AllowedHosts = allow
			tc.mutate(&c)
			if _, err := NewHandler(c); err == nil {
				t.Fatalf("NewHandler(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestMethodAndHostAllowlist(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer up.Close()

	env := newTestEnv(t, map[string]string{
		"origin.example.com:443": up.Listener.Addr().String(),
	}, nil)

	// Disallowed methods return 405 with Allow header and zero upstream calls.
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		code, hdr, _ := doProxyReq(t, env.proxy.URL, m, "origin.example.com", "/file", nil)
		if code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", m, code)
		}
		if got := hdr.Get("Allow"); got != "GET, HEAD" {
			t.Fatalf("%s Allow = %q, want GET, HEAD", m, got)
		}
	}

	// Disallowed hosts return 403 with zero upstream calls.
	for _, h := range []string{"evil.example.com", "127.0.0.1", "origin.example.com.evil.com"} {
		code, _, _ := doProxyReq(t, env.proxy.URL, http.MethodGet, h, "/file", nil)
		if code != http.StatusForbidden {
			t.Fatalf("Host %q status = %d, want 403", h, code)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", hits.Load())
	}

	// Empty (fail-closed) allowlist rejects all hosts with 403.
	emptyAllow, err := pullthrough.ParseAllowlist(nil)
	if err != nil {
		t.Fatalf("ParseAllowlist(nil): %v", err)
	}
	emptyEnv := newTestEnv(t, map[string]string{
		"origin.example.com:443": up.Listener.Addr().String(),
	}, func(cfg *Config, _ *diskcache.Config) {
		cfg.AllowedHosts = emptyAllow
	})
	code, _, _ := doProxyReq(t, emptyEnv.proxy.URL, http.MethodGet, "origin.example.com", "/file", nil)
	if code != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("empty allowlist = (%d, hits=%d), want (403, 0)", code, hits.Load())
	}
}

func TestCacheHitMissHeadRangeAndPlainHTTP(t *testing.T) {
	var httpsHits, httpHits atomic.Int32
	var lastHTTPSMethod atomic.Value
	lastMod := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC).Format(http.TimeFormat)

	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpsHits.Add(1)
		lastHTTPSMethod.Store(r.Method)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("ETag", `"etag-1"`)
		w.Header().Set("Last-Modified", lastMod)
		body := "0123456789abcdef:" + r.URL.RawQuery
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	defer httpsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "apt-plain-http-index")
	}))
	defer httpSrv.Close()

	plainAllow, err := pullthrough.ParseAllowlist([]string{"apt.example.com"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	env := newTestEnv(t, map[string]string{
		"origin.example.com:443": httpsSrv.Listener.Addr().String(),
		"apt.example.com:80":     httpSrv.Listener.Addr().String(),
	}, func(cfg *Config, _ *diskcache.Config) {
		cfg.PlainHTTPHosts = plainAllow
	})

	// Cache miss -> fetched from HTTPS upstream.
	code, hdr, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/bin/tool?v=1", nil)
	wantBody := "0123456789abcdef:v=1"
	if code != http.StatusOK || body != wantBody {
		t.Fatalf("miss GET = (%d, %q), want (200, %q)", code, body, wantBody)
	}
	if hdr.Get("Content-Type") != "application/octet-stream" || hdr.Get("ETag") != `"etag-1"` || hdr.Get("Last-Modified") != lastMod {
		t.Fatalf("unexpected headers: %v", hdr)
	}

	// Cache hit (case-insensitive Host with default :443 stripped) -> zero upstream calls.
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "ORIGIN.EXAMPLE.COM:443", "/bin/tool?v=1", nil)
	if code != http.StatusOK || body != wantBody || httpsHits.Load() != 1 {
		t.Fatalf("hit GET = (%d, %q, hits=%d), want cached", code, body, httpsHits.Load())
	}

	// HEAD served from cache -> zero upstream calls.
	code, hdr, body = doProxyReq(t, env.proxy.URL, http.MethodHead, "origin.example.com", "/bin/tool?v=1", nil)
	if code != http.StatusOK || body != "" || hdr.Get("Content-Length") != fmt.Sprint(len(wantBody)) || httpsHits.Load() != 1 {
		t.Fatalf("cached HEAD = (%d, body=%q, cl=%q, hits=%d)", code, body, hdr.Get("Content-Length"), httpsHits.Load())
	}

	// Range served from cache -> 206 Partial Content, zero upstream calls.
	code, hdr, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/bin/tool?v=1", map[string]string{
		"Range": "bytes=4-9",
	})
	if code != http.StatusPartialContent || body != "456789" || hdr.Get("Content-Range") != fmt.Sprintf("bytes 4-9/%d", len(wantBody)) || httpsHits.Load() != 1 {
		t.Fatalf("cached Range = (%d, %q, cr=%q, hits=%d)", code, body, hdr.Get("Content-Range"), httpsHits.Load())
	}

	// Different query string uses a distinct cache key.
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/bin/tool?v=2", nil)
	if code != http.StatusOK || body != "0123456789abcdef:v=2" || httpsHits.Load() != 2 {
		t.Fatalf("query miss GET = (%d, %q, hits=%d)", code, body, httpsHits.Load())
	}

	// HEAD on an uncached resource passes through directly as upstream HEAD without populating cache.
	beforeHead := httpsHits.Load()
	code, hdr, body = doProxyReq(t, env.proxy.URL, http.MethodHead, "origin.example.com", "/bin/head-first", nil)
	if code != http.StatusOK || body != "" || hdr.Get("Content-Type") != "application/octet-stream" || lastHTTPSMethod.Load() != http.MethodHead {
		t.Fatalf("uncached HEAD = (%d, %q, ct=%q, method=%v)", code, body, hdr.Get("Content-Type"), lastHTTPSMethod.Load())
	}
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/bin/head-first", nil)
	if code != http.StatusOK || body != "0123456789abcdef:" || httpsHits.Load()-beforeHead != 2 || lastHTTPSMethod.Load() != http.MethodGet {
		t.Fatalf("GET after HEAD miss = (%d, %q, hits=%d, method=%v), want 2 upstream hits", code, body, httpsHits.Load()-beforeHead, lastHTTPSMethod.Load())
	}
	// Once populated by GET, subsequent HEAD is served from cache with zero upstream calls.
	code, hdr, body = doProxyReq(t, env.proxy.URL, http.MethodHead, "origin.example.com", "/bin/head-first", nil)
	if code != http.StatusOK || body != "" || hdr.Get("Content-Length") != fmt.Sprint(len("0123456789abcdef:")) || httpsHits.Load()-beforeHead != 2 {
		t.Fatalf("HEAD after GET = (%d, %q, cl=%q, hits=%d), want cached", code, body, hdr.Get("Content-Length"), httpsHits.Load()-beforeHead)
	}

	// PlainHTTPHosts override uses http:// upstream and caches cleanly.
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "apt.example.com", "/debian/InRelease", nil)
	if code != http.StatusOK || body != "apt-plain-http-index" || httpHits.Load() != 1 {
		t.Fatalf("plain HTTP miss = (%d, %q, hits=%d)", code, body, httpHits.Load())
	}
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "apt.example.com:80", "/debian/InRelease", nil)
	if code != http.StatusOK || body != "apt-plain-http-index" || httpHits.Load() != 1 {
		t.Fatalf("plain HTTP hit = (%d, %q, hits=%d)", code, body, httpHits.Load())
	}
}

func TestCacheControlAndNon200NotCached(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		switch r.URL.Path {
		case "/no-store":
			w.Header().Set("Cache-Control", "no-store")
			_, _ = fmt.Fprintf(w, "nostore-%d", n)
		case "/private":
			w.Header().Set("Cache-Control", "private, max-age=3600")
			_, _ = fmt.Fprintf(w, "private-%d", n)
		case "/vary-star":
			w.Header().Set("Vary", "*")
			_, _ = fmt.Fprintf(w, "vary-%d", n)
		case "/not-found":
			http.Error(w, "missing", http.StatusNotFound)
		case "/server-error":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/immutable":
			w.Header().Set("Cache-Control", "public, max-age=10, immutable")
			_, _ = fmt.Fprintf(w, "imm-%d", n)
		case "/smaxage":
			w.Header().Set("Cache-Control", "max-age=5, s-maxage=30")
			_, _ = fmt.Fprintf(w, "smax-%d", n)
		case "/aged":
			w.Header().Set("Cache-Control", "max-age=20")
			w.Header().Set("Age", "15")
			_, _ = fmt.Fprintf(w, "aged-%d", n)
		}
	}))
	defer up.Close()

	env := newTestEnv(t, map[string]string{
		"origin.example.com:443": up.Listener.Addr().String(),
	}, func(cfg *Config, _ *diskcache.Config) {
		cfg.DefaultTTL = 10 * time.Second
	})

	// Non-cacheable responses and non-200 responses must not be cached and must make 1 upstream call each.
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/no-store", http.StatusOK},
		{"/private", http.StatusOK},
		{"/vary-star", http.StatusOK},
		{"/not-found", http.StatusNotFound},
		{"/server-error", http.StatusInternalServerError},
	} {
		before := hits.Load()
		c1, _, b1 := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", tc.path, nil)
		c2, _, b2 := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", tc.path, nil)
		if c1 != tc.want || c2 != tc.want {
			t.Fatalf("%s statuses = (%d, %d), want %d", tc.path, c1, c2, tc.want)
		}
		if tc.want == http.StatusOK && b1 == b2 {
			t.Fatalf("%s returned identical body %q, expected fresh upstream fetch", tc.path, b1)
		}
		if got := hits.Load() - before; got != 2 {
			t.Fatalf("%s upstream hits = %d, want 2", tc.path, got)
		}
	}
	entries, err := os.ReadDir(env.cacheDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("cache dir entries = %d, want 0", len(entries))
	}

	// Immutable stays cached well past max-age and DefaultTTL.
	before := hits.Load()
	_, _, b1 := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/immutable", nil)
	*env.now = env.now.Add(365 * 24 * time.Hour)
	_, _, b2 := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/immutable", nil)
	if b1 != b2 || hits.Load()-before != 1 {
		t.Fatalf("immutable = (%q, %q, hits=%d), want cached", b1, b2, hits.Load()-before)
	}

	// s-maxage takes precedence over max-age.
	before = hits.Load()
	_, _, b1 = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/smaxage", nil)
	*env.now = env.now.Add(20 * time.Second) // past max-age=5, within s-maxage=30
	_, _, b2 = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/smaxage", nil)
	if b1 != b2 || hits.Load()-before != 1 {
		t.Fatalf("s-maxage within TTL = (%q, %q, hits=%d), want cached", b1, b2, hits.Load()-before)
	}
	*env.now = env.now.Add(15 * time.Second) // 35s > s-maxage=30
	_, _, b3 := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/smaxage", nil)
	if b3 == b1 || hits.Load()-before != 2 {
		t.Fatalf("s-maxage after TTL = (%q -> %q, hits=%d), want refetch", b1, b3, hits.Load()-before)
	}

	// Age subtracts from max-age (20s - 15s = 5s remaining).
	before = hits.Load()
	_, _, b1 = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/aged", nil)
	*env.now = env.now.Add(4 * time.Second)
	_, _, b2 = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/aged", nil)
	if b1 != b2 || hits.Load()-before != 1 {
		t.Fatalf("aged within remaining TTL = (%q, %q, hits=%d), want cached", b1, b2, hits.Load()-before)
	}
	*env.now = env.now.Add(2 * time.Second)
	_, _, b3 = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/aged", nil)
	if b3 == b1 || hits.Load()-before != 2 {
		t.Fatalf("aged after remaining TTL = (%q -> %q, hits=%d), want refetch", b1, b3, hits.Load()-before)
	}
}

func TestStaleRevalidation304And200Replace(t *testing.T) {
	var hits atomic.Int32
	var etag atomic.Value
	var payload atomic.Value
	var lastIfNoneMatch atomic.Value
	etag.Store(`"v1"`)
	payload.Store("body-v1")

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		inm := r.Header.Get("If-None-Match")
		lastIfNoneMatch.Store(inm)
		curETag := etag.Load().(string)
		w.Header().Set("ETag", curETag)
		w.Header().Set("Cache-Control", "max-age=10")
		if inm == curETag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, payload.Load().(string))
	}))
	defer up.Close()

	env := newTestEnv(t, map[string]string{
		"origin.example.com:443": up.Listener.Addr().String(),
	}, nil)

	// 1. Initial fetch caches v1 for 10s.
	code, hdr, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/index", nil)
	if code != http.StatusOK || body != "body-v1" || hdr.Get("ETag") != `"v1"` || hits.Load() != 1 {
		t.Fatalf("initial = (%d, %q, etag=%q, hits=%d)", code, body, hdr.Get("ETag"), hits.Load())
	}

	// 2. Expire entry; upstream returns 304 Not Modified -> expiry refreshed without re-downloading body.
	*env.now = env.now.Add(15 * time.Second)
	code, hdr, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/index", nil)
	if code != http.StatusOK || body != "body-v1" || hdr.Get("ETag") != `"v1"` || hits.Load() != 2 {
		t.Fatalf("revalidated 304 = (%d, %q, etag=%q, hits=%d)", code, body, hdr.Get("ETag"), hits.Load())
	}
	if got := lastIfNoneMatch.Load().(string); got != `"v1"` {
		t.Fatalf("If-None-Match = %q, want %q", got, `"v1"`)
	}

	// 3. Within refreshed TTL -> served from cache with zero upstream calls.
	*env.now = env.now.Add(5 * time.Second)
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/index", nil)
	if code != http.StatusOK || body != "body-v1" || hits.Load() != 2 {
		t.Fatalf("post-304 cached = (%d, %q, hits=%d), want 2 hits", code, body, hits.Load())
	}

	// 4. Expire again with updated upstream content -> 200 OK replaces cached entry.
	etag.Store(`"v2"`)
	payload.Store("body-v2-updated")
	*env.now = env.now.Add(10 * time.Second)
	code, hdr, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/index", nil)
	if code != http.StatusOK || body != "body-v2-updated" || hdr.Get("ETag") != `"v2"` || hits.Load() != 3 {
		t.Fatalf("revalidated 200 = (%d, %q, etag=%q, hits=%d)", code, body, hdr.Get("ETag"), hits.Load())
	}

	// 5. Subsequent request serves new v2 from cache.
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/index", nil)
	if code != http.StatusOK || body != "body-v2-updated" || hits.Load() != 3 {
		t.Fatalf("cached v2 = (%d, %q, hits=%d), want 3 hits", code, body, hits.Load())
	}

	// 6. Last-Modified / If-Modified-Since -> 304 and Cache-Control: no-cache always revalidates.
	t.Run("If-Modified-Since and no-cache", func(t *testing.T) {
		var lmHits atomic.Int32
		var sawIMS atomic.Value
		lm := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC).Format(http.TimeFormat)
		lmUp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lmHits.Add(1)
			sawIMS.Store(r.Header.Get("If-Modified-Since"))
			w.Header().Set("Last-Modified", lm)
			w.Header().Set("Cache-Control", "no-cache")
			if r.Header.Get("If-Modified-Since") == lm {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			_, _ = io.WriteString(w, "lm-body")
		}))
		defer lmUp.Close()

		lmEnv := newTestEnv(t, map[string]string{
			"origin.example.com:443": lmUp.Listener.Addr().String(),
		}, nil)

		code, _, body := doProxyReq(t, lmEnv.proxy.URL, http.MethodGet, "origin.example.com", "/lm", nil)
		if code != http.StatusOK || body != "lm-body" || lmHits.Load() != 1 {
			t.Fatalf("initial lm = (%d, %q, hits=%d)", code, body, lmHits.Load())
		}
		// no-cache must revalidate immediately using If-Modified-Since and serve cached body on 304.
		code, _, body = doProxyReq(t, lmEnv.proxy.URL, http.MethodGet, "origin.example.com", "/lm", nil)
		if code != http.StatusOK || body != "lm-body" || lmHits.Load() != 2 || sawIMS.Load().(string) != lm {
			t.Fatalf("no-cache revalidate = (%d, %q, hits=%d, ims=%q)", code, body, lmHits.Load(), sawIMS.Load())
		}
	})
}

func TestUpstreamRedirectFollowingAndCaching(t *testing.T) {
	var originHits, cdnHits atomic.Int32
	var cdnAuth atomic.Value

	cdnSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnHits.Add(1)
		cdnAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = io.WriteString(w, "release-tarball-bytes")
	}))
	defer cdnSrv.Close()

	originSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.URL.Path == "/bad-redirect" {
			w.Header().Set("Location", "file:///etc/passwd")
			w.WriteHeader(http.StatusFound)
			return
		}
		http.Redirect(w, r, "https://cdn.other.example/objects/abc", http.StatusFound)
	}))
	defer originSrv.Close()

	env := newTestEnv(t, map[string]string{
		"origin.example.com:443": originSrv.Listener.Addr().String(),
		"cdn.other.example:443":  cdnSrv.Listener.Addr().String(),
	}, nil)

	// First unauthenticated request follows redirect and caches under origin key.
	code, hdr, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/releases/v1.tar.gz", nil)
	if code != http.StatusOK || body != "release-tarball-bytes" || hdr.Get("Content-Type") != "application/gzip" {
		t.Fatalf("redirect GET = (%d, %q, ct=%q)", code, body, hdr.Get("Content-Type"))
	}
	if originHits.Load() != 1 || cdnHits.Load() != 1 {
		t.Fatalf("hits = (origin=%d, cdn=%d), want (1, 1)", originHits.Load(), cdnHits.Load())
	}

	// Second unauthenticated request hits cache directly: zero calls to origin or CDN.
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/releases/v1.tar.gz", nil)
	if code != http.StatusOK || body != "release-tarball-bytes" || originHits.Load() != 1 || cdnHits.Load() != 1 {
		t.Fatalf("cached redirect GET = (%d, %q, origin=%d, cdn=%d)", code, body, originHits.Load(), cdnHits.Load())
	}

	// Authenticated redirect bypasses cache and strips Authorization across origins.
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/releases/v1.tar.gz", map[string]string{
		"Authorization": "Bearer top-secret",
	})
	if code != http.StatusOK || body != "release-tarball-bytes" || originHits.Load() != 2 || cdnHits.Load() != 2 {
		t.Fatalf("auth redirect GET = (%d, %q, origin=%d, cdn=%d)", code, body, originHits.Load(), cdnHits.Load())
	}
	if got := cdnAuth.Load().(string); got != "" {
		t.Fatalf("cross-origin redirect leaked Authorization=%q", got)
	}

	// Disallowed redirect scheme is blocked by pullthrough.NewClient -> 502.
	code, _, _ = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/bad-redirect", nil)
	if code != http.StatusBadGateway {
		t.Fatalf("bad redirect status = %d, want 502", code)
	}
}

func TestAuthenticatedRequestsBypassCache(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Type", "text/plain")
		if auth := r.Header.Get("Authorization"); auth != "" {
			_, _ = io.WriteString(w, "private-auth:"+auth)
			return
		}
		if cookie := r.Header.Get("Cookie"); cookie != "" {
			_, _ = io.WriteString(w, "private-cookie:"+cookie)
			return
		}
		_, _ = io.WriteString(w, "public-body")
	}))
	defer up.Close()

	for _, tc := range []struct {
		name   string
		header string
		value  string
		want   string
	}{
		{"Authorization", "Authorization", "Bearer user-secret", "private-auth:Bearer user-secret"},
		{"Cookie", "Cookie", "session=abc123", "private-cookie:session=abc123"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			env := newTestEnv(t, map[string]string{
				"origin.example.com:443": up.Listener.Addr().String(),
			}, nil)

			// 1. Authenticated request neither populates the shared cache nor leaks to unauthenticated callers.
			code, _, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/resource", map[string]string{
				tc.header: tc.value,
			})
			if code != http.StatusOK || body != tc.want || hits.Load() != 1 {
				t.Fatalf("auth GET = (%d, %q, hits=%d), want (200, %q, 1)", code, body, hits.Load(), tc.want)
			}
			entries, err := os.ReadDir(env.cacheDir)
			if err != nil {
				t.Fatalf("ReadDir: %v", err)
			}
			if len(entries) != 0 {
				t.Fatalf("cache dir entries after auth GET = %d, want 0", len(entries))
			}

			// 2. Unauthenticated request fetches and caches the public response.
			code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/resource", nil)
			if code != http.StatusOK || body != "public-body" || hits.Load() != 2 {
				t.Fatalf("public miss GET = (%d, %q, hits=%d), want (200, public-body, 2)", code, body, hits.Load())
			}
			code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/resource", nil)
			if code != http.StatusOK || body != "public-body" || hits.Load() != 2 {
				t.Fatalf("public hit GET = (%d, %q, hits=%d), want cached", code, body, hits.Load())
			}

			// 3. Authenticated request does NOT read from the populated shared cache.
			code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/resource", map[string]string{
				tc.header: tc.value,
			})
			if code != http.StatusOK || body != tc.want || hits.Load() != 3 {
				t.Fatalf("auth GET with warm cache = (%d, %q, hits=%d), want (200, %q, 3)", code, body, hits.Load(), tc.want)
			}
		})
	}
}

func TestConcurrentMissSingleflight(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, "deduped-payload")
	}))
	defer up.Close()

	env := newTestEnv(t, map[string]string{
		"origin.example.com:443": up.Listener.Addr().String(),
	}, nil)

	const concurrency = 10
	var wg sync.WaitGroup
	errs := make(chan string, concurrency)
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/shared.whl", nil)
			if code != http.StatusOK || body != "deduped-payload" {
				errs <- fmt.Sprintf("got (%d, %q)", code, body)
			}
		}()
	}

	<-started
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	for msg := range errs {
		t.Fatalf("concurrent request failed: %s", msg)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}

	// Leader canceling mid-fetch must not abort the shared cache fill for followers.
	t.Run("leader cancel does not abort follower", func(t *testing.T) {
		var cancelHits atomic.Int32
		reqStarted := make(chan struct{}, 1)
		reqRelease := make(chan struct{})
		slowUp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cancelHits.Add(1)
			select {
			case reqStarted <- struct{}{}:
			default:
			}
			<-reqRelease
			_, _ = io.WriteString(w, "survived-cancel")
		}))
		defer slowUp.Close()

		slowEnv := newTestEnv(t, map[string]string{
			"origin.example.com:443": slowUp.Listener.Addr().String(),
		}, nil)

		leaderCtx, cancelLeader := context.WithCancel(t.Context())
		leaderDone := make(chan struct{})
		go func() {
			defer close(leaderDone)
			req, _ := http.NewRequestWithContext(leaderCtx, http.MethodGet, slowEnv.proxy.URL+"/slow", nil)
			req.Host = "origin.example.com"
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
		}()

		<-reqStarted
		followerResult := make(chan string, 1)
		go func() {
			code, _, body := doProxyReq(t, slowEnv.proxy.URL, http.MethodGet, "origin.example.com", "/slow", nil)
			if code != http.StatusOK {
				followerResult <- fmt.Sprintf("status=%d", code)
				return
			}
			followerResult <- body
		}()

		time.Sleep(30 * time.Millisecond)
		cancelLeader()
		<-leaderDone
		close(reqRelease)

		if got := <-followerResult; got != "survived-cancel" {
			t.Fatalf("follower got %q, want survived-cancel", got)
		}
		if got := cancelHits.Load(); got != 1 {
			t.Fatalf("upstream hits = %d, want 1", got)
		}
	})
}

func TestOversizedResponsesStreamWithoutCaching(t *testing.T) {
	smallBody := "small"
	bigBody := strings.Repeat("X", 200)

	var smallHits, clHits atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		switch r.URL.Path {
		case "/small":
			smallHits.Add(1)
			_, _ = io.WriteString(w, smallBody)
		case "/big-cl":
			clHits.Add(1)
			w.Header().Set("Content-Length", fmt.Sprint(len(bigBody)))
			_, _ = io.WriteString(w, bigBody)
		case "/big-chunked":
			w.WriteHeader(http.StatusOK)
			for i := 0; i < len(bigBody); i += 25 {
				_, _ = io.WriteString(w, bigBody[i:i+25])
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
		}
	}))
	defer up.Close()

	for _, tc := range []struct {
		name           string
		maxObjectBytes int64
		cacheMaxBytes  int64
	}{
		{"bounded by MaxObjectBytes", 64, 4096},
		{"bounded by Cache MaxBytes", 0, 180},
	} {
		t.Run(tc.name, func(t *testing.T) {
			smallHits.Store(0)
			clHits.Store(0)
			env := newTestEnv(t, map[string]string{
				"origin.example.com:443": up.Listener.Addr().String(),
			}, func(cfg *Config, cacheCfg *diskcache.Config) {
				cfg.MaxObjectBytes = tc.maxObjectBytes
				cacheCfg.MaxBytes = tc.cacheMaxBytes
			})

			// Cache a small entry first.
			code, _, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/small", nil)
			if code != http.StatusOK || body != smallBody {
				t.Fatalf("small GET = (%d, %q)", code, body)
			}

			// Oversized known Content-Length streams with a single upstream call.
			code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/big-cl", nil)
			if code != http.StatusOK || body != bigBody || clHits.Load() != 1 {
				t.Fatalf("big-cl GET = (%d, len=%d, hits=%d), want (200, %d, 1)", code, len(body), clHits.Load(), len(bigBody))
			}

			// Oversized chunked response streams cleanly without failing.
			code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/big-chunked", nil)
			if code != http.StatusOK || body != bigBody {
				t.Fatalf("big-chunked GET = (%d, len=%d), want (200, %d)", code, len(body), len(bigBody))
			}

			// Only the small entry exists on disk (no oversized files or leftover temp files).
			entries, err := os.ReadDir(env.cacheDir)
			if err != nil {
				t.Fatalf("ReadDir: %v", err)
			}
			if len(entries) != 1 {
				t.Fatalf("cache dir entries = %d, want 1", len(entries))
			}

			// Small entry is still served from cache without hitting upstream.
			code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", "/small", nil)
			if code != http.StatusOK || body != smallBody || smallHits.Load() != 1 {
				t.Fatalf("small cached GET = (%d, %q, hits=%d)", code, body, smallHits.Load())
			}
		})
	}
}

func TestStaleIfErrorOnRevalidation(t *testing.T) {
	var hits, status atomic.Int32
	var bodyVal, etagVal atomic.Value
	var blockUpstream, dialFail atomic.Bool
	unblock := make(chan struct{})
	status.Store(http.StatusOK)
	bodyVal.Store("body-v1")
	etagVal.Store(`"v1"`)

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if blockUpstream.Load() {
			select {
			case <-unblock:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("X-Service-Portal-Extra", "spoofed")
		w.Header().Set(pullthrough.CacheHeader, "spoofed")
		if code := int(status.Load()); code != http.StatusOK {
			http.Error(w, fmt.Sprintf("err-%d", code), code)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "max-age=10")
		if r.URL.Path == "/index" {
			w.Header().Set("ETag", etagVal.Load().(string))
		}
		_, _ = io.WriteString(w, bodyVal.Load().(string))
	}))
	defer func() { close(unblock); up.Close() }()

	env := newTestEnv(t, map[string]string{"origin.example.com:443": up.Listener.Addr().String()}, nil)
	tr := env.handler.client.Transport.(*http.Transport)
	origDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dialFail.Load() {
			return nil, fmt.Errorf("injected dial error")
		}
		return origDial(ctx, network, addr)
	}

	check := func(label, path string, wantCode int, wantBody, wantCache string) http.Header {
		t.Helper()
		code, hdr, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", path, nil)
		if code != wantCode || (wantBody != "" && body != wantBody) || hdr.Get(pullthrough.CacheHeader) != wantCache || hdr.Get("X-Service-Portal-Extra") != "" {
			t.Fatalf("%s = (%d, %q, cache=%q, extra=%q), want (%d, %q, %q, \"\")",
				label, code, body, hdr.Get(pullthrough.CacheHeader), hdr.Get("X-Service-Portal-Extra"), wantCode, wantBody, wantCache)
		}
		return hdr
	}

	// Seed /index with ETag validator, then expire it.
	check("seed", "/index", http.StatusOK, "body-v1", pullthrough.CacheMiss)
	*env.now = env.now.Add(15 * time.Second)

	// Upstream 5xx and 429 serve stale without refreshing expiry or leaking internal headers.
	for _, errCode := range []int{http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		before := hits.Load()
		status.Store(int32(errCode))
		hdr := check(fmt.Sprintf("stale-%d", errCode), "/index", http.StatusOK, "body-v1", pullthrough.CacheStale)
		if hdr.Get("ETag") != `"v1"` || hits.Load() != before+1 {
			t.Fatalf("stale-%d etag=%q hits=%d, want %q and 1", errCode, hdr.Get("ETag"), hits.Load()-before, `"v1"`)
		}
	}

	// Upstream 404 and 403 must not serve stale.
	for _, errCode := range []int{http.StatusNotFound, http.StatusForbidden} {
		status.Store(int32(errCode))
		check(fmt.Sprintf("passthrough-%d", errCode), "/index", errCode, "", pullthrough.CacheBypass)
	}

	// Once upstream recovers, revalidation updates the entry and subsequent requests hit cache.
	status.Store(http.StatusOK)
	etagVal.Store(`"v2"`)
	bodyVal.Store("body-v2")
	before := hits.Load()
	check("recovery", "/index", http.StatusOK, "body-v2", pullthrough.CacheMiss)
	check("post-recovery-hit", "/index", http.StatusOK, "body-v2", "hit")
	if hits.Load() != before+1 {
		t.Fatalf("recovery hits = %d, want 1", hits.Load()-before)
	}

	// Stale entry without validators serves stale on transport error, revalidates on recovery,
	// and returns 502 if fetchCtx itself expires.
	bodyVal.Store("nv-v1")
	check("seed-nv", "/no-validators", http.StatusOK, "nv-v1", pullthrough.CacheMiss)
	*env.now = env.now.Add(15 * time.Second)

	dialFail.Store(true)
	tr.CloseIdleConnections()
	check("transport-err-stale", "/no-validators", http.StatusOK, "nv-v1", pullthrough.CacheStale)

	dialFail.Store(false)
	bodyVal.Store("nv-v2")
	check("post-transport-recovery", "/no-validators", http.StatusOK, "nv-v2", pullthrough.CacheMiss)

	*env.now = env.now.Add(15 * time.Second)
	env.handler.flights.Timeout = 30 * time.Millisecond
	blockUpstream.Store(true)
	check("fetchCtx-timeout", "/no-validators", http.StatusBadGateway, "", "")
}

func newStaleBoundTestEnv(t *testing.T, customize func(*Config)) (*testEnv, *atomic.Int32, *atomic.Int32, *atomic.Bool, *atomic.Value) {
	t.Helper()
	var hits, status atomic.Int32
	var dialFail atomic.Bool
	var lastINM atomic.Value
	status.Store(http.StatusOK)

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		lastINM.Store(r.Header.Get("If-None-Match"))
		if code := int(status.Load()); code != http.StatusOK {
			http.Error(w, fmt.Sprintf("err-%d", code), code)
			return
		}
		etag := fmt.Sprintf(`"etag-%s"`, r.URL.Path)
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "max-age=10")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "body:"+r.URL.Path)
	}))
	t.Cleanup(up.Close)

	env := newTestEnv(t, map[string]string{"origin.example.com:443": up.Listener.Addr().String()}, func(cfg *Config, _ *diskcache.Config) {
		cfg.MaxStaleIfError = 30 * time.Second
		if customize != nil {
			customize(cfg)
		}
	})
	tr := env.handler.client.Transport.(*http.Transport)
	origDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dialFail.Load() {
			return nil, fmt.Errorf("injected dial error")
		}
		return origDial(ctx, network, addr)
	}
	return env, &hits, &status, &dialFail, &lastINM
}

func TestStaleIfErrorBound(t *testing.T) {
	env, hits, status, dialFail, lastINM := newStaleBoundTestEnv(t, nil)
	check := func(label, path string, wantCode int, wantBody, wantCache string) {
		t.Helper()
		code, hdr, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", path, nil)
		if code != wantCode || (wantBody != "" && body != wantBody) || hdr.Get(pullthrough.CacheHeader) != wantCache {
			t.Fatalf("%s = (%d, %q, cache=%q), want (%d, %q, %q)", label, code, body, hdr.Get(pullthrough.CacheHeader), wantCode, wantBody, wantCache)
		}
	}

	check("seed", "/index", http.StatusOK, "body:/index", pullthrough.CacheMiss)

	// Within and at the 30s bound (T+11s and T+40s), 503 serves stale without extending ExpiresAt.
	status.Store(http.StatusServiceUnavailable)
	*env.now = env.now.Add(11 * time.Second)
	check("within-bound", "/index", http.StatusOK, "body:/index", pullthrough.CacheStale)
	*env.now = env.now.Add(29 * time.Second)
	check("at-bound", "/index", http.StatusOK, "body:/index", pullthrough.CacheStale)

	// Past the 30s bound (T+41s), 5xx, 429, and transport errors are not masked.
	*env.now = env.now.Add(time.Second)
	for _, errCode := range []int{http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		status.Store(int32(errCode))
		check(fmt.Sprintf("past-bound-%d", errCode), "/index", errCode, "", pullthrough.CacheBypass)
	}
	dialFail.Store(true)
	env.handler.client.Transport.(*http.Transport).CloseIdleConnections()
	check("past-bound-transport", "/index", http.StatusBadGateway, "", "")
	dialFail.Store(false)

	// Past the staleness bound, healthy upstream still refreshes via conditional 304 Not Modified.
	status.Store(http.StatusOK)
	before := hits.Load()
	check("past-bound-304", "/index", http.StatusOK, "body:/index", pullthrough.CacheMiss)
	if got := lastINM.Load().(string); got != `"etag-/index"` {
		t.Fatalf("If-None-Match = %q, want %q", got, `"etag-/index"`)
	}
	check("post-304-hit", "/index", http.StatusOK, "body:/index", "hit")
	if hits.Load() != before+1 {
		t.Fatalf("post-304 hits = %d, want 1", hits.Load()-before)
	}
}

func TestStaleIfErrorPathOverrides(t *testing.T) {
	env, _, status, _, _ := newStaleBoundTestEnv(t, func(cfg *Config) {
		cfg.PathMaxStaleIfError = map[string]time.Duration{
			"/security/":               0,
			"ORIGIN.EXAMPLE.COM/slow/": 2 * time.Minute,
		}
	})
	check := func(label, path string, wantCode int, wantBody, wantCache string) {
		t.Helper()
		code, hdr, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "origin.example.com", path, nil)
		if code != wantCode || (wantBody != "" && body != wantBody) || hdr.Get(pullthrough.CacheHeader) != wantCache {
			t.Fatalf("%s = (%d, %q, cache=%q), want (%d, %q, %q)", label, code, body, hdr.Get(pullthrough.CacheHeader), wantCode, wantBody, wantCache)
		}
	}

	// Seed plain, percent-encoded, and dot-segment paths under /security/, plus /slow/packages.
	securityPaths := []string{"/security/advisory", "/%73ecurity/advisory", "/a/%2e%2e/security/advisory"}
	for _, p := range append(securityPaths, "/slow/packages") {
		check("seed "+p, p, http.StatusOK, "", pullthrough.CacheMiss)
	}

	// At T+11s (1s past expiry): /security/ has override 0 (including percent-encoded/traversal variants).
	status.Store(http.StatusServiceUnavailable)
	*env.now = env.now.Add(11 * time.Second)
	for _, p := range securityPaths {
		check("security-disabled "+p, p, http.StatusServiceUnavailable, "", pullthrough.CacheBypass)
	}

	// /slow/packages has a 2m override: serves stale at 1m past expiry (T+70s), rejects at 2m1s (T+131s).
	*env.now = env.now.Add(59 * time.Second)
	check("slow-within-override", "/slow/packages", http.StatusOK, "body:/slow/packages", pullthrough.CacheStale)
	*env.now = env.now.Add(61 * time.Second)
	check("slow-past-override", "/slow/packages", http.StatusServiceUnavailable, "", pullthrough.CacheBypass)
}
