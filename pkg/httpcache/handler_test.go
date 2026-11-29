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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestCache(t *testing.T, upstream http.Handler, customize func(*Config)) (*Handler, string, *httptest.Server, string, *time.Time) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)

	upURL, err := url.Parse(up.URL)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", up.URL, err)
	}

	now := time.Now().Truncate(time.Second)
	var cfg Config
	cfg.InitDefaults()
	cfg.CacheDir = t.TempDir()
	cfg.AllowedHosts = []string{up.URL}
	if customize != nil {
		customize(&cfg)
	}
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	h.isBlockedIP = nil
	h.retryDelay = time.Millisecond
	h.now = func() time.Time { return now }

	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)
	return h, cfg.CacheDir, proxySrv, upURL.Host, &now
}

func doHostReq(t *testing.T, method, proxyURL, host, pathAndQuery string, hdr http.Header) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, proxyURL+pathAndQuery, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = host
	for k, vv := range hdr {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s (Host: %s): %v", method, pathAndQuery, host, err)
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

func cacheDirBytes(t *testing.T, dir string) int64 {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var total int64
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatalf("Info(%s): %v", e.Name(), err)
		}
		total += info.Size()
	}
	return total
}

func TestConfigValidation(t *testing.T) {
	t.Run("InitDefaults sets expected values", func(t *testing.T) {
		var cfg Config
		cfg.InitDefaults()
		if cfg.DefaultScheme != "https" || cfg.DefaultTTL <= 0 || cfg.MaxCacheBytes <= 0 || cfg.MaxObjectBytes <= 0 {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
	})

	for _, tc := range []struct {
		name      string
		customize func(*Config)
	}{
		{
			name:      "empty AllowedHosts rejected",
			customize: func(c *Config) { c.AllowedHosts = nil },
		},
		{
			name:      "bare wildcard rejected",
			customize: func(c *Config) { c.AllowedHosts = []string{"*"} },
		},
		{
			name:      "invalid scheme rejected",
			customize: func(c *Config) { c.AllowedHosts = []string{"ftp://example.com"} },
		},
		{
			name:      "entry with path rejected",
			customize: func(c *Config) { c.AllowedHosts = []string{"https://example.com/foo"} },
		},
		{
			name:      "invalid default scheme rejected",
			customize: func(c *Config) { c.DefaultScheme = "ftp"; c.AllowedHosts = []string{"example.com"} },
		},
		{
			name:      "negative MaxObjectBytes rejected",
			customize: func(c *Config) { c.MaxObjectBytes = -1; c.AllowedHosts = []string{"example.com"} },
		},
		{
			name:      "negative DefaultTTL rejected",
			customize: func(c *Config) { c.DefaultTTL = -time.Second; c.AllowedHosts = []string{"example.com"} },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			cfg.InitDefaults()
			cfg.CacheDir = t.TempDir()
			tc.customize(&cfg)
			if _, err := NewHandler(cfg); err == nil {
				t.Fatalf("NewHandler succeeded for %s, want error", tc.name)
			}
		})
	}
}

func TestCacheHitMissAndKeyIsolation(t *testing.T) {
	var hits atomic.Int32
	lastMod := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC).Format(http.TimeFormat)

	_, _, srv, upHost, now := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("ETag", `"etag-`+r.URL.RequestURI()+`"`)
		w.Header().Set("Last-Modified", lastMod)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = fmt.Fprintf(w, "body:%s", r.URL.RequestURI())
	}), nil)

	// First GET is a miss; second GET is a hit preserving headers.
	code, hdr, body := doHostReq(t, http.MethodGet, srv.URL, upHost, "/pool/main/curl_8.5.deb", nil)
	if code != http.StatusOK || body != "body:/pool/main/curl_8.5.deb" {
		t.Fatalf("GET = (%d, %q)", code, body)
	}
	if hdr.Get("Content-Type") != "application/octet-stream" ||
		hdr.Get("ETag") != `"`+"etag-/pool/main/curl_8.5.deb"+`"` ||
		hdr.Get("Last-Modified") != lastMod ||
		hdr.Get("Cache-Control") != "public, max-age=3600" {
		t.Fatalf("unexpected headers on first GET: %v", hdr)
	}

	code, hdr, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/pool/main/curl_8.5.deb", nil)
	if code != http.StatusOK || body != "body:/pool/main/curl_8.5.deb" || hits.Load() != 1 {
		t.Fatalf("cached GET = (%d, %q, hits=%d), want hit", code, body, hits.Load())
	}
	if hdr.Get("ETag") != `"`+"etag-/pool/main/curl_8.5.deb"+`"` || hdr.Get("Last-Modified") != lastMod {
		t.Fatalf("cached headers missing: %v", hdr)
	}

	// Range request served directly from diskcache.
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/pool/main/curl_8.5.deb", http.Header{"Range": {"bytes=0-4"}})
	if code != http.StatusPartialContent || body != "body:" || hits.Load() != 1 {
		t.Fatalf("Range GET = (%d, %q, hits=%d), want (206, %q, 1)", code, body, hits.Load(), "body:")
	}

	// Query strings produce separate cache entries.
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/tool.tar.gz?v=1", nil)
	if code != http.StatusOK || body != "body:/tool.tar.gz?v=1" || hits.Load() != 2 {
		t.Fatalf("GET ?v=1 = (%d, %q, hits=%d)", code, body, hits.Load())
	}
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/tool.tar.gz?v=2", nil)
	if code != http.StatusOK || body != "body:/tool.tar.gz?v=2" || hits.Load() != 3 {
		t.Fatalf("GET ?v=2 = (%d, %q, hits=%d)", code, body, hits.Load())
	}
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/tool.tar.gz?v=1", nil)
	if code != http.StatusOK || body != "body:/tool.tar.gz?v=1" || hits.Load() != 3 {
		t.Fatalf("cached GET ?v=1 = (%d, %q, hits=%d)", code, body, hits.Load())
	}

	// HEAD populates cache and returns headers without body; subsequent GET hits cache.
	code, hdr, body = doHostReq(t, http.MethodHead, srv.URL, upHost, "/packages/foo-1.0.whl", nil)
	if code != http.StatusOK || body != "" || hdr.Get("Content-Type") != "application/octet-stream" || hits.Load() != 4 {
		t.Fatalf("HEAD = (%d, %q, ct=%q, hits=%d)", code, body, hdr.Get("Content-Type"), hits.Load())
	}
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/packages/foo-1.0.whl", nil)
	if code != http.StatusOK || body != "body:/packages/foo-1.0.whl" || hits.Load() != 4 {
		t.Fatalf("GET after HEAD = (%d, %q, hits=%d)", code, body, hits.Load())
	}
	_ = now
}

func TestImmutableArtifactsWithoutCacheControl(t *testing.T) {
	var hits atomic.Int32
	_, _, srv, upHost, now := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "artifact:"+r.URL.Path)
	}), func(cfg *Config) {
		cfg.DefaultTTL = 10 * time.Second
	})

	for _, p := range []string{"/pool/foo_1.0.deb", "/releases/tool.tar.gz", "/packages/pkg-1.0.whl"} {
		before := hits.Load()
		code, _, body := doHostReq(t, http.MethodGet, srv.URL, upHost, p, nil)
		if code != http.StatusOK || body != "artifact:"+p {
			t.Fatalf("GET %s = (%d, %q)", p, code, body)
		}
		*now = now.Add(365 * 24 * time.Hour)
		code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, p, nil)
		if code != http.StatusOK || body != "artifact:"+p || hits.Load()-before != 1 {
			t.Fatalf("cached immutable GET %s = (%d, %q, hits=%d)", p, code, body, hits.Load()-before)
		}
	}
}

func TestETagAnd304Revalidation(t *testing.T) {
	var (
		hits        atomic.Int32
		condHits    atomic.Int32
		version     atomic.Int32
		seenIfMod   atomic.Value
		seenIfMatch atomic.Value
	)
	version.Store(1)
	lastModV1 := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC).Format(http.TimeFormat)
	lastModV2 := time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC).Format(http.TimeFormat)

	_, _, srv, upHost, now := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		v := version.Load()
		curETag := fmt.Sprintf(`"v%d"`, v)
		curMod := lastModV1
		if v == 2 {
			curMod = lastModV2
		}

		if inm := r.Header.Get("If-None-Match"); inm != "" {
			seenIfMatch.Store(inm)
			if ims := r.Header.Get("If-Modified-Since"); ims != "" {
				seenIfMod.Store(ims)
			}
			condHits.Add(1)
			if inm == curETag {
				w.Header().Set("ETag", curETag)
				w.Header().Set("Last-Modified", curMod)
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}

		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("ETag", curETag)
		w.Header().Set("Last-Modified", curMod)
		_, _ = fmt.Fprintf(w, "release-index-v%d", v)
	}), func(cfg *Config) {
		cfg.DefaultTTL = 10 * time.Second
	})

	path := "/debian/dists/bookworm/InRelease"

	// 1. Initial miss caches v1.
	code, hdr, body := doHostReq(t, http.MethodGet, srv.URL, upHost, path, nil)
	if code != http.StatusOK || body != "release-index-v1" || hdr.Get("ETag") != `"v1"` {
		t.Fatalf("initial GET = (%d, %q, etag=%q)", code, body, hdr.Get("ETag"))
	}

	// 2. Within TTL: served from cache without upstream contact.
	*now = now.Add(5 * time.Second)
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, path, nil)
	if code != http.StatusOK || body != "release-index-v1" || hits.Load() != 1 {
		t.Fatalf("within-TTL GET = (%d, %q, hits=%d)", code, body, hits.Load())
	}

	// 3. Past TTL while upstream unchanged: revalidates with If-None-Match / If-Modified-Since, gets 304, serves v1.
	*now = now.Add(6 * time.Second)
	code, hdr, body = doHostReq(t, http.MethodGet, srv.URL, upHost, path, nil)
	if code != http.StatusOK || body != "release-index-v1" || hdr.Get("ETag") != `"v1"` {
		t.Fatalf("304 revalidated GET = (%d, %q, etag=%q)", code, body, hdr.Get("ETag"))
	}
	if hits.Load() != 2 || condHits.Load() != 1 {
		t.Fatalf("hits=%d condHits=%d, want 2 and 1", hits.Load(), condHits.Load())
	}
	if got, _ := seenIfMatch.Load().(string); got != `"v1"` {
		t.Fatalf("If-None-Match = %q, want %q", got, `"v1"`)
	}
	if got, _ := seenIfMod.Load().(string); got != lastModV1 {
		t.Fatalf("If-Modified-Since = %q, want %q", got, lastModV1)
	}

	// 4. After 304 refresh, entry is fresh again for another DefaultTTL.
	*now = now.Add(5 * time.Second)
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, path, nil)
	if code != http.StatusOK || body != "release-index-v1" || hits.Load() != 2 {
		t.Fatalf("post-304 cached GET = (%d, %q, hits=%d)", code, body, hits.Load())
	}

	// 5. Upstream updates to v2 and TTL expires: conditional GET receives 200 with v2 and updates cache.
	version.Store(2)
	*now = now.Add(6 * time.Second)
	code, hdr, body = doHostReq(t, http.MethodGet, srv.URL, upHost, path, nil)
	if code != http.StatusOK || body != "release-index-v2" || hdr.Get("ETag") != `"v2"` || hits.Load() != 3 {
		t.Fatalf("updated GET = (%d, %q, etag=%q, hits=%d)", code, body, hdr.Get("ETag"), hits.Load())
	}

	// 6. Subsequent GET serves updated v2 from cache.
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, path, nil)
	if code != http.StatusOK || body != "release-index-v2" || hits.Load() != 3 {
		t.Fatalf("re-cached v2 GET = (%d, %q, hits=%d)", code, body, hits.Load())
	}
}

func TestZeroMaxAgeAlwaysRevalidates(t *testing.T) {
	var hits, notModified atomic.Int32
	_, _, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=0")
		w.Header().Set("ETag", `"always-check"`)
		if r.Header.Get("If-None-Match") == `"always-check"` {
			notModified.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = io.WriteString(w, "simple-index-html")
	}), nil)

	code, _, body := doHostReq(t, http.MethodGet, srv.URL, upHost, "/simple/requests/", nil)
	if code != http.StatusOK || body != "simple-index-html" {
		t.Fatalf("first GET = (%d, %q)", code, body)
	}
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/simple/requests/", nil)
	if code != http.StatusOK || body != "simple-index-html" {
		t.Fatalf("second GET = (%d, %q)", code, body)
	}
	if hits.Load() != 2 || notModified.Load() != 1 {
		t.Fatalf("hits=%d notModified=%d, want 2 and 1", hits.Load(), notModified.Load())
	}
}

func TestRedirectFollowingAndCaching(t *testing.T) {
	var cdnHits atomic.Int32
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnHits.Add(1)
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = io.WriteString(w, "cdn-release-tarball:"+r.URL.Path)
	}))
	defer cdn.Close()

	var originHits atomic.Int32
	_, _, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		switch r.URL.Path {
		case "/r301.tar.gz":
			http.Redirect(w, r, cdn.URL+"/blob/301", http.StatusMovedPermanently)
		case "/r302.tar.gz":
			http.Redirect(w, r, cdn.URL+"/blob/302", http.StatusFound)
		case "/r307.tar.gz":
			http.Redirect(w, r, cdn.URL+"/blob/307", http.StatusTemporaryRedirect)
		case "/r308.tar.gz":
			http.Redirect(w, r, cdn.URL+"/blob/308", http.StatusPermanentRedirect)
		default:
			http.NotFound(w, r)
		}
	}), nil)

	for _, tc := range []struct {
		path string
		want string
	}{
		{"/r301.tar.gz", "cdn-release-tarball:/blob/301"},
		{"/r302.tar.gz", "cdn-release-tarball:/blob/302"},
		{"/r307.tar.gz", "cdn-release-tarball:/blob/307"},
		{"/r308.tar.gz", "cdn-release-tarball:/blob/308"},
	} {
		oBefore, cBefore := originHits.Load(), cdnHits.Load()
		code, hdr, body := doHostReq(t, http.MethodGet, srv.URL, upHost, tc.path, nil)
		if code != http.StatusOK || body != tc.want || hdr.Get("Content-Type") != "application/gzip" {
			t.Fatalf("GET %s = (%d, %q, ct=%q), want (200, %q)", tc.path, code, body, hdr.Get("Content-Type"), tc.want)
		}
		// Second request must be served from cache without touching origin or CDN.
		code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, tc.path, nil)
		if code != http.StatusOK || body != tc.want {
			t.Fatalf("cached GET %s = (%d, %q)", tc.path, code, body)
		}
		if originHits.Load()-oBefore != 1 || cdnHits.Load()-cBefore != 1 {
			t.Fatalf("%s hits: origin=%d cdn=%d, want 1 and 1", tc.path, originHits.Load()-oBefore, cdnHits.Load()-cBefore)
		}
	}
}

func TestSSRFProtection(t *testing.T) {
	t.Run("isPrivateOrSpecialIP classifies ranges accurately", func(t *testing.T) {
		blocked := []string{
			"127.0.0.1",
			"127.255.255.254",
			"::1",
			"::ffff:127.0.0.1",
			"10.0.0.1",
			"172.16.0.1",
			"192.168.1.1",
			"169.254.169.254",
			"fe80::1",
			"fc00::1",
			"100.64.0.1",
			"0.0.0.0",
			"::",
			"224.0.0.1",
			"255.255.255.255",
		}
		for _, s := range blocked {
			addr := netip.MustParseAddr(s)
			if !isPrivateOrSpecialIP(addr) {
				t.Errorf("isPrivateOrSpecialIP(%s) = false, want true", s)
			}
		}
		allowed := []string{
			"8.8.8.8",
			"1.1.1.1",
			"151.101.1.69",
			"2606:4700:4700::1111",
		}
		for _, s := range allowed {
			addr := netip.MustParseAddr(s)
			if isPrivateOrSpecialIP(addr) {
				t.Errorf("isPrivateOrSpecialIP(%s) = true, want false", s)
			}
		}
	})

	t.Run("default production handler blocks loopback direct and redirect targets", func(t *testing.T) {
		var secretHits atomic.Int32
		secretSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			secretHits.Add(1)
			_, _ = io.WriteString(w, "internal-secret")
		}))
		defer secretSrv.Close()

		secretURL, err := url.Parse(secretSrv.URL)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}

		// Production handler (allowPrivateIPs == false) blocks loopback even if allowlisted.
		var cfg Config
		cfg.InitDefaults()
		cfg.CacheDir = t.TempDir()
		cfg.AllowedHosts = []string{secretSrv.URL}
		h, err := NewHandler(cfg)
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		h.retryDelay = time.Millisecond

		proxySrv := httptest.NewServer(h)
		defer proxySrv.Close()

		code, _, _ := doHostReq(t, http.MethodGet, proxySrv.URL, secretURL.Host, "/secret", nil)
		if code != http.StatusBadGateway {
			t.Fatalf("direct loopback request = %d, want 502", code)
		}
		if secretHits.Load() != 0 {
			t.Fatalf("loopback server received %d hits, want 0", secretHits.Load())
		}

		// Redirect check also rejects private IP literals and non-HTTP schemes.
		for _, badTarget := range []string{
			"http://127.0.0.1:8080/internal",
			"http://169.254.169.254/latest/meta-data/",
			"http://[::1]:8080/internal",
			"http://10.0.0.1/admin",
			"file:///etc/passwd",
		} {
			req, err := http.NewRequest(http.MethodGet, badTarget, nil)
			if err != nil {
				t.Fatalf("NewRequest(%s): %v", badTarget, err)
			}
			if err := h.checkRedirect(req, []*http.Request{req}); err == nil {
				t.Errorf("checkRedirect(%s) = nil, want SSRF error", badTarget)
			}
		}
	})

	t.Run("end-to-end redirect to private IP and redirect loop return 502", func(t *testing.T) {
		var secretHits atomic.Int32
		ln, err := net.Listen("tcp", "127.0.0.2:0")
		if err != nil {
			t.Skipf("cannot bind 127.0.0.2: %v", err)
		}
		secretSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			secretHits.Add(1)
			_, _ = io.WriteString(w, "internal-secret")
		}))
		secretSrv.Listener = ln
		secretSrv.Start()
		defer secretSrv.Close()

		originHits := atomic.Int32{}
		h, _, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originHits.Add(1)
			switch r.URL.Path {
			case "/to-internal":
				http.Redirect(w, r, secretSrv.URL+"/secret", http.StatusFound)
			case "/to-metadata":
				http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusMovedPermanently)
			case "/loop":
				http.Redirect(w, r, "/loop", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}), nil)
		// Allow only the test origin IP (127.0.0.1); keep SSRF blocking active for 127.0.0.2, 169.254.169.254, etc.
		originIP := netip.MustParseAddr("127.0.0.1")
		h.isBlockedIP = func(ip netip.Addr) bool {
			if ip.Unmap() == originIP {
				return false
			}
			return isPrivateOrSpecialIP(ip)
		}

		for _, p := range []string{"/to-internal", "/to-metadata", "/loop"} {
			code, _, _ := doHostReq(t, http.MethodGet, srv.URL, upHost, p, nil)
			if code != http.StatusBadGateway {
				t.Fatalf("GET %s = %d, want 502", p, code)
			}
		}
		if secretHits.Load() != 0 {
			t.Fatalf("internal redirect target received %d hits, want 0", secretHits.Load())
		}
	})
}

func TestMultiHostKeyIsolationAndImmutableDirective(t *testing.T) {
	var hitsA, hitsB atomic.Int32
	upA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsA.Add(1)
		w.Header().Set("Cache-Control", "public, immutable")
		_, _ = io.WriteString(w, "from-host-A")
	}))
	defer upA.Close()
	upB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsB.Add(1)
		w.Header().Set("Cache-Control", "public, immutable")
		_, _ = io.WriteString(w, "from-host-B")
	}))
	defer upB.Close()

	urlA, _ := url.Parse(upA.URL)
	urlB, _ := url.Parse(upB.URL)
	now := time.Now().Truncate(time.Second)

	var cfg Config
	cfg.InitDefaults()
	cfg.CacheDir = t.TempDir()
	cfg.AllowedHosts = []string{upA.URL, upB.URL}
	cfg.DefaultTTL = 10 * time.Second
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	h.isBlockedIP = nil
	h.now = func() time.Time { return now }

	srv := httptest.NewServer(h)
	defer srv.Close()

	code, _, body := doHostReq(t, http.MethodGet, srv.URL, urlA.Host, "/release/bin", nil)
	if code != http.StatusOK || body != "from-host-A" {
		t.Fatalf("host A GET = (%d, %q)", code, body)
	}
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, urlB.Host, "/release/bin", nil)
	if code != http.StatusOK || body != "from-host-B" {
		t.Fatalf("host B GET = (%d, %q)", code, body)
	}

	// Advance clock well past DefaultTTL; Cache-Control: immutable entries remain fresh and isolated per host.
	now = now.Add(365 * 24 * time.Hour)
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, urlA.Host, "/release/bin", nil)
	if code != http.StatusOK || body != "from-host-A" || hitsA.Load() != 1 {
		t.Fatalf("cached host A GET = (%d, %q, hits=%d)", code, body, hitsA.Load())
	}
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, urlB.Host, "/release/bin", nil)
	if code != http.StatusOK || body != "from-host-B" || hitsB.Load() != 1 {
		t.Fatalf("cached host B GET = (%d, %q, hits=%d)", code, body, hitsB.Load())
	}
}

func TestHostAllowlistRejectionAndWildcard(t *testing.T) {
	var upHits atomic.Int32
	_, _, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upHits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}), nil)

	// Disallowed host rejected with 403 and never touches upstream.
	for _, host := range []string{"evil.example.com", "169.254.169.254", "localhost:9999", ""} {
		code, _, _ := doHostReq(t, http.MethodGet, srv.URL, host, "/anything", nil)
		if code != http.StatusForbidden {
			t.Fatalf("GET with Host=%q = %d, want 403", host, code)
		}
	}
	// POST to disallowed host is also rejected with 403.
	code, _, _ := doHostReq(t, http.MethodPost, srv.URL, "evil.example.com", "/submit", nil)
	if code != http.StatusForbidden {
		t.Fatalf("POST to disallowed host = %d, want 403", code)
	}
	// CONNECT is rejected with 405.
	code, _, _ = doHostReq(t, http.MethodConnect, srv.URL, upHost, "/", nil)
	if code != http.StatusMethodNotAllowed {
		t.Fatalf("CONNECT = %d, want 405", code)
	}
	if upHits.Load() != 0 {
		t.Fatalf("upstream received %d hits for rejected requests, want 0", upHits.Load())
	}

	// Unit-test allowlist matching semantics (exact, per-host scheme, wildcard, ports, case).
	al, err := newHostAllowlist([]string{
		"dl.k8s.io",
		"http://deb.debian.org",
		"*.githubusercontent.com",
		"http://mirror.internal:8080",
	}, "https")
	if err != nil {
		t.Fatalf("newHostAllowlist: %v", err)
	}

	for _, tc := range []struct {
		rawHost  string
		wantOK   bool
		wantSch  string
		wantHost string
	}{
		{"dl.k8s.io", true, "https", "dl.k8s.io"},
		{"DL.K8S.IO:443", true, "https", "dl.k8s.io"},
		{"dl.k8s.io.", true, "https", "dl.k8s.io"},
		{"dl.k8s.io:8443", false, "", ""},
		{"deb.debian.org", true, "http", "deb.debian.org"},
		{"deb.debian.org:80", true, "http", "deb.debian.org"},
		{"objects.githubusercontent.com", true, "https", "objects.githubusercontent.com"},
		{"a.b.githubusercontent.com", true, "https", "a.b.githubusercontent.com"},
		{"githubusercontent.com", false, "", ""},
		{"notgithubusercontent.com", false, "", ""},
		{"mirror.internal:8080", true, "http", "mirror.internal:8080"},
		{"mirror.internal", false, "", ""},
	} {
		sch, dialHost, _, ok := al.match(tc.rawHost)
		if ok != tc.wantOK || sch != tc.wantSch || dialHost != tc.wantHost {
			t.Errorf("match(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.rawHost, sch, dialHost, ok, tc.wantSch, tc.wantHost, tc.wantOK)
		}
	}
}

func TestSingleflightDeduplication(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})

	_, _, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		_, _ = io.WriteString(w, "deduplicated-payload")
	}), nil)

	const concurrency = 10
	var wg sync.WaitGroup
	errs := make(chan error, concurrency)
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _, body := doHostReq(t, http.MethodGet, srv.URL, upHost, "/pkg/v1.0.tar.gz", nil)
			if code != http.StatusOK || body != "deduplicated-payload" {
				errs <- fmt.Errorf("got (%d, %q)", code, body)
			}
		}()
	}

	<-started
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent request failed: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}
}

func TestSingleflightLeaderCancelDoesNotAbortFollowers(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})

	_, _, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		_, _ = io.WriteString(w, "shared-ok")
	}), nil)

	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		req, _ := http.NewRequestWithContext(leaderCtx, http.MethodGet, srv.URL+"/shared.deb", nil)
		req.Host = upHost
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()

	<-started

	followerErr := make(chan error, 1)
	go func() {
		code, _, body := doHostReq(t, http.MethodGet, srv.URL, upHost, "/shared.deb", nil)
		if code != http.StatusOK || body != "shared-ok" {
			followerErr <- fmt.Errorf("follower = (%d, %q)", code, body)
			return
		}
		followerErr <- nil
	}()

	time.Sleep(25 * time.Millisecond)
	cancelLeader()
	<-leaderDone
	close(release)

	if err := <-followerErr; err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}
}

func TestDiskcacheEviction(t *testing.T) {
	var hitsMu sync.Mutex
	hits := make(map[string]int)
	hitCount := func(p string) int {
		hitsMu.Lock()
		defer hitsMu.Unlock()
		return hits[p]
	}

	payloadA := strings.Repeat("A", 200)
	payloadB := strings.Repeat("B", 200)
	payloadC := strings.Repeat("C", 200)
	payloads := map[string]string{
		"/a.deb": payloadA,
		"/b.deb": payloadB,
		"/c.deb": payloadC,
	}

	// Each framed entry is ~200B body + ~110B header (~310B). Cap at 700B so 2 entries fit, 3rd evicts LRU.
	const capBytes = 700
	_, cacheDir, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsMu.Lock()
		hits[r.URL.Path]++
		hitsMu.Unlock()
		_, _ = io.WriteString(w, payloads[r.URL.Path])
	}), func(cfg *Config) {
		cfg.MaxCacheBytes = capBytes
	})

	for _, p := range []string{"/a.deb", "/b.deb"} {
		code, _, body := doHostReq(t, http.MethodGet, srv.URL, upHost, p, nil)
		if code != http.StatusOK || body != payloads[p] {
			t.Fatalf("GET %s = (%d, len=%d)", p, code, len(body))
		}
	}

	// Touch /a.deb so /b.deb becomes least recently used.
	code, _, body := doHostReq(t, http.MethodGet, srv.URL, upHost, "/a.deb", nil)
	if code != http.StatusOK || body != payloadA || hitCount("/a.deb") != 1 {
		t.Fatalf("cached GET /a.deb = (%d, hits=%d)", code, hitCount("/a.deb"))
	}

	// Fetch /c.deb -> must evict /b.deb and keep /a.deb.
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/c.deb", nil)
	if code != http.StatusOK || body != payloadC {
		t.Fatalf("GET /c.deb = (%d, len=%d)", code, len(body))
	}
	if got := cacheDirBytes(t, cacheDir); got > capBytes {
		t.Fatalf("cacheDirBytes = %d, want <= %d", got, capBytes)
	}

	// /a.deb and /c.deb stay cached; /b.deb was evicted and re-fetched.
	for _, p := range []string{"/a.deb", "/c.deb"} {
		code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, p, nil)
		if code != http.StatusOK || body != payloads[p] || hitCount(p) != 1 {
			t.Fatalf("post-eviction GET %s = (%d, hits=%d), want cached", p, code, hitCount(p))
		}
	}
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/b.deb", nil)
	if code != http.StatusOK || body != payloadB || hitCount("/b.deb") != 2 {
		t.Fatalf("re-fetch evicted /b.deb = (%d, hits=%d), want 2 hits", code, hitCount("/b.deb"))
	}
}

func TestMaxObjectBytesEnforcement(t *testing.T) {
	smallBody := "small-artifact"
	bigBody := strings.Repeat("X", 200)

	var bigKnownHits, smallHits atomic.Int32
	_, cacheDir, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/small.deb":
			smallHits.Add(1)
			_, _ = io.WriteString(w, smallBody)
		case "/big-known.deb":
			bigKnownHits.Add(1)
			_, _ = io.WriteString(w, bigBody)
		case "/big-chunked.deb":
			w.WriteHeader(http.StatusOK)
			for i := 0; i < len(bigBody); i += 20 {
				_, _ = io.WriteString(w, bigBody[i:i+20])
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
		default:
			http.NotFound(w, r)
		}
	}), func(cfg *Config) {
		cfg.MaxObjectBytes = 50
	})

	// Cache a small entry first.
	code, _, body := doHostReq(t, http.MethodGet, srv.URL, upHost, "/small.deb", nil)
	if code != http.StatusOK || body != smallBody {
		t.Fatalf("GET /small.deb = (%d, %q)", code, body)
	}

	// Known Content-Length > MaxObjectBytes: streamed directly in 1 upstream hit without caching.
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/big-known.deb", nil)
	if code != http.StatusOK || body != bigBody || bigKnownHits.Load() != 1 {
		t.Fatalf("GET /big-known.deb = (%d, len=%d, hits=%d), want (200, %d, 1)", code, len(body), bigKnownHits.Load(), len(bigBody))
	}

	// Chunked body > MaxObjectBytes: streamed without caching or leaving temp files.
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/big-chunked.deb", nil)
	if code != http.StatusOK || body != bigBody {
		t.Fatalf("GET /big-chunked.deb = (%d, len=%d), want (200, %d)", code, len(body), len(bigBody))
	}

	// Only /small.deb should be in cacheDir.
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("cacheDir entries = %d, want 1", len(entries))
	}
	code, _, body = doHostReq(t, http.MethodGet, srv.URL, upHost, "/small.deb", nil)
	if code != http.StatusOK || body != smallBody || smallHits.Load() != 1 {
		t.Fatalf("cached GET /small.deb = (%d, %q, hits=%d)", code, body, smallHits.Load())
	}
}

func TestNon200AndUncacheableResponsesNotCached(t *testing.T) {
	t.Run("404 not retried and not cached", func(t *testing.T) {
		var hits atomic.Int32
		_, cacheDir, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Error(w, "missing", http.StatusNotFound)
		}), nil)

		code, _, _ := doHostReq(t, http.MethodGet, srv.URL, upHost, "/missing.deb", nil)
		if code != http.StatusNotFound || hits.Load() != 1 {
			t.Fatalf("first 404 = (%d, hits=%d)", code, hits.Load())
		}
		code, _, _ = doHostReq(t, http.MethodGet, srv.URL, upHost, "/missing.deb", nil)
		if code != http.StatusNotFound || hits.Load() != 2 {
			t.Fatalf("second 404 = (%d, hits=%d)", code, hits.Load())
		}
		entries, _ := os.ReadDir(cacheDir)
		if len(entries) != 0 {
			t.Fatalf("cacheDir entries = %d, want 0", len(entries))
		}
	})

	t.Run("5xx retried and persistent 500 not cached", func(t *testing.T) {
		var hits atomic.Int32
		_, cacheDir, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Error(w, "boom", http.StatusInternalServerError)
		}), nil)

		code, _, _ := doHostReq(t, http.MethodGet, srv.URL, upHost, "/err.deb", nil)
		if code != http.StatusInternalServerError || hits.Load() != maxAttempts {
			t.Fatalf("500 = (%d, hits=%d), want (500, %d)", code, hits.Load(), maxAttempts)
		}
		entries, _ := os.ReadDir(cacheDir)
		if len(entries) != 0 {
			t.Fatalf("cacheDir entries = %d, want 0", len(entries))
		}
	})

	t.Run("Cache-Control no-store, private, and Vary star not cached", func(t *testing.T) {
		var hits atomic.Int32
		_, cacheDir, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			switch r.URL.Path {
			case "/no-store":
				w.Header().Set("Cache-Control", "no-store")
			case "/private":
				w.Header().Set("Cache-Control", "private, max-age=600")
			case "/vary-star":
				w.Header().Set("Vary", "*")
			}
			_, _ = fmt.Fprintf(w, "resp-%d", n)
		}), nil)

		for _, p := range []string{"/no-store", "/private", "/vary-star"} {
			before := hits.Load()
			code1, _, body1 := doHostReq(t, http.MethodGet, srv.URL, upHost, p, nil)
			code2, _, body2 := doHostReq(t, http.MethodGet, srv.URL, upHost, p, nil)
			if code1 != http.StatusOK || code2 != http.StatusOK || body1 == body2 {
				t.Fatalf("%s: got (%d,%q) and (%d,%q), want distinct uncached 200 responses", p, code1, body1, code2, body2)
			}
			if got := hits.Load() - before; got != 2 {
				t.Fatalf("%s upstream hits = %d, want 2 (no double-fetch)", p, got)
			}
		}
		entries, _ := os.ReadDir(cacheDir)
		if len(entries) != 0 {
			t.Fatalf("cacheDir entries = %d, want 0", len(entries))
		}
	})

	t.Run("POST and authenticated GET bypass cache without retrying POST", func(t *testing.T) {
		var postHits, authHits atomic.Int32
		_, cacheDir, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				postHits.Add(1)
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			n := authHits.Add(1)
			_, _ = fmt.Fprintf(w, "auth-%s-%d", r.Header.Get("Authorization"), n)
		}), nil)

		code, _, _ := doHostReq(t, http.MethodPost, srv.URL, upHost, "/upload", nil)
		if code != http.StatusServiceUnavailable || postHits.Load() != 1 {
			t.Fatalf("POST = (%d, hits=%d), want (503, 1)", code, postHits.Load())
		}

		hdr := http.Header{"Authorization": {"Bearer secret"}}
		code1, _, body1 := doHostReq(t, http.MethodGet, srv.URL, upHost, "/private.deb", hdr)
		code2, _, body2 := doHostReq(t, http.MethodGet, srv.URL, upHost, "/private.deb", hdr)
		if code1 != http.StatusOK || code2 != http.StatusOK || body1 == body2 || authHits.Load() != 2 {
			t.Fatalf("auth GET = (%d,%q) (%d,%q) hits=%d", code1, body1, code2, body2, authHits.Load())
		}
		entries, _ := os.ReadDir(cacheDir)
		if len(entries) != 0 {
			t.Fatalf("cacheDir entries = %d, want 0", len(entries))
		}
	})

	t.Run("truncated body retried and not cached", func(t *testing.T) {
		var hits atomic.Int32
		_, cacheDir, srv, upHost, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "short")
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				panic(http.ErrAbortHandler)
			}
			_, _ = io.WriteString(w, "complete-body")
		}), nil)

		code, _, body := doHostReq(t, http.MethodGet, srv.URL, upHost, "/recover.deb", nil)
		if code != http.StatusOK || body != "complete-body" || hits.Load() != 2 {
			t.Fatalf("GET = (%d, %q, hits=%d), want (200, complete-body, 2)", code, body, hits.Load())
		}
		entries, _ := os.ReadDir(cacheDir)
		if len(entries) != 1 {
			t.Fatalf("cacheDir entries = %d, want 1", len(entries))
		}
	})
}
