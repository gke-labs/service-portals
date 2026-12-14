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

package ocicache

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
)

func sha256Digest(data string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(data)))
}

type testEnv struct {
	handler  *Handler
	proxySrv *httptest.Server
	cacheDir string
	now      *time.Time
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

	cache, err := diskcache.New(cacheCfg)
	if err != nil {
		t.Fatalf("diskcache.New: %v", err)
	}
	cfg.Store = pullthrough.DiskStore(cache)

	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	now := time.Now().Truncate(time.Second)
	h.now = func() time.Time { return now }

	// Route test hostnames (e.g. registry.example.com, cdn.example.com) to their
	// httptest listeners while preserving pullthrough.NewClient's CheckRedirect.
	tr := h.client.Transport.(*http.Transport)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		target, ok := hostAddrs[strings.ToLower(host)]
		if !ok {
			return nil, fmt.Errorf("unexpected test dial to %q", addr)
		}
		return dialer.DialContext(ctx, network, target)
	}

	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	return &testEnv{
		handler:  h,
		proxySrv: proxySrv,
		cacheDir: cacheCfg.Dir,
		now:      &now,
	}
}

func (e *testEnv) do(t *testing.T, method, host, path string, headers map[string]string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, e.proxySrv.URL+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s%s: %v", method, host, path, err)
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

func TestConfigDefaultsAndValidation(t *testing.T) {
	var cfg Config
	cfg.InitDefaults()
	if cfg.TagTTL != 5*time.Minute {
		t.Fatalf("TagTTL = %v, want 5m", cfg.TagTTL)
	}
	if cfg.UpstreamScheme != "https" {
		t.Fatalf("UpstreamScheme = %q, want https", cfg.UpstreamScheme)
	}
	if cfg.Client.MaxRedirects != 10 || cfg.Client.AllowPrivateIPs || cfg.Client.DialTimeout <= 0 {
		t.Fatalf("unexpected default ClientConfig: %+v", cfg.Client)
	}

	cache, err := diskcache.New(diskcache.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("diskcache.New: %v", err)
	}
	allowed, err := pullthrough.ParseAllowlist([]string{"registry.example.com"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}

	badConfigs := []struct {
		name   string
		mutate func(*Config)
	}{
		{"nil store", func(c *Config) { c.Store = nil }},
		{"nil allowlist", func(c *Config) { c.AllowedHosts = nil }},
		{"invalid scheme", func(c *Config) { c.UpstreamScheme = "ftp" }},
		{"empty scheme", func(c *Config) { c.UpstreamScheme = "" }},
		{"negative TagTTL", func(c *Config) { c.TagTTL = -time.Second }},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			var c Config
			c.InitDefaults()
			c.Store = pullthrough.DiskStore(cache)
			c.AllowedHosts = allowed
			tc.mutate(&c)
			if _, err := NewHandler(c); err == nil {
				t.Fatalf("NewHandler(%s) succeeded, want error", tc.name)
			}
		})
	}

	t.Run("empty allowlist fails closed", func(t *testing.T) {
		var hits atomic.Int32
		env := newTestEnv(t, nil, map[string]http.Handler{
			"registry.example.com": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}),
		}, nil)
		code, _, _ := env.do(t, http.MethodGet, "registry.example.com", "/v2/", nil)
		if code != http.StatusForbidden {
			t.Fatalf("GET with empty allowlist = %d, want 403", code)
		}
		if hits.Load() != 0 {
			t.Fatalf("upstream hits = %d, want 0", hits.Load())
		}
	})
}

func TestMethodAndHostEnforcement(t *testing.T) {
	var hits atomic.Int32
	env := newTestEnv(t, []string{"registry.example.com", "*.pkg.dev"}, map[string]http.Handler{
		"registry.example.com": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			w.WriteHeader(http.StatusOK)
		}),
		"us-docker.pkg.dev": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
	}, nil)

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		code, hdr, _ := env.do(t, method, "registry.example.com", "/v2/library/alpine/blobs/uploads/", nil)
		if code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, code)
		}
		if got := hdr.Get("Allow"); got != "GET, HEAD" {
			t.Fatalf("%s Allow = %q, want %q", method, got, "GET, HEAD")
		}
	}

	for _, host := range []string{"evil.example.com", "127.0.0.1", "pkg.dev", "sub.registry.example.com"} {
		code, _, _ := env.do(t, http.MethodGet, host, "/v2/", nil)
		if code != http.StatusForbidden {
			t.Fatalf("GET host=%q status = %d, want 403", host, code)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("disallowed requests hit upstream %d times, want 0", hits.Load())
	}

	// Case-insensitive exact host and wildcard suffix host are permitted.
	for _, host := range []string{"REGISTRY.EXAMPLE.COM", "us-docker.pkg.dev"} {
		code, _, _ := env.do(t, http.MethodGet, host, "/v2/", nil)
		if code != http.StatusOK {
			t.Fatalf("GET allowed host=%q status = %d, want 200", host, code)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("allowed upstream hits = %d, want 2", hits.Load())
	}
}

func TestV2AuthChallengeAndPassthrough(t *testing.T) {
	const challenge = `Bearer realm="https://auth.example.com/token",service="registry.example.com"`
	var v2Hits, tagsHits atomic.Int32

	env := newTestEnv(t, []string{"registry.example.com"}, map[string]http.Handler{
		"registry.example.com": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			switch r.URL.Path {
			case "/v2/":
				v2Hits.Add(1)
				if r.Header.Get("Authorization") != "Bearer valid-token" {
					w.Header().Set("WWW-Authenticate", challenge)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`)
					return
				}
				w.WriteHeader(http.StatusOK)
			case "/v2/library/alpine/tags/list":
				tagsHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"name":"library/alpine","tags":["latest"]}`)
			default:
				http.NotFound(w, r)
			}
		}),
	}, nil)

	// Unauthenticated /v2/ preserves 401, WWW-Authenticate, and Docker-Distribution-Api-Version.
	code, hdr, body := env.do(t, http.MethodGet, "registry.example.com", "/v2/", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("GET /v2/ unauth status = %d, want 401", code)
	}
	if got := hdr.Get("WWW-Authenticate"); got != challenge {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, challenge)
	}
	if got := hdr.Get("Docker-Distribution-Api-Version"); got != "registry/2.0" {
		t.Fatalf("Docker-Distribution-Api-Version = %q, want registry/2.0", got)
	}
	if !strings.Contains(body, "UNAUTHORIZED") {
		t.Fatalf("unexpected 401 body: %q", body)
	}

	// Authenticated /v2/ forwards Authorization and succeeds.
	code, hdr, _ = env.do(t, http.MethodGet, "registry.example.com", "/v2/", map[string]string{
		"Authorization": "Bearer valid-token",
	})
	if code != http.StatusOK || hdr.Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		t.Fatalf("GET /v2/ auth = (%d, api=%q), want (200, registry/2.0)", code, hdr.Get("Docker-Distribution-Api-Version"))
	}
	if v2Hits.Load() != 2 {
		t.Fatalf("/v2/ hits = %d, want 2", v2Hits.Load())
	}

	// Other /v2/... read paths pass through without caching.
	for range 2 {
		code, _, body = env.do(t, http.MethodGet, "registry.example.com", "/v2/library/alpine/tags/list?n=10", nil)
		if code != http.StatusOK || !strings.Contains(body, `"tags":["latest"]`) {
			t.Fatalf("GET tags/list = (%d, %q), want 200", code, body)
		}
	}
	if tagsHits.Load() != 2 {
		t.Fatalf("tags/list hits = %d, want 2 (must not be cached)", tagsHits.Load())
	}
}

func TestBlobRedirectAndDiskCaching(t *testing.T) {
	blob302 := "layer-tar-gzip-bytes-302"
	digest302 := sha256Digest(blob302)
	blob307 := "layer-tar-gzip-bytes-307"
	digest307 := sha256Digest(blob307)

	var regHits, cdnHits atomic.Int32
	var regAuth, cdnAuth string
	var mu sync.Mutex

	env := newTestEnv(t, []string{"registry.example.com"}, map[string]http.Handler{
		"registry.example.com": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			regHits.Add(1)
			mu.Lock()
			regAuth = r.Header.Get("Authorization")
			mu.Unlock()
			switch r.URL.Path {
			case "/v2/library/alpine/blobs/" + digest302:
				http.Redirect(w, r, "http://cdn.example.com/storage/"+digest302, http.StatusFound)
			case "/v2/library/alpine/blobs/" + digest307:
				http.Redirect(w, r, "http://cdn.example.com/storage/"+digest307, http.StatusTemporaryRedirect)
			default:
				http.NotFound(w, r)
			}
		}),
		"cdn.example.com": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cdnHits.Add(1)
			mu.Lock()
			cdnAuth = r.Header.Get("Authorization")
			mu.Unlock()
			switch r.URL.Path {
			case "/storage/" + digest302:
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = io.WriteString(w, blob302)
			case "/storage/" + digest307:
				// Omit Content-Type to verify fallback default for blobs.
				w.Header()["Content-Type"] = nil
				_, _ = io.WriteString(w, blob307)
			default:
				http.NotFound(w, r)
			}
		}),
	}, nil)

	for _, tc := range []struct {
		name   string
		digest string
		want   string
	}{
		{"302 redirect", digest302, blob302},
		{"307 redirect", digest307, blob307},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := "/v2/library/alpine/blobs/" + tc.digest
			regBefore, cdnBefore := regHits.Load(), cdnHits.Load()

			code, hdr, body := env.do(t, http.MethodGet, "registry.example.com", path, map[string]string{
				"Authorization": "Bearer registry-secret",
			})
			if code != http.StatusOK || body != tc.want {
				t.Fatalf("first GET = (%d, %q), want (200, %q)", code, body, tc.want)
			}
			if got := hdr.Get("Content-Type"); got != "application/octet-stream" {
				t.Fatalf("Content-Type = %q, want application/octet-stream", got)
			}
			if got := hdr.Get("Docker-Content-Digest"); got != tc.digest {
				t.Fatalf("Docker-Content-Digest = %q, want %q", got, tc.digest)
			}

			mu.Lock()
			gotRegAuth, gotCDNAuth := regAuth, cdnAuth
			mu.Unlock()
			if gotRegAuth != "Bearer registry-secret" {
				t.Fatalf("registry Authorization = %q, want Bearer registry-secret", gotRegAuth)
			}
			if gotCDNAuth != "" {
				t.Fatalf("CDN received cross-host Authorization = %q, want stripped", gotCDNAuth)
			}

			// Advance clock far past TagTTL; second pull hits disk cache with zero upstream/CDN calls.
			*env.now = env.now.Add(365 * 24 * time.Hour)
			code, hdr, body = env.do(t, http.MethodGet, "registry.example.com", path, nil)
			if code != http.StatusOK || body != tc.want {
				t.Fatalf("cached GET = (%d, %q), want (200, %q)", code, body, tc.want)
			}
			if got := hdr.Get("Content-Type"); got != "application/octet-stream" {
				t.Fatalf("cached Content-Type = %q, want application/octet-stream", got)
			}
			if got := hdr.Get("Docker-Content-Digest"); got != tc.digest {
				t.Fatalf("cached Docker-Content-Digest = %q, want %q", got, tc.digest)
			}
			if got := hdr.Get("Docker-Distribution-Api-Version"); got != "" {
				t.Fatalf("cached Docker-Distribution-Api-Version = %q, want empty when omitted upstream", got)
			}
			if regHits.Load()-regBefore != 1 || cdnHits.Load()-cdnBefore != 1 {
				t.Fatalf("hits = (reg:%d, cdn:%d), want (1, 1)", regHits.Load()-regBefore, cdnHits.Load()-cdnBefore)
			}
		})
	}
}

func TestDigestManifestImmutableCaching(t *testing.T) {
	const mediaType = "application/vnd.oci.image.manifest.v1+json"
	manifest := `{"schemaVersion":2,"mediaType":"` + mediaType + `"}`
	digest := sha256Digest(manifest)
	var hits atomic.Int32

	env := newTestEnv(t, []string{"registry.example.com"}, map[string]http.Handler{
		"registry.example.com": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			w.Header().Set("Content-Type", mediaType)
			w.Header().Set("Docker-Content-Digest", digest)
			w.Header().Set("X-Registry-Custom", "custom-value")
			w.Header().Add("Vary", "Accept")
			w.Header().Add("Vary", "Authorization")
			w.Header().Set("Connection", "X-Hop-Secret")
			w.Header().Set("X-Hop-Secret", "drop-me")
			w.Header().Set("Keep-Alive", "timeout=5")
			w.Header().Set("Accept-Ranges", "none")
			w.Header().Set("Content-Range", "bytes 0-1/2")
			_, _ = io.WriteString(w, manifest)
		}),
	}, nil)

	path := "/v2/org/team/app/manifests/" + digest
	code, hdr, body := env.do(t, http.MethodGet, "registry.example.com", path, nil)
	if code != http.StatusOK || body != manifest {
		t.Fatalf("first GET = (%d, %q), want (200, %q)", code, body, manifest)
	}
	if hdr.Get("Content-Type") != mediaType || hdr.Get("Docker-Content-Digest") != digest {
		t.Fatalf("headers = (ct=%q, digest=%q)", hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"))
	}

	*env.now = env.now.Add(365 * 24 * time.Hour)
	code, hdr, body = env.do(t, http.MethodGet, "registry.example.com", path, nil)
	if code != http.StatusOK || body != manifest {
		t.Fatalf("cached GET = (%d, %q), want (200, %q)", code, body, manifest)
	}
	if hdr.Get("Content-Type") != mediaType || hdr.Get("Docker-Content-Digest") != digest {
		t.Fatalf("cached headers = (ct=%q, digest=%q)", hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"))
	}
	if hdr.Get("Docker-Distribution-Api-Version") != "registry/2.0" || hdr.Get("X-Registry-Custom") != "custom-value" {
		t.Fatalf("cached upstream headers = (api=%q, custom=%q)", hdr.Get("Docker-Distribution-Api-Version"), hdr.Get("X-Registry-Custom"))
	}
	if !slices.Equal(hdr.Values("Vary"), []string{"Accept", "Authorization"}) {
		t.Fatalf("cached Vary = %v, want [Accept Authorization]", hdr.Values("Vary"))
	}
	if hdr.Get("X-Hop-Secret") != "" || hdr.Get("Keep-Alive") != "" || hdr.Get("Content-Range") != "" {
		t.Fatalf("hop-by-hop/range headers leaked: hop=%q keep-alive=%q range=%q", hdr.Get("X-Hop-Secret"), hdr.Get("Keep-Alive"), hdr.Get("Content-Range"))
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}

	var meta pullthrough.Meta
	if _, err := env.handler.cfg.Store.Stat(t.Context(), cacheKey(routeDigestManifest, "registry.example.com", path, nil), &meta); err != nil {
		t.Fatalf("Stat: %v", err)
	}
	for _, forbidden := range []string{"Connection", "Keep-Alive", "X-Hop-Secret", "Content-Length", "Content-Range", "Accept-Ranges"} {
		if meta.Headers.Get(forbidden) != "" {
			t.Fatalf("framed metadata unexpectedly stored %q = %q", forbidden, meta.Headers.Get(forbidden))
		}
	}
}

func TestTagManifestTTLRevalidationAndAcceptIsolation(t *testing.T) {
	const (
		indexType    = "application/vnd.oci.image.index.v1+json"
		manifestType = "application/vnd.oci.image.manifest.v1+json"
	)
	indexV1 := `{"schemaVersion":2,"manifests":[{"digest":"sha256:v1"}]}`
	indexV2 := `{"schemaVersion":2,"manifests":[{"digest":"sha256:v2"}]}`
	singleV1 := `{"schemaVersion":2,"config":{"digest":"sha256:single"}}`

	var (
		mu             sync.Mutex
		currentIndex   = indexV1
		sendETag       = true
		lastIfNone     string
		upstreamHits   atomic.Int32
		reval304Counts atomic.Int32
	)

	env := newTestEnv(t, []string{"registry.example.com"}, map[string]http.Handler{
		"registry.example.com": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			mu.Lock()
			inm := r.Header.Get("If-None-Match")
			lastIfNone = inm
			accept := r.Header.Get("Accept")
			body, ct := currentIndex, indexType
			if strings.Contains(accept, manifestType) && !strings.Contains(accept, indexType) {
				body, ct = singleV1, manifestType
			}
			digest := sha256Digest(body)
			etag := `"` + digest + `"`
			withETag := sendETag
			mu.Unlock()

			if inm != "" && (inm == etag || inm == digest) {
				reval304Counts.Add(1)
				// Omit Content-Type and Docker-Distribution-Api-Version on 304 to verify cached metadata is preserved.
				w.Header().Set("ETag", etag)
				w.Header().Set("Docker-Content-Digest", digest)
				w.Header().Set("X-Mutable", "v2")
				w.Header().Set("X-Revalidated", "yes")
				w.Header().Set("Connection", "X-304-Hop")
				w.Header().Set("X-304-Hop", "drop")
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Docker-Content-Digest", digest)
			w.Header().Set("X-Origin-Only", "keep-me")
			w.Header().Set("X-Mutable", "v1")
			if withETag {
				w.Header().Set("ETag", etag)
			}
			_, _ = io.WriteString(w, body)
		}),
	}, func(cfg *Config, _ *diskcache.Config) {
		cfg.TagTTL = 10 * time.Second
	})

	path := "/v2/library/alpine/manifests/latest"
	indexDigestV1 := sha256Digest(indexV1)
	indexDigestV2 := sha256Digest(indexV2)
	singleDigest := sha256Digest(singleV1)

	// 1. Multi-arch Accept caches indexV1.
	code, hdr, body := env.do(t, http.MethodGet, "registry.example.com", path, map[string]string{
		"Accept": indexType,
	})
	if code != http.StatusOK || body != indexV1 || hdr.Get("Content-Type") != indexType || hdr.Get("Docker-Content-Digest") != indexDigestV1 {
		t.Fatalf("multi-arch GET = (%d, ct=%q, d=%q, body=%q)", code, hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"), body)
	}

	// 2. Single-arch Accept must not collide with multi-arch entry.
	code, hdr, body = env.do(t, http.MethodGet, "registry.example.com", path, map[string]string{
		"Accept": manifestType,
	})
	if code != http.StatusOK || body != singleV1 || hdr.Get("Content-Type") != manifestType || hdr.Get("Docker-Content-Digest") != singleDigest {
		t.Fatalf("single-arch GET = (%d, ct=%q, d=%q, body=%q)", code, hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"), body)
	}
	if upstreamHits.Load() != 2 {
		t.Fatalf("upstream hits after 2 distinct Accept = %d, want 2", upstreamHits.Load())
	}

	// 3. Within TTL: hits cache with zero upstream calls.
	*env.now = env.now.Add(5 * time.Second)
	code, _, body = env.do(t, http.MethodGet, "registry.example.com", path, map[string]string{
		"Accept": indexType,
	})
	if code != http.StatusOK || body != indexV1 || upstreamHits.Load() != 2 {
		t.Fatalf("within-TTL GET = (%d, %q, hits=%d), want cached hit", code, body, upstreamHits.Load())
	}

	// 4. Past TTL while unchanged: revalidates with If-None-Match -> 304 -> serves 200 with preserved headers & refreshes TTL.
	*env.now = env.now.Add(6 * time.Second)
	code, hdr, body = env.do(t, http.MethodGet, "registry.example.com", path, map[string]string{
		"Accept": indexType,
	})
	if code != http.StatusOK || body != indexV1 {
		t.Fatalf("revalidated GET = (%d, %q), want (200, %q)", code, body, indexV1)
	}
	if hdr.Get("Content-Type") != indexType || hdr.Get("Docker-Content-Digest") != indexDigestV1 {
		t.Fatalf("revalidated headers = (ct=%q, d=%q)", hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"))
	}
	if hdr.Get("Docker-Distribution-Api-Version") != "registry/2.0" || hdr.Get("X-Origin-Only") != "keep-me" {
		t.Fatalf("304 lost existing headers: api=%q origin=%q", hdr.Get("Docker-Distribution-Api-Version"), hdr.Get("X-Origin-Only"))
	}
	if !slices.Equal(hdr.Values("X-Mutable"), []string{"v2"}) || hdr.Get("X-Revalidated") != "yes" {
		t.Fatalf("304 did not merge updated headers: mutable=%v reval=%q", hdr.Values("X-Mutable"), hdr.Get("X-Revalidated"))
	}
	if !slices.Equal(hdr.Values("ETag"), []string{`"` + indexDigestV1 + `"`}) || hdr.Get("X-304-Hop") != "" {
		t.Fatalf("304 ETag/hop headers unexpected: etag=%v hop=%q", hdr.Values("ETag"), hdr.Get("X-304-Hop"))
	}
	if reval304Counts.Load() != 1 || upstreamHits.Load() != 3 {
		t.Fatalf("revalidation counts = (304:%d, hits:%d), want (1, 3)", reval304Counts.Load(), upstreamHits.Load())
	}
	mu.Lock()
	gotINM := lastIfNone
	mu.Unlock()
	if gotINM != `"`+indexDigestV1+`"` {
		t.Fatalf("If-None-Match = %q, want %q", gotINM, `"`+indexDigestV1+`"`)
	}

	// Subsequent GET within refreshed TTL must hit cache with zero upstream calls and merged headers.
	*env.now = env.now.Add(5 * time.Second)
	code, hdr, body = env.do(t, http.MethodGet, "registry.example.com", path, map[string]string{
		"Accept": indexType,
	})
	if code != http.StatusOK || body != indexV1 || upstreamHits.Load() != 3 {
		t.Fatalf("post-304 cached GET = (%d, %q, hits=%d), want cached", code, body, upstreamHits.Load())
	}
	if hdr.Get("Docker-Distribution-Api-Version") != "registry/2.0" || hdr.Get("X-Origin-Only") != "keep-me" || hdr.Get("X-Mutable") != "v2" || hdr.Get("X-Revalidated") != "yes" {
		t.Fatalf("post-304 cached headers = (api=%q, origin=%q, mutable=%q, reval=%q)",
			hdr.Get("Docker-Distribution-Api-Version"), hdr.Get("X-Origin-Only"), hdr.Get("X-Mutable"), hdr.Get("X-Revalidated"))
	}

	// 5. Past TTL after tag updates upstream: fetches new manifest (200) and updates cache.
	mu.Lock()
	currentIndex = indexV2
	sendETag = false // Also verify fallback If-None-Match from Docker-Content-Digest below.
	mu.Unlock()
	*env.now = env.now.Add(6 * time.Second)

	code, hdr, body = env.do(t, http.MethodGet, "registry.example.com", path, map[string]string{
		"Accept": indexType,
	})
	if code != http.StatusOK || body != indexV2 || hdr.Get("Docker-Content-Digest") != indexDigestV2 {
		t.Fatalf("updated tag GET = (%d, d=%q, body=%q), want v2", code, hdr.Get("Docker-Content-Digest"), body)
	}
	if upstreamHits.Load() != 4 {
		t.Fatalf("upstream hits after tag update = %d, want 4", upstreamHits.Load())
	}

	// 6. Expire again when cached entry had no ETag: If-None-Match falls back to quoted Docker-Content-Digest.
	*env.now = env.now.Add(11 * time.Second)
	code, _, body = env.do(t, http.MethodGet, "registry.example.com", path, map[string]string{
		"Accept": indexType,
	})
	if code != http.StatusOK || body != indexV2 || reval304Counts.Load() != 2 {
		t.Fatalf("digest-fallback 304 GET = (%d, %q, 304s=%d), want (200, v2, 2)", code, body, reval304Counts.Load())
	}
}

func TestCachedHeadAndRange(t *testing.T) {
	blobData := "0123456789abcdef"
	blobDigest := sha256Digest(blobData)
	manifestData := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`
	manifestDigest := sha256Digest(manifestData)
	const manifestType = "application/vnd.oci.image.manifest.v1+json"

	var getHits, headHits atomic.Int32
	env := newTestEnv(t, []string{"registry.example.com"}, map[string]http.Handler{
		"registry.example.com": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead {
				headHits.Add(1)
			} else {
				getHits.Add(1)
			}
			switch r.URL.Path {
			case "/v2/repo/blobs/" + blobDigest:
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Docker-Content-Digest", blobDigest)
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(blobData)))
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(w, blobData)
				}
			case "/v2/repo/manifests/" + manifestDigest:
				w.Header().Set("Content-Type", manifestType)
				w.Header().Set("Docker-Content-Digest", manifestDigest)
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(manifestData)))
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(w, manifestData)
				}
			default:
				http.NotFound(w, r)
			}
		}),
	}, nil)

	blobPath := "/v2/repo/blobs/" + blobDigest
	manifestPath := "/v2/repo/manifests/" + manifestDigest

	// HEAD on uncached blob passes through as HEAD without triggering a GET download.
	code, hdr, body := env.do(t, http.MethodHead, "registry.example.com", blobPath, nil)
	if code != http.StatusOK || body != "" || hdr.Get("Content-Length") != "16" {
		t.Fatalf("uncached HEAD = (%d, len=%q, body=%q)", code, hdr.Get("Content-Length"), body)
	}
	if headHits.Load() != 1 || getHits.Load() != 0 {
		t.Fatalf("uncached HEAD hits = (head:%d, get:%d), want (1, 0)", headHits.Load(), getHits.Load())
	}

	// Populate blob and manifest in cache via GET.
	for _, p := range []string{blobPath, manifestPath} {
		code, _, _ := env.do(t, http.MethodGet, "registry.example.com", p, nil)
		if code != http.StatusOK {
			t.Fatalf("seed GET %s = %d, want 200", p, code)
		}
	}
	if getHits.Load() != 2 {
		t.Fatalf("seed getHits = %d, want 2", getHits.Load())
	}

	// HEAD on cached blob & manifest: zero upstream calls.
	code, hdr, body = env.do(t, http.MethodHead, "registry.example.com", blobPath, nil)
	if code != http.StatusOK || body != "" || hdr.Get("Content-Length") != "16" || hdr.Get("Docker-Content-Digest") != blobDigest {
		t.Fatalf("cached blob HEAD = (%d, len=%q, d=%q, body=%q)", code, hdr.Get("Content-Length"), hdr.Get("Docker-Content-Digest"), body)
	}
	code, hdr, body = env.do(t, http.MethodHead, "registry.example.com", manifestPath, nil)
	if code != http.StatusOK || body != "" || hdr.Get("Content-Type") != manifestType || hdr.Get("Docker-Content-Digest") != manifestDigest {
		t.Fatalf("cached manifest HEAD = (%d, ct=%q, d=%q, body=%q)", code, hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"), body)
	}

	// Range GET on cached blob & manifest: 206 Partial Content, zero upstream calls.
	code, hdr, body = env.do(t, http.MethodGet, "registry.example.com", blobPath, map[string]string{
		"Range": "bytes=4-9",
	})
	if code != http.StatusPartialContent || body != "456789" || hdr.Get("Content-Range") != "bytes 4-9/16" {
		t.Fatalf("cached blob Range = (%d, cr=%q, body=%q)", code, hdr.Get("Content-Range"), body)
	}
	code, hdr, body = env.do(t, http.MethodGet, "registry.example.com", manifestPath, map[string]string{
		"Range": "bytes=0-15",
	})
	if code != http.StatusPartialContent || body != manifestData[:16] || hdr.Get("Content-Type") != manifestType {
		t.Fatalf("cached manifest Range = (%d, ct=%q, body=%q)", code, hdr.Get("Content-Type"), body)
	}
	if headHits.Load() != 1 || getHits.Load() != 2 {
		t.Fatalf("cached HEAD/Range hit upstream: head=%d get=%d, want (1, 2)", headHits.Load(), getHits.Load())
	}
}

func TestConcurrentBlobMissSingleflight(t *testing.T) {
	blobData := "shared-concurrent-blob-payload"
	digest := sha256Digest(blobData)
	var hits atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})

	env := newTestEnv(t, []string{"registry.example.com"}, map[string]http.Handler{
		"registry.example.com": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Docker-Content-Digest", digest)
			_, _ = io.WriteString(w, blobData)
		}),
	}, nil)

	path := "/v2/library/alpine/blobs/" + digest
	const concurrency = 10
	var wg sync.WaitGroup
	errs := make(chan string, concurrency)
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, hdr, body := env.do(t, http.MethodGet, "registry.example.com", path, nil)
			if code != http.StatusOK || body != blobData || hdr.Get("Docker-Content-Digest") != digest {
				errs <- fmt.Sprintf("GET = (%d, d=%q, body=%q)", code, hdr.Get("Docker-Content-Digest"), body)
			}
		}()
	}

	<-started
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	for msg := range errs {
		t.Fatal(msg)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits for %d concurrent misses = %d, want 1", concurrency, got)
	}
}

func TestOversizedBlobAndNon200Streaming(t *testing.T) {
	smallBlob := "small"
	smallDigest := sha256Digest(smallBlob)
	bigBlob := strings.Repeat("B", 512)
	bigDigest := sha256Digest(bigBlob)
	missingDigest := sha256Digest("missing")
	unauthDigest := sha256Digest("unauth")
	hugeErrDigest := sha256Digest("huge-err")
	hugeErrBody := strings.Repeat("E", maxErrorBodyBytes+1024)

	var smallHits, missingHits, unauthHits atomic.Int32
	env := newTestEnv(t, []string{"registry.example.com"}, map[string]http.Handler{
		"registry.example.com": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/repo/blobs/" + smallDigest:
				smallHits.Add(1)
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = io.WriteString(w, smallBlob)
			case "/v2/repo/blobs/" + bigDigest:
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = io.WriteString(w, bigBlob)
			case "/v2/repo/blobs/" + missingDigest:
				missingHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"errors":[{"code":"BLOB_UNKNOWN"}]}`)
			case "/v2/repo/blobs/" + unauthDigest:
				unauthHits.Add(1)
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://auth.example.com/token"`)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`)
			case "/v2/repo/blobs/" + hugeErrDigest:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, hugeErrBody)
			default:
				http.NotFound(w, r)
			}
		}),
	}, func(_ *Config, cacheCfg *diskcache.Config) {
		cacheCfg.MaxBytes = 256
	})

	// Cache a small blob first.
	code, _, body := env.do(t, http.MethodGet, "registry.example.com", "/v2/repo/blobs/"+smallDigest, nil)
	if code != http.StatusOK || body != smallBlob {
		t.Fatalf("small blob GET = (%d, %q), want (200, %q)", code, body, smallBlob)
	}

	// Oversized blob streams cleanly without caching or evicting the small blob.
	code, _, body = env.do(t, http.MethodGet, "registry.example.com", "/v2/repo/blobs/"+bigDigest, nil)
	if code != http.StatusOK || body != bigBlob {
		t.Fatalf("oversized blob GET = (%d, len=%d), want (200, %d)", code, len(body), len(bigBlob))
	}
	entries, err := os.ReadDir(env.cacheDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("cache dir entries = %d, want 1", len(entries))
	}
	code, _, body = env.do(t, http.MethodGet, "registry.example.com", "/v2/repo/blobs/"+smallDigest, nil)
	if code != http.StatusOK || body != smallBlob || smallHits.Load() != 1 {
		t.Fatalf("small blob after oversized = (%d, %q, hits=%d), want cached", code, body, smallHits.Load())
	}

	// 404 and 401 responses are passed through without caching.
	for range 2 {
		code, _, body = env.do(t, http.MethodGet, "registry.example.com", "/v2/repo/blobs/"+missingDigest, nil)
		if code != http.StatusNotFound || !strings.Contains(body, "BLOB_UNKNOWN") {
			t.Fatalf("404 GET = (%d, %q)", code, body)
		}
		code, hdr, _ := env.do(t, http.MethodGet, "registry.example.com", "/v2/repo/blobs/"+unauthDigest, nil)
		if code != http.StatusUnauthorized || !strings.Contains(hdr.Get("WWW-Authenticate"), "Bearer") {
			t.Fatalf("401 GET = (%d, www-auth=%q)", code, hdr.Get("WWW-Authenticate"))
		}
	}
	if missingHits.Load() != 2 || unauthHits.Load() != 2 {
		t.Fatalf("non-200 hits = (404:%d, 401:%d), want (2, 2)", missingHits.Load(), unauthHits.Load())
	}

	// Large non-200 response (> maxErrorBodyBytes) streams cleanly without truncation.
	code, _, body = env.do(t, http.MethodGet, "registry.example.com", "/v2/repo/blobs/"+hugeErrDigest, nil)
	if code != http.StatusInternalServerError || body != hugeErrBody {
		t.Fatalf("large 500 GET = (%d, len=%d), want (500, %d)", code, len(body), len(hugeErrBody))
	}
}

func TestClassifyPath(t *testing.T) {
	validDigest := sha256Digest("test")
	cases := []struct {
		path       string
		wantKind   routeKind
		wantDigest string
	}{
		{"/v2/", routePassthrough, ""},
		{"/v2/_catalog", routePassthrough, ""},
		{"/v2/library/alpine/tags/list", routePassthrough, ""},
		{"/v2/library/alpine/blobs/uploads/uuid", routePassthrough, ""},
		{"/v2/library/alpine/blobs/sha256:short", routePassthrough, ""},
		{"/v2/library/alpine/blobs/" + validDigest, routeBlob, validDigest},
		{"/v2/org/team/repo/blobs/" + validDigest, routeBlob, validDigest},
		{"/v2/a/../b/blobs/" + validDigest, routePassthrough, ""},
		{"/v2/blobs/" + validDigest, routePassthrough, ""},
		{"/v2/library/alpine/manifests/" + validDigest, routeDigestManifest, validDigest},
		{"/v2/library/alpine/manifests/latest", routeTagManifest, ""},
		{"/v2/library/alpine/manifests/v1.2.3-rc_1", routeTagManifest, ""},
		{"/v2/library/alpine/manifests/.badtag", routePassthrough, ""},
		{"/v2/library/alpine/manifests/sha256:not64", routePassthrough, ""},
		{"/v2/library/alpine/referrers/" + validDigest, routePassthrough, ""},
	}
	for _, tc := range cases {
		kind, digest := classifyPath(tc.path)
		if kind != tc.wantKind || digest != tc.wantDigest {
			t.Errorf("classifyPath(%q) = (%v, %q), want (%v, %q)", tc.path, kind, digest, tc.wantKind, tc.wantDigest)
		}
	}
}
