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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func digestOf(data string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(data)))
}

func newTestCache(t *testing.T, upstream http.Handler, customize func(*Config)) (*Handler, string, *httptest.Server, *time.Time) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)

	now := time.Now().Truncate(time.Second)
	var cfg Config
	cfg.InitDefaults()
	cfg.CacheDir = t.TempDir()
	if customize != nil {
		customize(&cfg)
	}
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	h.upstreamBase = func(string) string { return up.URL }
	h.retryDelay = time.Millisecond
	h.now = func() time.Time { return now }

	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return h, cfg.CacheDir, srv, &now
}

func doHostReq(t *testing.T, srv *httptest.Server, method, host, path string, headers map[string]string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if host != "" {
		req.Host = host
	}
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
		t.Fatalf("reading response body: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("closing response body: %v", closeErr)
	}
	return resp.StatusCode, resp.Header, string(body)
}

func TestConfigValidation(t *testing.T) {
	t.Run("InitDefaults populates standard registries and positive limits", func(t *testing.T) {
		var cfg Config
		cfg.InitDefaults()
		if len(cfg.AllowedRegistries) == 0 || cfg.TagTTL <= 0 || cfg.MaxCacheBytes <= 0 {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
	})

	for _, tc := range []struct {
		name string
		mod  func(*Config)
	}{
		{"empty allowlist", func(c *Config) { c.AllowedRegistries = nil }},
		{"universal wildcard", func(c *Config) { c.AllowedRegistries = []string{"*"} }},
		{"single-label wildcard", func(c *Config) { c.AllowedRegistries = []string{"*.dev"} }},
		{"scheme in pattern", func(c *Config) { c.AllowedRegistries = []string{"https://ghcr.io"} }},
		{"port in pattern", func(c *Config) { c.AllowedRegistries = []string{"ghcr.io:443"} }},
		{"negative TagTTL", func(c *Config) { c.TagTTL = -time.Second }},
		{"negative MaxCacheBytes", func(c *Config) { c.MaxCacheBytes = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			cfg.InitDefaults()
			cfg.CacheDir = t.TempDir()
			tc.mod(&cfg)
			if _, err := NewHandler(cfg); err == nil {
				t.Fatalf("NewHandler accepted invalid config %q, want error", tc.name)
			}
		})
	}
}

func TestV2AuthChallengeAndPassthrough(t *testing.T) {
	const challenge = `Bearer realm="https://auth.docker.io/token",service="registry.docker.io"`
	var hits atomic.Int32

	_, _, srv, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/v2/":
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			if r.Header.Get("Authorization") != "Bearer valid-token" {
				w.Header().Set("WWW-Authenticate", challenge)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{}`)
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"valid-token","query":"`+r.URL.RawQuery+`"}`)
		default:
			http.NotFound(w, r)
		}
	}), nil)

	// Unauthenticated /v2/ returns 401 with WWW-Authenticate challenge and is never cached.
	code, hdr, body := doHostReq(t, srv, http.MethodGet, "registry-1.docker.io", "/v2/", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("GET /v2/ status = %d, want 401", code)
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

	// Authenticated /v2/ passes Authorization through and succeeds.
	code, _, body = doHostReq(t, srv, http.MethodGet, "registry-1.docker.io", "/v2/", map[string]string{
		"Authorization": "Bearer valid-token",
	})
	if code != http.StatusOK || body != `{}` {
		t.Fatalf("authenticated GET /v2/ = (%d, %q), want (200, {})", code, body)
	}

	// Same-host token endpoint (e.g. ghcr.io/token?...) passes through with query string.
	code, _, body = doHostReq(t, srv, http.MethodGet, "ghcr.io", "/token?service=ghcr.io&scope=repository:org/app:pull", nil)
	if code != http.StatusOK || !strings.Contains(body, "scope=repository:org/app:pull") {
		t.Fatalf("GET /token = (%d, %q), want 200 with query preserved", code, body)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("upstream hits = %d, want 3 (un-cached passthrough)", got)
	}
}

func TestBlobRedirectFollowingAndCaching(t *testing.T) {
	blobData := "layer-tar-gzip-binary-payload-0123456789"
	digest := digestOf(blobData)
	blobPath := "/v2/library/alpine/blobs/" + digest

	var cdnHits atomic.Int32
	var cdnSawAuth atomic.Bool
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			cdnSawAuth.Store(true)
			http.Error(w, "unexpected authorization header on CDN", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(blobData)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, blobData)
		}
	}))
	t.Cleanup(cdn.Close)

	var registryHits atomic.Int32
	_, _, srv, now := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		registryHits.Add(1)
		if r.Header.Get("Authorization") != "Bearer registry-secret" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://ghcr.io/token"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == blobPath {
			w.Header().Set("Docker-Content-Digest", digest)
			http.Redirect(w, r, cdn.URL+"/signed-blob?sig=abc", http.StatusTemporaryRedirect)
			return
		}
		http.NotFound(w, r)
	}), nil)

	authHdr := map[string]string{"Authorization": "Bearer registry-secret"}

	// First GET follows 307 redirect to CDN (stripping Authorization) and caches blob on disk.
	code, hdr, body := doHostReq(t, srv, http.MethodGet, "ghcr.io", blobPath, authHdr)
	if code != http.StatusOK || body != blobData {
		t.Fatalf("first GET blob = (%d, %q), want (200, %q)", code, body, blobData)
	}
	if got := hdr.Get("Docker-Content-Digest"); got != digest {
		t.Fatalf("Docker-Content-Digest = %q, want %q", got, digest)
	}
	if cdnSawAuth.Load() {
		t.Fatal("Authorization header leaked across host redirect to CDN")
	}
	if registryHits.Load() != 1 || cdnHits.Load() != 1 {
		t.Fatalf("hits after first GET: registry=%d cdn=%d, want 1, 1", registryHits.Load(), cdnHits.Load())
	}

	// Second GET well past TagTTL serves from disk cache with zero upstream or CDN calls.
	*now = now.Add(365 * 24 * time.Hour)
	code, hdr, body = doHostReq(t, srv, http.MethodGet, "ghcr.io", blobPath, authHdr)
	if code != http.StatusOK || body != blobData {
		t.Fatalf("cached GET blob = (%d, %q), want (200, %q)", code, body, blobData)
	}
	if got := hdr.Get("Docker-Content-Digest"); got != digest {
		t.Fatalf("cached Docker-Content-Digest = %q, want %q", got, digest)
	}
	if registryHits.Load() != 1 || cdnHits.Load() != 1 {
		t.Fatalf("hits after cached GET: registry=%d cdn=%d, want 1, 1", registryHits.Load(), cdnHits.Load())
	}

	// Range request on cached blob returns 206 Partial Content with zero upstream calls.
	code, hdr, body = doHostReq(t, srv, http.MethodGet, "ghcr.io", blobPath, map[string]string{
		"Range": "bytes=0-4",
	})
	if code != http.StatusPartialContent || body != blobData[:5] {
		t.Fatalf("Range GET blob = (%d, %q), want (206, %q)", code, body, blobData[:5])
	}
	if got := hdr.Get("Content-Range"); got != fmt.Sprintf("bytes 0-4/%d", len(blobData)) {
		t.Fatalf("Content-Range = %q, want bytes 0-4/%d", got, len(blobData))
	}
	if registryHits.Load() != 1 || cdnHits.Load() != 1 {
		t.Fatalf("hits after Range GET: registry=%d cdn=%d, want 1, 1", registryHits.Load(), cdnHits.Load())
	}
}

func TestDigestManifestImmutableCaching(t *testing.T) {
	const mediaType = "application/vnd.oci.image.manifest.v1+json"
	manifestBody := `{"schemaVersion":2,"mediaType":"` + mediaType + `","layers":[]}`
	digest := digestOf(manifestBody)
	manifestPath := "/v2/gke-labs/demo/manifests/" + digest

	var hits atomic.Int32
	_, _, srv, now := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != manifestPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Docker-Content-Digest", digest)
		_, _ = io.WriteString(w, manifestBody)
	}), nil)

	code, hdr, body := doHostReq(t, srv, http.MethodGet, "ghcr.io", manifestPath, map[string]string{
		"Accept": mediaType,
	})
	if code != http.StatusOK || body != manifestBody {
		t.Fatalf("GET digest manifest = (%d, %q), want (200, %q)", code, body, manifestBody)
	}
	if hdr.Get("Content-Type") != mediaType {
		t.Fatalf("Content-Type = %q, want %q", hdr.Get("Content-Type"), mediaType)
	}
	if hdr.Get("Docker-Content-Digest") != digest {
		t.Fatalf("Docker-Content-Digest = %q, want %q", hdr.Get("Docker-Content-Digest"), digest)
	}

	// Immutable: stays cached indefinitely well past TagTTL.
	*now = now.Add(365 * 24 * time.Hour)
	code, hdr, body = doHostReq(t, srv, http.MethodGet, "ghcr.io", manifestPath, nil)
	if code != http.StatusOK || body != manifestBody {
		t.Fatalf("cached GET digest manifest = (%d, %q), want (200, %q)", code, body, manifestBody)
	}
	if hdr.Get("Content-Type") != mediaType || hdr.Get("Docker-Content-Digest") != digest {
		t.Fatalf("cached headers = (ct=%q, digest=%q), want (%q, %q)",
			hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"), mediaType, digest)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}
}

func TestTagManifestTTLAnd304Revalidation(t *testing.T) {
	const mediaTypeV1 = "application/vnd.docker.distribution.manifest.v2+json"
	const mediaTypeV2 = "application/vnd.oci.image.manifest.v1+json"
	bodyV1 := `{"schemaVersion":2,"config":{"digest":"sha256:1111"}}`
	bodyV2 := `{"schemaVersion":2,"config":{"digest":"sha256:2222"}}`
	digestV1 := digestOf(bodyV1)
	digestV2 := digestOf(bodyV2)
	tagPath := "/v2/library/alpine/manifests/latest"

	var hits atomic.Int32
	var notModifiedHits atomic.Int32
	var version atomic.Int32
	version.Store(1)

	_, _, srv, now := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != tagPath {
			http.NotFound(w, r)
			return
		}
		var body, digest, mediaType string
		if version.Load() == 1 {
			body, digest, mediaType = bodyV1, digestV1, mediaTypeV1
		} else {
			body, digest, mediaType = bodyV2, digestV2, mediaTypeV2
		}
		etag := `"` + digest + `"`
		if r.Header.Get("If-None-Match") == etag {
			notModifiedHits.Add(1)
			w.Header().Set("ETag", etag)
			w.Header().Set("Docker-Content-Digest", digest)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Docker-Content-Digest", digest)
		w.Header().Set("ETag", etag)
		_, _ = io.WriteString(w, body)
	}), func(cfg *Config) {
		cfg.TagTTL = 10 * time.Second
	})

	// Initial fetch caches v1.
	code, hdr, body := doHostReq(t, srv, http.MethodGet, "registry-1.docker.io", tagPath, nil)
	if code != http.StatusOK || body != bodyV1 {
		t.Fatalf("initial GET tag = (%d, %q), want (200, %q)", code, body, bodyV1)
	}
	if hdr.Get("Content-Type") != mediaTypeV1 || hdr.Get("Docker-Content-Digest") != digestV1 {
		t.Fatalf("initial headers = (ct=%q, digest=%q)", hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"))
	}

	// Within TTL: served directly from cache with zero upstream calls.
	*now = now.Add(5 * time.Second)
	code, _, body = doHostReq(t, srv, http.MethodGet, "registry-1.docker.io", tagPath, nil)
	if code != http.StatusOK || body != bodyV1 || hits.Load() != 1 {
		t.Fatalf("within-TTL GET = (%d, %q, hits=%d), want cached v1", code, body, hits.Load())
	}

	// Past TTL while upstream is unchanged: conditional If-None-Match receives 304 and refreshes TTL.
	*now = now.Add(6 * time.Second)
	code, hdr, body = doHostReq(t, srv, http.MethodGet, "registry-1.docker.io", tagPath, nil)
	if code != http.StatusOK || body != bodyV1 {
		t.Fatalf("revalidated GET = (%d, %q), want (200, v1)", code, body)
	}
	if hdr.Get("Content-Type") != mediaTypeV1 || hdr.Get("Docker-Content-Digest") != digestV1 {
		t.Fatalf("revalidated headers = (ct=%q, digest=%q)", hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"))
	}
	if hits.Load() != 2 || notModifiedHits.Load() != 1 {
		t.Fatalf("hits=%d notModified=%d, want 2, 1", hits.Load(), notModifiedHits.Load())
	}

	// Immediately after 304 refresh, subsequent request within refreshed TTL hits cache without upstream.
	version.Store(2)
	*now = now.Add(5 * time.Second)
	code, _, body = doHostReq(t, srv, http.MethodGet, "registry-1.docker.io", tagPath, nil)
	if code != http.StatusOK || body != bodyV1 || hits.Load() != 2 {
		t.Fatalf("post-304 within-TTL GET = (%d, %q, hits=%d), want cached v1", code, body, hits.Load())
	}

	// Past refreshed TTL after upstream tag updated to v2: receives 200 and updates cache.
	*now = now.Add(6 * time.Second)
	code, hdr, body = doHostReq(t, srv, http.MethodGet, "registry-1.docker.io", tagPath, nil)
	if code != http.StatusOK || body != bodyV2 {
		t.Fatalf("updated tag GET = (%d, %q), want (200, v2)", code, body)
	}
	if hdr.Get("Content-Type") != mediaTypeV2 || hdr.Get("Docker-Content-Digest") != digestV2 {
		t.Fatalf("updated headers = (ct=%q, digest=%q)", hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"))
	}
	if hits.Load() != 3 {
		t.Fatalf("hits = %d, want 3", hits.Load())
	}
}

func TestHeadOnCachedAndUncachedArtifacts(t *testing.T) {
	blobData := "cached-blob-contents-for-head"
	blobDigest := digestOf(blobData)
	blobPath := "/v2/org/app/blobs/" + blobDigest

	uncachedBlobData := "large-uncached-blob-should-not-download-on-head"
	uncachedBlobDigest := digestOf(uncachedBlobData)
	uncachedBlobPath := "/v2/org/app/blobs/" + uncachedBlobDigest

	const manifestType = "application/vnd.oci.image.index.v1+json"
	manifestData := `{"schemaVersion":2,"manifests":[]}`
	manifestDigest := digestOf(manifestData)
	manifestPath := "/v2/org/app/manifests/" + manifestDigest

	var blobGetHits atomic.Int32
	var uncachedBlobHeadHits atomic.Int32
	var uncachedBlobGetHits atomic.Int32
	var manifestHits atomic.Int32

	_, _, srv, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case blobPath:
			blobGetHits.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Docker-Content-Digest", blobDigest)
			_, _ = io.WriteString(w, blobData)
		case uncachedBlobPath:
			if r.Method == http.MethodHead {
				uncachedBlobHeadHits.Add(1)
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", strconv.Itoa(len(uncachedBlobData)))
				w.WriteHeader(http.StatusOK)
				return
			}
			uncachedBlobGetHits.Add(1)
			_, _ = io.WriteString(w, uncachedBlobData)
		case manifestPath:
			manifestHits.Add(1)
			w.Header().Set("Content-Type", manifestType)
			w.Header().Set("Docker-Content-Digest", manifestDigest)
			_, _ = io.WriteString(w, manifestData)
		default:
			http.NotFound(w, r)
		}
	}), nil)

	// Populate blob and manifest caches.
	code, _, body := doHostReq(t, srv, http.MethodGet, "quay.io", blobPath, nil)
	if code != http.StatusOK || body != blobData {
		t.Fatalf("GET blob = (%d, %q)", code, body)
	}
	code, _, body = doHostReq(t, srv, http.MethodGet, "quay.io", manifestPath, nil)
	if code != http.StatusOK || body != manifestData {
		t.Fatalf("GET manifest = (%d, %q)", code, body)
	}

	// HEAD on cached blob returns metadata with zero upstream hits.
	code, hdr, body := doHostReq(t, srv, http.MethodHead, "quay.io", blobPath, nil)
	if code != http.StatusOK || body != "" {
		t.Fatalf("HEAD cached blob = (%d, %q), want (200, empty)", code, body)
	}
	if hdr.Get("Content-Length") != strconv.Itoa(len(blobData)) ||
		hdr.Get("Content-Type") != "application/octet-stream" ||
		hdr.Get("Docker-Content-Digest") != blobDigest {
		t.Fatalf("HEAD cached blob headers = (len=%q, ct=%q, digest=%q)",
			hdr.Get("Content-Length"), hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"))
	}
	if blobGetHits.Load() != 1 {
		t.Fatalf("blob upstream hits = %d, want 1", blobGetHits.Load())
	}

	// HEAD on cached manifest returns metadata with zero upstream hits.
	code, hdr, body = doHostReq(t, srv, http.MethodHead, "quay.io", manifestPath, nil)
	if code != http.StatusOK || body != "" {
		t.Fatalf("HEAD cached manifest = (%d, %q), want (200, empty)", code, body)
	}
	if hdr.Get("Content-Length") != strconv.Itoa(len(manifestData)) ||
		hdr.Get("Content-Type") != manifestType ||
		hdr.Get("Docker-Content-Digest") != manifestDigest {
		t.Fatalf("HEAD cached manifest headers = (len=%q, ct=%q, digest=%q)",
			hdr.Get("Content-Length"), hdr.Get("Content-Type"), hdr.Get("Docker-Content-Digest"))
	}
	if manifestHits.Load() != 1 {
		t.Fatalf("manifest upstream hits = %d, want 1", manifestHits.Load())
	}

	// HEAD on uncached blob proxies HEAD upstream without issuing a GET download.
	code, hdr, body = doHostReq(t, srv, http.MethodHead, "quay.io", uncachedBlobPath, nil)
	if code != http.StatusOK || body != "" {
		t.Fatalf("HEAD uncached blob = (%d, %q), want (200, empty)", code, body)
	}
	if hdr.Get("Content-Length") != strconv.Itoa(len(uncachedBlobData)) ||
		hdr.Get("Docker-Content-Digest") != uncachedBlobDigest {
		t.Fatalf("HEAD uncached blob headers = (len=%q, digest=%q)",
			hdr.Get("Content-Length"), hdr.Get("Docker-Content-Digest"))
	}
	if uncachedBlobHeadHits.Load() != 1 || uncachedBlobGetHits.Load() != 0 {
		t.Fatalf("uncached blob hits: HEAD=%d GET=%d, want 1, 0",
			uncachedBlobHeadHits.Load(), uncachedBlobGetHits.Load())
	}
}

func TestHostAllowlistReadOnlyAndHealthz(t *testing.T) {
	var upstreamHits atomic.Int32
	_, _, srv, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}), nil)

	// /healthz works regardless of Host (e.g. Kubernetes pod IP probe).
	code, _, body := doHostReq(t, srv, http.MethodGet, "10.244.0.15:8080", "/healthz", nil)
	if code != http.StatusOK || strings.TrimSpace(body) != "ok" {
		t.Fatalf("GET /healthz = (%d, %q), want (200, ok)", code, body)
	}
	code, _, body = doHostReq(t, srv, http.MethodHead, "10.244.0.15:8080", "/healthz", nil)
	if code != http.StatusOK || body != "" {
		t.Fatalf("HEAD /healthz = (%d, %q), want (200, empty)", code, body)
	}

	// Allowed exact, case-insensitive, :443 port, and single-label wildcard hosts pass.
	for _, host := range []string{
		"ghcr.io",
		"GHCR.IO:443",
		"registry.k8s.io",
		"gcr.io",
		"us-docker.pkg.dev",
		"europe-west1-docker.pkg.dev:443",
	} {
		code, _, _ = doHostReq(t, srv, http.MethodGet, host, "/v2/", nil)
		if code != http.StatusOK {
			t.Fatalf("GET /v2/ Host=%q = %d, want 200", host, code)
		}
	}

	hitsBeforeReject := upstreamHits.Load()

	// Disallowed hosts and non-443 ports are rejected with 403 without hitting upstream.
	for _, host := range []string{
		"evil.example.com",
		"ghcr.io:8080",
		"pkg.dev",
		"evilpkg.dev",
		"a.b.pkg.dev",
		"127.0.0.1",
		"ghcr.io.evil.com",
	} {
		code, _, _ = doHostReq(t, srv, http.MethodGet, host, "/v2/", nil)
		if code != http.StatusForbidden {
			t.Fatalf("GET /v2/ Host=%q = %d, want 403", host, code)
		}
	}

	// Write methods are rejected with 405 Method Not Allowed.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		code, hdr, _ := doHostReq(t, srv, method, "ghcr.io", "/v2/org/repo/blobs/uploads/", nil)
		if code != http.StatusMethodNotAllowed {
			t.Fatalf("%s = %d, want 405", method, code)
		}
		if hdr.Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s Allow = %q, want GET, HEAD", method, hdr.Get("Allow"))
		}
	}

	if upstreamHits.Load() != hitsBeforeReject {
		t.Fatalf("rejected requests hit upstream %d times", upstreamHits.Load()-hitsBeforeReject)
	}
}

func TestSingleflightConcurrentBlobPulls(t *testing.T) {
	blobData := strings.Repeat("shared-layer-bytes-", 1024)
	digest := digestOf(blobData)
	blobPath := "/v2/library/ubuntu/blobs/" + digest

	var hits atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})

	_, _, srv, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(blobData)))
		_, _ = io.WriteString(w, blobData)
	}), nil)

	const concurrency = 10
	var wg sync.WaitGroup
	errs := make(chan string, concurrency)
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, hdr, body := doHostReq(t, srv, http.MethodGet, "registry-1.docker.io", blobPath, map[string]string{
				"Authorization": "Bearer shared-pull-token",
			})
			if code != http.StatusOK || body != blobData || hdr.Get("Docker-Content-Digest") != digest {
				errs <- fmt.Sprintf("got (%d, len=%d, digest=%q)", code, len(body), hdr.Get("Docker-Content-Digest"))
			}
		}()
	}

	<-started
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	for msg := range errs {
		t.Fatalf("concurrent blob pull failed: %s", msg)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}
}

func TestOversizedBlobFallbackAndTransientRetry(t *testing.T) {
	smallData := "small"
	smallDigest := digestOf(smallData)
	smallPath := "/v2/org/repo/blobs/" + smallDigest

	bigData := strings.Repeat("L", 64)
	bigDigest := digestOf(bigData)
	bigPath := "/v2/org/repo/blobs/" + bigDigest

	var smallHits atomic.Int32
	var bigHits atomic.Int32
	_, cacheDir, srv, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case smallPath:
			if smallHits.Add(1) == 1 {
				http.Error(w, "temporary error", http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, smallData)
		case bigPath:
			bigHits.Add(1)
			_, _ = io.WriteString(w, bigData)
		default:
			http.NotFound(w, r)
		}
	}), func(cfg *Config) {
		cfg.MaxCacheBytes = 20
	})

	// Transient 503 retries and caches the small blob.
	code, _, body := doHostReq(t, srv, http.MethodGet, "gcr.io", smallPath, nil)
	if code != http.StatusOK || body != smallData || smallHits.Load() != 2 {
		t.Fatalf("small blob = (%d, %q, hits=%d), want (200, %q, 2)", code, body, smallHits.Load(), smallData)
	}

	// Oversized blob falls back to direct streaming without evicting the cached small blob.
	code, hdr, body := doHostReq(t, srv, http.MethodGet, "gcr.io", bigPath, nil)
	if code != http.StatusOK || body != bigData || hdr.Get("Docker-Content-Digest") != bigDigest {
		t.Fatalf("big blob = (%d, len=%d, digest=%q)", code, len(body), hdr.Get("Docker-Content-Digest"))
	}

	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("cache dir entries = %d, want 1", len(entries))
	}

	// Small blob must still be served from cache.
	code, _, body = doHostReq(t, srv, http.MethodGet, "gcr.io", smallPath, nil)
	if code != http.StatusOK || body != smallData || smallHits.Load() != 2 {
		t.Fatalf("small blob after oversized = (%d, %q, hits=%d), want cached", code, body, smallHits.Load())
	}
}

func TestLeaderCancelDoesNotAbortFollower(t *testing.T) {
	blobData := "detached-leader-shared-blob"
	digest := digestOf(blobData)
	blobPath := "/v2/org/repo/blobs/" + digest

	var hits atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})

	_, _, srv, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		_, _ = io.WriteString(w, blobData)
	}), nil)

	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	leaderDone := make(chan error, 1)
	go func() {
		req, err := http.NewRequestWithContext(leaderCtx, http.MethodGet, srv.URL+blobPath, nil)
		if err != nil {
			leaderDone <- err
			return
		}
		req.Host = "ghcr.io"
		resp, err := http.DefaultClient.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		leaderDone <- err
	}()

	<-started

	followerDone := make(chan string, 1)
	go func() {
		code, _, body := doHostReq(t, srv, http.MethodGet, "ghcr.io", blobPath, nil)
		if code != http.StatusOK || body != blobData {
			followerDone <- fmt.Sprintf("got (%d, %q)", code, body)
			return
		}
		followerDone <- ""
	}()

	time.Sleep(25 * time.Millisecond)
	cancelLeader()
	<-leaderDone
	close(release)

	if errMsg := <-followerDone; errMsg != "" {
		t.Fatalf("follower failed after leader canceled: %s", errMsg)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}
}

func TestCheckRedirectPolicies(t *testing.T) {
	makeReq := func(rawURL string) *http.Request {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", rawURL, err)
		}
		req := &http.Request{URL: u, Header: make(http.Header)}
		req.Header.Set("Authorization", "Bearer secret")
		req.Header.Set("Cookie", "sid=1")
		return req
	}

	// Same-host HTTPS redirect retains Authorization.
	via := []*http.Request{makeReq("https://ghcr.io/v2/org/repo/blobs/sha256:abc")}
	sameHost := makeReq("https://ghcr.io/blobs/sha256:abc")
	if err := checkRedirect(sameHost, via); err != nil {
		t.Fatalf("same-host redirect failed: %v", err)
	}
	if sameHost.Header.Get("Authorization") != "Bearer secret" {
		t.Fatal("same-host redirect unexpectedly stripped Authorization")
	}

	// Subdomain redirect strips Authorization and Cookie.
	subHost := makeReq("https://cdn.ghcr.io/blobs/sha256:abc?sig=1")
	if err := checkRedirect(subHost, via); err != nil {
		t.Fatalf("subdomain redirect failed: %v", err)
	}
	if subHost.Header.Get("Authorization") != "" || subHost.Header.Get("Cookie") != "" {
		t.Fatalf("cross-host redirect leaked credentials: %v", subHost.Header)
	}

	// HTTPS -> HTTP downgrade redirect is refused.
	downgrade := makeReq("http://cdn.ghcr.io/blobs/sha256:abc")
	if err := checkRedirect(downgrade, via); err == nil {
		t.Fatal("expected error for https->http downgrade redirect")
	}

	// Exceeding redirect limit is refused.
	many := make([]*http.Request, maxRedirects)
	for i := range many {
		many[i] = via[0]
	}
	if err := checkRedirect(sameHost, many); err == nil {
		t.Fatal("expected error when redirect limit reached")
	}
}

func TestBlob401NotCachedAndZeroTTLTagRevalidates(t *testing.T) {
	blobData := "protected-public-layer"
	blobDigest := digestOf(blobData)
	blobPath := "/v2/org/repo/blobs/" + blobDigest

	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	tagBody := `{"schemaVersion":2,"mediaType":"` + manifestType + `"}`
	tagDigest := digestOf(tagBody)
	tagPath := "/v2/org/repo/manifests/edge"

	var blobHits atomic.Int32
	var tag304Hits atomic.Int32
	_, _, srv, _ := newTestCache(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case blobPath:
			blobHits.Add(1)
			if r.Header.Get("Authorization") != "Bearer ok" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://ghcr.io/token"`)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, "auth required")
				return
			}
			_, _ = io.WriteString(w, blobData)
		case tagPath:
			etag := `"` + tagDigest + `"`
			if r.Header.Get("If-None-Match") == etag {
				tag304Hits.Add(1)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", manifestType)
			w.Header().Set("Docker-Content-Digest", tagDigest)
			w.Header().Set("ETag", etag)
			_, _ = io.WriteString(w, tagBody)
		default:
			http.NotFound(w, r)
		}
	}), func(cfg *Config) {
		cfg.TagTTL = 0
	})

	// 401 is passed through with WWW-Authenticate and not cached.
	code, hdr, _ := doHostReq(t, srv, http.MethodGet, "ghcr.io", blobPath, nil)
	if code != http.StatusUnauthorized || hdr.Get("WWW-Authenticate") == "" {
		t.Fatalf("unauthenticated blob = (%d, www-auth=%q), want 401 with challenge", code, hdr.Get("WWW-Authenticate"))
	}
	code, _, body := doHostReq(t, srv, http.MethodGet, "ghcr.io", blobPath, map[string]string{
		"Authorization": "Bearer ok",
	})
	if code != http.StatusOK || body != blobData {
		t.Fatalf("authenticated blob = (%d, %q), want (200, %q)", code, body, blobData)
	}
	if blobHits.Load() != 2 {
		t.Fatalf("blob hits = %d, want 2", blobHits.Load())
	}

	// Zero TagTTL always revalidates with If-None-Match and serves cached body on 304.
	code, _, body = doHostReq(t, srv, http.MethodGet, "ghcr.io", tagPath, nil)
	if code != http.StatusOK || body != tagBody {
		t.Fatalf("initial tag = (%d, %q)", code, body)
	}
	code, hdr, body = doHostReq(t, srv, http.MethodGet, "ghcr.io", tagPath, nil)
	if code != http.StatusOK || body != tagBody || hdr.Get("Content-Type") != manifestType {
		t.Fatalf("revalidated tag = (%d, %q, ct=%q)", code, body, hdr.Get("Content-Type"))
	}
	if tag304Hits.Load() != 1 {
		t.Fatalf("tag 304 hits = %d, want 1", tag304Hits.Load())
	}
}
