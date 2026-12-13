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
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
)

const (
	commitV1 = "1111111111111111111111111111111111111111"
	commitV2 = "2222222222222222222222222222222222222222"
)

func sha256Hex(s string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(s)))
}

type testEnv struct {
	handler  *Handler
	proxy    *httptest.Server
	cacheDir string
	now      *time.Time
}

func newTestEnv(t *testing.T, allow []string, hosts map[string]http.Handler, customize func(*Config, *diskcache.Config)) *testEnv {
	t.Helper()

	hostAddrs := make(map[string]string, len(hosts))
	for host, h := range hosts {
		srv := httptest.NewTLSServer(h)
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
	if customize != nil {
		customize(&cfg, &cacheCfg)
	}
	if cfg.Cache == nil {
		c, err := diskcache.New(cacheCfg)
		if err != nil {
			t.Fatalf("diskcache.New: %v", err)
		}
		cfg.Cache = c
	}

	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }

	if hosts != nil {
		tr := h.client.Transport.(*http.Transport)
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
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
	}

	proxy := httptest.NewServer(h)
	t.Cleanup(proxy.Close)
	return &testEnv{handler: h, proxy: proxy, cacheDir: cacheCfg.Dir, now: &now}
}

func (e *testEnv) do(t *testing.T, method, host, path string, headers map[string]string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, e.proxy.URL+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s%s: %v", method, host, path, err)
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

func TestConfigDefaultsAndValidation(t *testing.T) {
	var cfg Config
	cfg.InitDefaults()
	if cfg.RefTTL != 5*time.Minute {
		t.Fatalf("RefTTL = %v, want 5m", cfg.RefTTL)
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
	allow, err := pullthrough.ParseAllowlist([]string{"huggingface.co"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"nil cache", func(c *Config) { c.Cache = nil }},
		{"nil allowlist", func(c *Config) { c.AllowedHosts = nil }},
		{"bad scheme", func(c *Config) { c.UpstreamScheme = "ftp" }},
		{"empty scheme", func(c *Config) { c.UpstreamScheme = "" }},
		{"negative RefTTL", func(c *Config) { c.RefTTL = -time.Second }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var c Config
			c.InitDefaults()
			c.Cache = cache
			c.AllowedHosts = allow
			tc.mutate(&c)
			if _, err := NewHandler(c); err == nil {
				t.Fatalf("NewHandler(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestMethodHostAllowlistAndSSRF(t *testing.T) {
	var hits atomic.Int32
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/gpt2/resolve/main/bad-scheme.bin":
			w.Header().Set("Location", "file:///etc/passwd")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	env := newTestEnv(t, []string{"huggingface.co", "hf.co"}, map[string]http.Handler{
		"huggingface.co": hub,
	}, nil)

	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		code, hdr, _ := env.do(t, m, "huggingface.co", "/gpt2/resolve/main/config.json", nil)
		if code != http.StatusMethodNotAllowed || hdr.Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s = (%d, Allow=%q), want (405, GET, HEAD)", m, code, hdr.Get("Allow"))
		}
	}

	for _, host := range []string{"evil.example.com", "127.0.0.1", "huggingface.co.evil.com"} {
		code, _, _ := env.do(t, http.MethodGet, host, "/gpt2/resolve/main/config.json", nil)
		if code != http.StatusForbidden {
			t.Fatalf("host %q status = %d, want 403", host, code)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("disallowed requests hit upstream %d times, want 0", hits.Load())
	}

	// Empty (fail-closed) allowlist rejects all hosts.
	emptyEnv := newTestEnv(t, nil, map[string]http.Handler{"huggingface.co": hub}, nil)
	code, _, _ := emptyEnv.do(t, http.MethodGet, "huggingface.co", "/gpt2/resolve/main/config.json", nil)
	if code != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("empty allowlist = (%d, hits=%d), want (403, 0)", code, hits.Load())
	}

	// Disallowed redirect scheme returns 502.
	code, _, _ = env.do(t, http.MethodGet, "huggingface.co", "/gpt2/resolve/main/bad-scheme.bin", nil)
	if code != http.StatusBadGateway {
		t.Fatalf("bad redirect scheme status = %d, want 502", code)
	}

	// SSRF protection blocks dialing loopback via pullthrough.NewClient when AllowPrivateIPs is false.
	loopbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "internal-secret")
	}))
	defer loopbackSrv.Close()

	ssrfEnv := newTestEnv(t, []string{"localhost"}, nil, func(cfg *Config, _ *diskcache.Config) {
		cfg.UpstreamScheme = "http"
	})
	code, _, _ = ssrfEnv.do(t, http.MethodGet, "localhost:"+strings.Split(loopbackSrv.Listener.Addr().String(), ":")[1], "/gpt2/resolve/main/config.json", nil)
	if code != http.StatusBadGateway {
		t.Fatalf("SSRF loopback status = %d, want 502", code)
	}
}

func TestResolveLFSXetDirectAndRangeCaching(t *testing.T) {
	weights := "0123456789abcdef-model-weights"
	weightsETag := `"` + sha256Hex(weights) + `"`
	parquet := "PAR1-dataset-parquet-payload"
	parquetETag := `"` + sha256Hex(parquet) + `"`
	configJSON := `{"model_type":"gpt2"}`
	configETag := `"` + sha256Hex(configJSON) + `"`
	spaceApp := "import gradio as gr\n"
	spaceETag := `"` + sha256Hex(spaceApp) + `"`

	var hubHeadHits, hubGetHits, cdnHits atomic.Int32
	var tokenSeq atomic.Int32

	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			hubHeadHits.Add(1)
		} else {
			hubGetHits.Add(1)
		}
		tok := tokenSeq.Add(1)
		switch r.URL.EscapedPath() {
		case "/org/model/resolve/main/model.safetensors", "/org/model/resolve/" + commitV1 + "/model.safetensors":
			w.Header().Set("X-Repo-Commit", commitV1)
			w.Header().Set("X-Linked-ETag", weightsETag)
			w.Header().Set("X-Linked-Size", strconv.Itoa(len(weights)))
			w.Header().Set("X-Xet-Hash", "xet-hash-should-not-leak")
			w.Header().Set("Link", `<https://huggingface.co/api/models/org/model/xet-read-token/`+commitV1+`>; rel="xet-auth"`)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Location", fmt.Sprintf("https://cas-bridge.xethub.hf.co/xet-bridge-us/weights?sig=ephemeral-%d", tok))
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/datasets/org/ds/resolve/main/data/train.parquet":
			w.Header().Set("X-Repo-Commit", commitV1)
			w.Header().Set("X-Linked-ETag", parquetETag)
			w.Header().Set("X-Linked-Size", strconv.Itoa(len(parquet)))
			w.Header().Set("Location", fmt.Sprintf("https://cdn-lfs-us-1.hf.co/objects/parquet?Expires=%d", tok))
			w.WriteHeader(http.StatusFound)
		case "/gpt2/resolve/main/config.json":
			w.Header().Set("X-Repo-Commit", commitV1)
			w.Header().Set("ETag", configETag)
			w.Header().Set("X-Xet-Hash", "xet-on-200")
			w.Header().Set("Link", `<https://huggingface.co/xet>; rel="xet-auth"`)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Length", strconv.Itoa(len(configJSON)))
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, configJSON)
			}
		case "/spaces/user/demo/resolve/refs%2Fpr%2F1/app.py":
			w.Header().Set("X-Repo-Commit", commitV1)
			w.Header().Set("ETag", spaceETag)
			w.Header().Set("Content-Type", "text/x-python")
			w.Header().Set("Content-Length", strconv.Itoa(len(spaceApp)))
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, spaceApp)
			}
		default:
			http.NotFound(w, r)
		}
	})

	hfShort := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://huggingface.co"+r.URL.EscapedPath(), http.StatusMovedPermanently)
	})

	cdn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnHits.Add(1)
		switch r.URL.Path {
		case "/xet-bridge-us/weights":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(weights)))
			_, _ = io.WriteString(w, weights)
		case "/objects/parquet":
			w.Header().Set("Content-Type", "application/vnd.apache.parquet")
			w.Header().Set("Content-Length", strconv.Itoa(len(parquet)))
			_, _ = io.WriteString(w, parquet)
		default:
			http.NotFound(w, r)
		}
	})

	env := newTestEnv(t, []string{"huggingface.co", "hf.co"}, map[string]http.Handler{
		"huggingface.co":          hub,
		"hf.co":                   hfShort,
		"cas-bridge.xethub.hf.co": cdn,
		"cdn-lfs-us-1.hf.co":      cdn,
	}, nil)

	assertNoRedirectOrXet := func(t *testing.T, hdr http.Header) {
		t.Helper()
		for _, forbidden := range []string{"Location", "X-Xet-Hash", "Link"} {
			if v := hdr.Get(forbidden); v != "" {
				t.Fatalf("response exposed %s = %q, want stripped", forbidden, v)
			}
		}
	}

	// 1. Cold HEAD on LFS/Xet file returns 200 OK with Hub metadata and zero CDN calls.
	code, hdr, body := env.do(t, http.MethodHead, "huggingface.co", "/org/model/resolve/main/model.safetensors", nil)
	if code != http.StatusOK || body != "" {
		t.Fatalf("cold HEAD = (%d, %q), want (200, empty)", code, body)
	}
	if hdr.Get("X-Repo-Commit") != commitV1 || hdr.Get("ETag") != weightsETag ||
		hdr.Get("Content-Length") != strconv.Itoa(len(weights)) ||
		hdr.Get("Accept-Ranges") != "bytes" || hdr.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("unexpected cold HEAD headers: %v", hdr)
	}
	assertNoRedirectOrXet(t, hdr)
	if hubHeadHits.Load() != 1 || cdnHits.Load() != 0 {
		t.Fatalf("hits after cold HEAD = (hubHead:%d, cdn:%d), want (1, 0)", hubHeadHits.Load(), cdnHits.Load())
	}

	// 2. Subsequent GET follows upstream redirect internally, caches blob, and serves 200 directly.
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/org/model/resolve/main/model.safetensors", nil)
	if code != http.StatusOK || body != weights {
		t.Fatalf("first GET = (%d, %q), want (200, %q)", code, body, weights)
	}
	if hdr.Get("X-Repo-Commit") != commitV1 || hdr.Get("ETag") != weightsETag ||
		hdr.Get("Accept-Ranges") != "bytes" || hdr.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("unexpected GET headers: %v", hdr)
	}
	assertNoRedirectOrXet(t, hdr)
	if cdnHits.Load() != 1 {
		t.Fatalf("cdnHits after first GET = %d, want 1", cdnHits.Load())
	}

	// 3. Cached GET, HEAD (with uppercase host + default :443), and Range (206) make zero upstream calls.
	beforeHead, beforeGet, beforeCDN := hubHeadHits.Load(), hubGetHits.Load(), cdnHits.Load()
	code, hdr, body = env.do(t, http.MethodGet, "HUGGINGFACE.CO:443", "/org/model/resolve/main/model.safetensors", nil)
	if code != http.StatusOK || body != weights || hdr.Get("ETag") != weightsETag {
		t.Fatalf("cached GET = (%d, %q, etag=%q)", code, body, hdr.Get("ETag"))
	}
	code, hdr, body = env.do(t, http.MethodHead, "huggingface.co", "/org/model/resolve/main/model.safetensors", nil)
	if code != http.StatusOK || body != "" || hdr.Get("Content-Length") != strconv.Itoa(len(weights)) {
		t.Fatalf("cached HEAD = (%d, %q, cl=%q)", code, body, hdr.Get("Content-Length"))
	}
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/org/model/resolve/main/model.safetensors", map[string]string{
		"Range": "bytes=4-15",
	})
	if code != http.StatusPartialContent || body != "456789abcdef" ||
		hdr.Get("Content-Range") != fmt.Sprintf("bytes 4-15/%d", len(weights)) ||
		hdr.Get("Accept-Ranges") != "bytes" || hdr.Get("X-Repo-Commit") != commitV1 || hdr.Get("ETag") != weightsETag {
		t.Fatalf("cached Range = (%d, %q, hdr=%v)", code, body, hdr)
	}
	assertNoRedirectOrXet(t, hdr)
	if hubHeadHits.Load() != beforeHead || hubGetHits.Load() != beforeGet || cdnHits.Load() != beforeCDN {
		t.Fatalf("cached requests hit upstream: hubHead=%d hubGet=%d cdn=%d", hubHeadHits.Load()-beforeHead, hubGetHits.Load()-beforeGet, cdnHits.Load()-beforeCDN)
	}

	// 4. Cold GET on dataset LFS file uses ephemeral Location directly (1 Hub HEAD + 1 CDN GET, 0 Hub GET) and preserves CDN Content-Type.
	beforeHead, beforeGet, beforeCDN = hubHeadHits.Load(), hubGetHits.Load(), cdnHits.Load()
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/datasets/org/ds/resolve/main/data/train.parquet", nil)
	if code != http.StatusOK || body != parquet || hdr.Get("Content-Type") != "application/vnd.apache.parquet" || hdr.Get("ETag") != parquetETag {
		t.Fatalf("dataset GET = (%d, %q, ct=%q, etag=%q)", code, body, hdr.Get("Content-Type"), hdr.Get("ETag"))
	}
	assertNoRedirectOrXet(t, hdr)
	if hubHeadHits.Load()-beforeHead != 1 || hubGetHits.Load()-beforeGet != 0 || cdnHits.Load()-beforeCDN != 1 {
		t.Fatalf("cold dataset GET hits = (hubHead:%d, hubGet:%d, cdn:%d), want (1, 0, 1)",
			hubHeadHits.Load()-beforeHead, hubGetHits.Load()-beforeGet, cdnHits.Load()-beforeCDN)
	}

	// 5. Single-segment canonical model repo (/gpt2/resolve/main/config.json) served via hf.co redirect hop and direct 200.
	code, hdr, body = env.do(t, http.MethodGet, "hf.co", "/gpt2/resolve/main/config.json", nil)
	if code != http.StatusOK || body != configJSON || hdr.Get("Content-Type") != "application/json; charset=utf-8" || hdr.Get("ETag") != configETag {
		t.Fatalf("hf.co canonical GET = (%d, %q, ct=%q, etag=%q)", code, body, hdr.Get("Content-Type"), hdr.Get("ETag"))
	}
	assertNoRedirectOrXet(t, hdr)

	// 6. Spaces repo with percent-encoded revision (refs%2Fpr%2F1).
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/spaces/user/demo/resolve/refs%2Fpr%2F1/app.py", nil)
	if code != http.StatusOK || body != spaceApp || hdr.Get("Content-Type") != "text/x-python" {
		t.Fatalf("spaces GET = (%d, %q, ct=%q)", code, body, hdr.Get("Content-Type"))
	}
}

func TestImmutableCommitAndMutableRefRevalidation(t *testing.T) {
	blobV1 := "weights-version-1"
	etagV1 := `"` + sha256Hex(blobV1) + `"`
	blobV2 := "weights-version-2-updated"
	etagV2 := `"` + sha256Hex(blobV2) + `"`
	noETagBody := "weak-etag-fallback-body"

	var (
		mu             sync.Mutex
		curCommit      = commitV1
		curETag        = etagV1
		curBlob        = blobV1
		curCDNPath     = "/v1"
		hubHits        atomic.Int32
		cdnHits        atomic.Int32
		fallbackCDNHit atomic.Int32
	)

	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hubHits.Add(1)
		mu.Lock()
		commit, etag, cdnPath, size := curCommit, curETag, curCDNPath, len(curBlob)
		mu.Unlock()

		switch r.URL.Path {
		case "/org/repo/resolve/main/model.bin", "/org/repo/resolve/" + commitV1 + "/model.bin":
			if strings.Contains(r.URL.Path, commitV1) {
				commit, etag, cdnPath, size = commitV1, etagV1, "/v1", len(blobV1)
			}
			w.Header().Set("X-Repo-Commit", commit)
			w.Header().Set("X-Linked-ETag", etag)
			w.Header().Set("X-Linked-Size", strconv.Itoa(size))
			w.Header().Set("Location", "https://cdn-lfs.hf.co"+cdnPath)
			w.WriteHeader(http.StatusFound)
		case "/org/repo/resolve/main/no-strong-etag.bin":
			w.Header().Set("X-Repo-Commit", commit)
			w.Header().Set("ETag", `W/"weak"`)
			w.Header().Set("Location", "https://cdn-lfs.hf.co/no-etag")
			w.WriteHeader(http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})

	cdn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1":
			cdnHits.Add(1)
			w.Header().Set("Content-Length", strconv.Itoa(len(blobV1)))
			_, _ = io.WriteString(w, blobV1)
		case "/v2":
			cdnHits.Add(1)
			w.Header().Set("Content-Length", strconv.Itoa(len(blobV2)))
			_, _ = io.WriteString(w, blobV2)
		case "/no-etag":
			if r.Method == http.MethodGet {
				fallbackCDNHit.Add(1)
			}
			w.Header().Set("ETag", `W/"weak-cdn"`)
			w.Header().Set("Content-Length", strconv.Itoa(len(noETagBody)))
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, noETagBody)
			}
		default:
			http.NotFound(w, r)
		}
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
		"huggingface.co": hub,
		"cdn-lfs.hf.co":  cdn,
	}, func(cfg *Config, _ *diskcache.Config) {
		cfg.RefTTL = 10 * time.Second
	})

	// 1. Fetch mutable ref main -> caches ref + blobV1.
	code, hdr, body := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
	if code != http.StatusOK || body != blobV1 || hdr.Get("X-Repo-Commit") != commitV1 || hdr.Get("ETag") != etagV1 {
		t.Fatalf("initial main GET = (%d, %q, c=%q, e=%q)", code, body, hdr.Get("X-Repo-Commit"), hdr.Get("ETag"))
	}
	if cdnHits.Load() != 1 {
		t.Fatalf("cdnHits = %d, want 1", cdnHits.Load())
	}

	// 2. Request same blob via immutable 40-hex commit SHA -> reuses cached blob with 0 CDN downloads, and stays fresh forever.
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/"+commitV1+"/model.bin", nil)
	if code != http.StatusOK || body != blobV1 || hdr.Get("X-Repo-Commit") != commitV1 || cdnHits.Load() != 1 {
		t.Fatalf("commit GET = (%d, %q, cdnHits=%d), want blob reused", code, body, cdnHits.Load())
	}
	*env.now = env.now.Add(365 * 24 * time.Hour)
	hubBefore := hubHits.Load()
	code, _, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/"+commitV1+"/model.bin", nil)
	if code != http.StatusOK || body != blobV1 || hubHits.Load() != hubBefore || cdnHits.Load() != 1 {
		t.Fatalf("immutable commit after 1y = (%d, %q, hubDelta=%d, cdn=%d), want 0 upstream calls", code, body, hubHits.Load()-hubBefore, cdnHits.Load())
	}

	// 3. Mutable ref expired; branch moved to commitV2, but file ETag still matches etagV1 -> revalidates HEAD without re-downloading blob!
	mu.Lock()
	curCommit = commitV2
	mu.Unlock()
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
	if code != http.StatusOK || body != blobV1 || hdr.Get("X-Repo-Commit") != commitV2 || hdr.Get("ETag") != etagV1 {
		t.Fatalf("revalidated unchanged blob = (%d, %q, c=%q, e=%q)", code, body, hdr.Get("X-Repo-Commit"), hdr.Get("ETag"))
	}
	if cdnHits.Load() != 1 {
		t.Fatalf("cdnHits after matching-hash revalidation = %d, want 1 (no blob re-download)", cdnHits.Load())
	}

	// Within refreshed RefTTL -> zero upstream calls.
	hubBefore = hubHits.Load()
	*env.now = env.now.Add(5 * time.Second)
	code, _, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
	if code != http.StatusOK || body != blobV1 || hubHits.Load() != hubBefore {
		t.Fatalf("within refreshed TTL = (%d, %q, hubDelta=%d), want cached", code, body, hubHits.Load()-hubBefore)
	}

	// 4. Mutable ref expired and file content hash changed -> downloads new blobV2.
	mu.Lock()
	curETag, curBlob, curCDNPath = etagV2, blobV2, "/v2"
	mu.Unlock()
	*env.now = env.now.Add(6 * time.Second)
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
	if code != http.StatusOK || body != blobV2 || hdr.Get("ETag") != etagV2 || cdnHits.Load() != 2 {
		t.Fatalf("updated blob GET = (%d, %q, e=%q, cdnHits=%d)", code, body, hdr.Get("ETag"), cdnHits.Load())
	}

	// 5. Fallback to commit+path when no strong ETag is present: caches immutably and avoids re-download on same commit.
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/no-strong-etag.bin", nil)
	if code != http.StatusOK || body != noETagBody || hdr.Get("X-Repo-Commit") != commitV2 || fallbackCDNHit.Load() != 1 {
		t.Fatalf("fallback initial GET = (%d, %q, c=%q, cdn=%d)", code, body, hdr.Get("X-Repo-Commit"), fallbackCDNHit.Load())
	}
	*env.now = env.now.Add(15 * time.Second)
	code, _, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/no-strong-etag.bin", nil)
	if code != http.StatusOK || body != noETagBody || fallbackCDNHit.Load() != 1 {
		t.Fatalf("fallback revalidated GET = (%d, %q, cdn=%d), want 1 CDN GET", code, body, fallbackCDNHit.Load())
	}
}

func TestConcurrentMissSingleflight(t *testing.T) {
	payload := "shared-concurrent-hf-weights"
	etag := `"` + sha256Hex(payload) + `"`

	var hubHits, cdnHits atomic.Int32
	cdnStarted := make(chan struct{}, 1)
	cdnRelease := make(chan struct{})

	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hubHits.Add(1)
		w.Header().Set("X-Repo-Commit", commitV1)
		w.Header().Set("X-Linked-ETag", etag)
		w.Header().Set("X-Linked-Size", strconv.Itoa(len(payload)))
		w.Header().Set("Location", "https://cdn-lfs.hf.co/shared")
		w.WriteHeader(http.StatusFound)
	})
	cdn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnHits.Add(1)
		select {
		case cdnStarted <- struct{}{}:
		default:
		}
		<-cdnRelease
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = io.WriteString(w, payload)
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
		"huggingface.co": hub,
		"cdn-lfs.hf.co":  cdn,
	}, nil)

	const concurrency = 10
	var wg sync.WaitGroup
	errs := make(chan string, concurrency)
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, hdr, body := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/shared.bin", nil)
			if code != http.StatusOK || body != payload || hdr.Get("ETag") != etag {
				errs <- fmt.Sprintf("GET = (%d, %q, e=%q)", code, body, hdr.Get("ETag"))
			}
		}()
	}

	<-cdnStarted
	time.Sleep(30 * time.Millisecond)
	close(cdnRelease)
	wg.Wait()
	close(errs)

	for msg := range errs {
		t.Fatal(msg)
	}
	if hubHits.Load() != 1 || cdnHits.Load() != 1 {
		t.Fatalf("hits = (hub:%d, cdn:%d), want (1, 1)", hubHits.Load(), cdnHits.Load())
	}

	// Leader disconnecting mid-fetch must not abort the shared blob cache fill for followers.
	t.Run("leader cancel does not abort follower", func(t *testing.T) {
		var slowCDN atomic.Int32
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		slowEnv := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
			"huggingface.co": hub,
			"cdn-lfs.hf.co": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				slowCDN.Add(1)
				select {
				case started <- struct{}{}:
				default:
				}
				<-release
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				_, _ = io.WriteString(w, payload)
			}),
		}, nil)

		leaderCtx, cancelLeader := context.WithCancel(t.Context())
		leaderDone := make(chan struct{})
		go func() {
			defer close(leaderDone)
			req, _ := http.NewRequestWithContext(leaderCtx, http.MethodGet, slowEnv.proxy.URL+"/org/repo/resolve/main/slow.bin", nil)
			req.Host = "huggingface.co"
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}()

		<-started
		followerRes := make(chan string, 1)
		go func() {
			code, _, body := slowEnv.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/slow.bin", nil)
			if code != http.StatusOK {
				followerRes <- fmt.Sprintf("status=%d", code)
				return
			}
			followerRes <- body
		}()

		time.Sleep(30 * time.Millisecond)
		cancelLeader()
		<-leaderDone
		close(release)

		if got := <-followerRes; got != payload {
			t.Fatalf("follower got %q, want %q", got, payload)
		}
		if slowCDN.Load() != 1 {
			t.Fatalf("slowCDN hits = %d, want 1", slowCDN.Load())
		}
	})
}

func TestOversizedObjectStreaming(t *testing.T) {
	smallBody := "small"
	smallETag := `"` + sha256Hex(smallBody) + `"`
	bigBody := strings.Repeat("W", 1536)
	bigETag := `"` + sha256Hex(bigBody) + `"`
	chunkedETag := `"` + sha256Hex(bigBody+"c") + `"`

	var smallCDNHits atomic.Int32
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Repo-Commit", commitV1)
		w.Header().Set("X-Xet-Hash", "strip-on-oversized")
		w.Header().Set("Link", `<https://huggingface.co/xet>; rel="xet-auth"`)
		switch r.URL.Path {
		case "/org/repo/resolve/main/small.bin", "/org/repo/resolve/" + commitV1 + "/small.bin":
			w.Header().Set("X-Linked-ETag", smallETag)
			w.Header().Set("X-Linked-Size", strconv.Itoa(len(smallBody)))
			w.Header().Set("Location", "https://cdn-lfs.hf.co/small")
			w.WriteHeader(http.StatusFound)
		case "/org/repo/resolve/main/big.bin", "/org/repo/resolve/" + commitV1 + "/big.bin":
			w.Header().Set("X-Linked-ETag", bigETag)
			w.Header().Set("X-Linked-Size", strconv.Itoa(len(bigBody)))
			w.Header().Set("Location", "https://cdn-lfs.hf.co/big")
			w.WriteHeader(http.StatusFound)
		case "/org/repo/resolve/main/big-chunked.bin", "/org/repo/resolve/" + commitV1 + "/big-chunked.bin":
			w.Header().Set("ETag", chunkedETag)
			w.Header().Set("Content-Type", "application/octet-stream")
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)
			for i := 0; i < len(bigBody); i += 128 {
				_, _ = io.WriteString(w, bigBody[i:i+128])
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
		default:
			http.NotFound(w, r)
		}
	})

	cdn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/small":
			smallCDNHits.Add(1)
			http.ServeContent(w, r, "small.bin", time.Time{}, strings.NewReader(smallBody))
		case "/big":
			http.ServeContent(w, r, "big.bin", time.Time{}, strings.NewReader(bigBody))
		default:
			http.NotFound(w, r)
		}
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
		"huggingface.co": hub,
		"cdn-lfs.hf.co":  cdn,
	}, func(_ *Config, cacheCfg *diskcache.Config) {
		cacheCfg.MaxBytes = 1000
	})

	// Cache small entry first.
	code, _, body := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/small.bin", nil)
	if code != http.StatusOK || body != smallBody {
		t.Fatalf("small GET = (%d, %q)", code, body)
	}

	// Oversized known-length blob streams directly without failing and strips Xet/Location headers.
	code, hdr, body := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/big.bin", nil)
	if code != http.StatusOK || body != bigBody || hdr.Get("X-Repo-Commit") != commitV1 || hdr.Get("ETag") != bigETag {
		t.Fatalf("big GET = (%d, len=%d, c=%q, e=%q)", code, len(body), hdr.Get("X-Repo-Commit"), hdr.Get("ETag"))
	}
	if hdr.Get("Location") != "" || hdr.Get("X-Xet-Hash") != "" || hdr.Get("Link") != "" {
		t.Fatalf("oversized response leaked headers: %v", hdr)
	}

	// Oversized Range GET streams 206 Partial Content directly.
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/big.bin", map[string]string{
		"Range": "bytes=0-15",
	})
	if code != http.StatusPartialContent || body != bigBody[:16] || hdr.Get("Content-Range") != "bytes 0-15/1536" {
		t.Fatalf("oversized Range = (%d, len=%d, cr=%q)", code, len(body), hdr.Get("Content-Range"))
	}

	// Oversized chunked response streams cleanly without failing.
	code, _, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/big-chunked.bin", nil)
	if code != http.StatusOK || body != bigBody {
		t.Fatalf("big-chunked GET = (%d, len=%d), want (200, %d)", code, len(body), len(bigBody))
	}

	// Small entry is still served from cache without hitting CDN again.
	code, _, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/small.bin", nil)
	if code != http.StatusOK || body != smallBody || smallCDNHits.Load() != 1 {
		t.Fatalf("small cached GET after oversized = (%d, %q, cdnHits=%d)", code, body, smallCDNHits.Load())
	}
}

func TestAuthBypassAndPassthrough(t *testing.T) {
	publicBody := "public-file"
	publicETag := `"` + sha256Hex(publicBody) + `"`

	var hubHits atomic.Int32
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hubHits.Add(1)
		switch r.URL.Path {
		case "/org/gated/resolve/main/model.bin":
			if auth := r.Header.Get("Authorization"); auth != "" {
				w.Header().Set("X-Repo-Commit", commitV1)
				w.Header().Set("X-Linked-ETag", `"private-etag"`)
				w.Header().Set("X-Xet-Hash", "private-xet")
				w.Header().Set("Link", `<https://huggingface.co/xet>; rel="xet-auth"`)
				w.Header().Set("Location", "https://cdn-lfs.hf.co/private?auth="+auth)
				w.WriteHeader(http.StatusFound)
				return
			}
			if cookie := r.Header.Get("Cookie"); cookie != "" {
				w.Header().Set("Location", "https://cdn-lfs.hf.co/cookie")
				w.WriteHeader(http.StatusTemporaryRedirect)
				return
			}
			w.Header().Set("X-Repo-Commit", commitV1)
			w.Header().Set("ETag", publicETag)
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", strconv.Itoa(len(publicBody)))
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, publicBody)
			}
		case "/api/models/gpt2":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Hub-Api", "v1")
			_, _ = io.WriteString(w, `{"id":"gpt2","q":"`+r.URL.RawQuery+`"}`)
		case "/org/repo/resolve/main/no-store.bin":
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Repo-Commit", commitV1)
			w.Header().Set("Location", "https://cdn-lfs.hf.co/nostore")
			w.WriteHeader(http.StatusFound)
		case "/org/repo/resolve/main/private-repo.bin":
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://huggingface.co"`)
			w.Header().Set("X-Error-Code", "RepoNotFound")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
		"huggingface.co": hub,
	}, nil)

	// 1. Authorization request bypasses cache, preserves 302 redirect & Hub/Xet headers, and does not populate cache.
	code, hdr, _ := env.do(t, http.MethodHead, "huggingface.co", "/org/gated/resolve/main/model.bin", map[string]string{
		"Authorization": "Bearer hf_secret",
	})
	if code != http.StatusFound || hdr.Get("Location") != "https://cdn-lfs.hf.co/private?auth=Bearer hf_secret" ||
		hdr.Get("X-Xet-Hash") != "private-xet" || hdr.Get("Link") == "" {
		t.Fatalf("auth HEAD = (%d, hdr=%v), want 302 with preserved headers", code, hdr)
	}
	if entries, _ := os.ReadDir(env.cacheDir); len(entries) != 0 {
		t.Fatalf("cache entries after auth request = %d, want 0", len(entries))
	}

	// 2. Unauthenticated request caches public response.
	code, _, body := env.do(t, http.MethodGet, "huggingface.co", "/org/gated/resolve/main/model.bin", nil)
	if code != http.StatusOK || body != publicBody {
		t.Fatalf("public GET = (%d, %q), want (200, %q)", code, body, publicBody)
	}

	// 3. Authenticated (Authorization and Cookie) requests still bypass warm shared cache.
	code, hdr, _ = env.do(t, http.MethodGet, "huggingface.co", "/org/gated/resolve/main/model.bin", map[string]string{
		"Authorization": "Bearer hf_secret",
	})
	if code != http.StatusFound || !strings.HasPrefix(hdr.Get("Location"), "https://cdn-lfs.hf.co/private") {
		t.Fatalf("auth GET with warm cache = (%d, loc=%q), want 302 bypass", code, hdr.Get("Location"))
	}
	code, hdr, _ = env.do(t, http.MethodGet, "huggingface.co", "/org/gated/resolve/main/model.bin", map[string]string{
		"Cookie": "token=abc",
	})
	if code != http.StatusTemporaryRedirect || hdr.Get("Location") != "https://cdn-lfs.hf.co/cookie" {
		t.Fatalf("cookie GET with warm cache = (%d, loc=%q), want 307 bypass", code, hdr.Get("Location"))
	}

	// 4. Non-/resolve/ Hub API endpoint passes through without caching.
	before := hubHits.Load()
	for range 2 {
		code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/api/models/gpt2?expand=siblings", nil)
		if code != http.StatusOK || hdr.Get("X-Hub-Api") != "v1" || !strings.Contains(body, "expand=siblings") {
			t.Fatalf("API GET = (%d, %q, hdr=%v)", code, body, hdr)
		}
	}
	if hubHits.Load()-before != 2 {
		t.Fatalf("API hits = %d, want 2 (not cached)", hubHits.Load()-before)
	}

	// 5. Non-cacheable (Cache-Control: no-store) and 401/404 responses pass through preserving redirects, status, and headers.
	code, hdr, _ = env.do(t, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/no-store.bin", nil)
	if code != http.StatusFound || hdr.Get("Location") != "https://cdn-lfs.hf.co/nostore" {
		t.Fatalf("no-store HEAD = (%d, loc=%q), want 302 preserved", code, hdr.Get("Location"))
	}
	code, hdr, _ = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/no-store.bin", nil)
	if code != http.StatusFound || hdr.Get("Location") != "https://cdn-lfs.hf.co/nostore" {
		t.Fatalf("no-store GET = (%d, loc=%q), want 302 preserved", code, hdr.Get("Location"))
	}

	before = hubHits.Load()
	code, hdr, _ = env.do(t, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/private-repo.bin", nil)
	if code != http.StatusUnauthorized || hdr.Get("X-Error-Code") != "RepoNotFound" || hdr.Get("WWW-Authenticate") == "" {
		t.Fatalf("401 HEAD = (%d, hdr=%v)", code, hdr)
	}
	if hubHits.Load()-before != 1 {
		t.Fatalf("401 HEAD made %d upstream calls, want 1", hubHits.Load()-before)
	}
	code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/private-repo.bin", nil)
	if code != http.StatusUnauthorized || hdr.Get("X-Error-Code") != "RepoNotFound" || !strings.Contains(body, "unauthorized") {
		t.Fatalf("401 GET = (%d, %q, hdr=%v)", code, body, hdr)
	}
}

func TestParseResolvePath(t *testing.T) {
	cases := []struct {
		path      string
		wantOK    bool
		wantRepo  string
		wantRev   string
		wantFile  string
		wantImmut bool
	}{
		{"/gpt2/resolve/main/config.json", true, "gpt2", "main", "config.json", false},
		{"/meta-llama/Llama-3/resolve/main/sub/model.safetensors", true, "meta-llama/Llama-3", "main", "sub/model.safetensors", false},
		{"/meta-llama/Llama-3/resolve/" + commitV1 + "/config.json", true, "meta-llama/Llama-3", commitV1, "config.json", true},
		{"/datasets/squad/resolve/main/train.parquet", true, "datasets/squad", "main", "train.parquet", false},
		{"/datasets/org/ds/resolve/refs%2Fpr%2F1/data/a.parquet", true, "datasets/org/ds", "refs%2Fpr%2F1", "data/a.parquet", false},
		{"/spaces/user/demo/resolve/" + strings.ToUpper(commitV2) + "/app.py", true, "spaces/user/demo", strings.ToUpper(commitV2), "app.py", true},
		{"/org/repo/resolve/main/dir/resolve/file.txt", true, "org/repo", "main", "dir/resolve/file.txt", false},
		{"/api/models/gpt2", false, "", "", "", false},
		{"/api/models/gpt2/resolve/main/config.json", false, "", "", "", false},
		{"/org/repo/blob/main/config.json", false, "", "", "", false},
		{"/org/repo/raw/main/config.json", false, "", "", "", false},
		{"/org/repo/resolve/main/", false, "", "", "", false},
		{"/org/repo/resolve/main", false, "", "", "", false},
		{"/resolve/main/config.json", false, "", "", "", false},
		{"/datasets/resolve/main/data.parquet", false, "", "", "", false},
		{"/org/repo/resolve/main/../secret", false, "", "", "", false},
		{"/org/repo/resolve/main/%2e%2e/secret", false, "", "", "", false},
	}
	for _, tc := range cases {
		got, ok := parseResolvePath(tc.path)
		if ok != tc.wantOK {
			t.Errorf("parseResolvePath(%q) ok = %v, want %v", tc.path, ok, tc.wantOK)
			continue
		}
		if ok && (got.repo != tc.wantRepo || got.revision != tc.wantRev || got.filePath != tc.wantFile || got.immutable != tc.wantImmut) {
			t.Errorf("parseResolvePath(%q) = %+v, want (%q, %q, %q, immut=%v)", tc.path, got, tc.wantRepo, tc.wantRev, tc.wantFile, tc.wantImmut)
		}
	}
}

func TestMutableRefMoveDoesNotPoisonCache(t *testing.T) {
	blobV1 := "weights-v1-immutable"
	etagV1 := `"` + sha256Hex(blobV1) + `"`
	blobV2 := "weights-v2-moved-branch"
	etagV2 := `"` + sha256Hex(blobV2) + `"`

	t.Run("commit-pinned fetch prevents poisoning after HEAD", func(t *testing.T) {
		var moved atomic.Bool
		hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/org/repo/resolve/main/model.bin":
				if moved.Load() {
					w.Header().Set("X-Repo-Commit", commitV2)
					w.Header().Set("X-Linked-ETag", etagV2)
					w.Header().Set("X-Linked-Size", strconv.Itoa(len(blobV2)))
					w.Header().Set("Location", "https://cdn-lfs.hf.co/v2")
				} else {
					w.Header().Set("X-Repo-Commit", commitV1)
					w.Header().Set("X-Linked-ETag", etagV1)
					w.Header().Set("X-Linked-Size", strconv.Itoa(len(blobV1)))
					w.Header().Set("Location", "https://cdn-lfs.hf.co/v1")
				}
				w.WriteHeader(http.StatusFound)
			case "/org/repo/resolve/" + commitV1 + "/model.bin":
				w.Header().Set("X-Repo-Commit", commitV1)
				w.Header().Set("X-Linked-ETag", etagV1)
				w.Header().Set("X-Linked-Size", strconv.Itoa(len(blobV1)))
				w.Header().Set("Location", "https://cdn-lfs.hf.co/v1")
				w.WriteHeader(http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		})
		cdn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1":
				_, _ = io.WriteString(w, blobV1)
			case "/v2":
				_, _ = io.WriteString(w, blobV2)
			default:
				http.NotFound(w, r)
			}
		})

		env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
			"huggingface.co": hub,
			"cdn-lfs.hf.co":  cdn,
		}, nil)

		// HEAD populates ref cache with commitV1/etagV1 (blob not yet cached).
		code, hdr, _ := env.do(t, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
		if code != http.StatusOK || hdr.Get("X-Repo-Commit") != commitV1 || hdr.Get("ETag") != etagV1 {
			t.Fatalf("HEAD = (%d, c=%q, e=%q)", code, hdr.Get("X-Repo-Commit"), hdr.Get("ETag"))
		}

		// Upstream moves main to commitV2/blobV2 before GET arrives within RefTTL.
		moved.Store(true)

		// GET hits fresh ref cache and must fetch the commitV1-pinned URL, not mutable main.
		code, hdr, body := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/model.bin", nil)
		if code != http.StatusOK || body != blobV1 || hdr.Get("X-Repo-Commit") != commitV1 || hdr.Get("ETag") != etagV1 {
			t.Fatalf("GET after branch move = (%d, %q, c=%q, e=%q), want blobV1", code, body, hdr.Get("X-Repo-Commit"), hdr.Get("ETag"))
		}

		// Explicit commitV1 request must also see unpoisoned blobV1.
		code, _, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/"+commitV1+"/model.bin", nil)
		if code != http.StatusOK || body != blobV1 {
			t.Fatalf("commitV1 GET = (%d, %q), want %q", code, body, blobV1)
		}
	})

	t.Run("unpinned ref without commit SHA re-resolves and verifies ETag", func(t *testing.T) {
		var moved atomic.Bool
		hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/org/repo/resolve/main/no-commit.txt":
				curBody, curETag := blobV1, etagV1
				if moved.Load() {
					curBody, curETag = blobV2, etagV2
				}
				w.Header().Set("ETag", curETag)
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("Content-Length", strconv.Itoa(len(curBody)))
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(w, curBody)
				}
			case "/org/repo/resolve/main/race.txt":
				// HEAD returns etagV1 without commit SHA; GET immediately swaps to etagV2/blobV2.
				if r.Method == http.MethodHead {
					w.Header().Set("ETag", etagV1)
					w.Header().Set("Content-Length", strconv.Itoa(len(blobV1)))
					w.WriteHeader(http.StatusOK)
					return
				}
				w.Header().Set("ETag", etagV2)
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("Content-Length", strconv.Itoa(len(blobV2)))
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(w, blobV2)
				}
			default:
				http.NotFound(w, r)
			}
		})

		env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{"huggingface.co": hub}, nil)

		// HEAD caches unpinned ref (etagV1); branch moves to etagV2; GET re-resolves and serves blobV2 without poisoning etagV1.
		code, hdr, _ := env.do(t, http.MethodHead, "huggingface.co", "/org/repo/resolve/main/no-commit.txt", nil)
		if code != http.StatusOK || hdr.Get("ETag") != etagV1 {
			t.Fatalf("unpinned HEAD = (%d, e=%q)", code, hdr.Get("ETag"))
		}
		moved.Store(true)
		code, hdr, body := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/no-commit.txt", nil)
		if code != http.StatusOK || body != blobV2 || hdr.Get("ETag") != etagV2 {
			t.Fatalf("unpinned GET after move = (%d, %q, e=%q), want blobV2/etagV2", code, body, hdr.Get("ETag"))
		}

		// In-flight swap between HEAD and GET must refuse to cache blobV2 under etagV1 and stream blobV2 with etagV2.
		code, hdr, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/race.txt", nil)
		if code != http.StatusOK || body != blobV2 || hdr.Get("ETag") != etagV2 {
			t.Fatalf("raced unpinned GET = (%d, %q, e=%q), want blobV2/etagV2", code, body, hdr.Get("ETag"))
		}
		// Verify etagV1 was NOT poisoned in diskcache.
		if _, err := env.handler.cfg.Cache.Stat("blob\x00etag\x00huggingface.co\x00" + etagV1); !os.IsNotExist(err) {
			t.Fatalf("expected etagV1 blob to remain absent after mismatch, got err=%v", err)
		}
	})
}

func TestHeadDownloadURLRetryOnFailure(t *testing.T) {
	payload := "weights-fetched-via-pinned-retry"
	etag := `"` + sha256Hex(payload) + `"`

	var headURLHits, getURLHits, pinnedHubHits atomic.Int32
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Repo-Commit", commitV1)
		w.Header().Set("X-Linked-ETag", etag)
		w.Header().Set("X-Linked-Size", strconv.Itoa(len(payload)))
		if r.Method == http.MethodHead {
			w.Header().Set("Location", "https://cdn-lfs.hf.co/head-only-sig")
		} else {
			if r.URL.Path == "/org/repo/resolve/"+commitV1+"/weights.bin" {
				pinnedHubHits.Add(1)
			}
			w.Header().Set("Location", "https://cdn-lfs.hf.co/get-valid-sig")
		}
		w.WriteHeader(http.StatusFound)
	})
	cdn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/head-only-sig":
			headURLHits.Add(1)
			http.Error(w, "signature invalid for GET", http.StatusForbidden)
		case "/get-valid-sig":
			getURLHits.Add(1)
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			_, _ = io.WriteString(w, payload)
		default:
			http.NotFound(w, r)
		}
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
		"huggingface.co": hub,
		"cdn-lfs.hf.co":  cdn,
	}, nil)

	code, hdr, body := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/weights.bin", nil)
	if code != http.StatusOK || body != payload || hdr.Get("ETag") != etag {
		t.Fatalf("GET with HEAD-URL retry = (%d, %q, e=%q)", code, body, hdr.Get("ETag"))
	}
	if headURLHits.Load() != 1 || pinnedHubHits.Load() != 1 || getURLHits.Load() != 1 {
		t.Fatalf("hits = (headURL:%d, pinnedHub:%d, getURL:%d), want (1, 1, 1)", headURLHits.Load(), pinnedHubHits.Load(), getURLHits.Load())
	}

	// Second GET is served purely from cache (retry populated diskcache).
	code, _, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/weights.bin", nil)
	if code != http.StatusOK || body != payload || getURLHits.Load() != 1 {
		t.Fatalf("cached GET after retry = (%d, %q, getURLHits=%d)", code, body, getURLHits.Load())
	}
}

func TestPerFileContentTypeAndDirectCacheControl(t *testing.T) {
	sharedETag := `"` + sha256Hex("") + `"`
	noStoreBody := "cdn-no-store-body"
	noStoreETag := `"` + sha256Hex(noStoreBody) + `"`

	var emptyGetHits atomic.Int32
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Repo-Commit", commitV1)
		switch r.URL.Path {
		case "/org/repo/resolve/main/__init__.py", "/org/repo/resolve/" + commitV1 + "/__init__.py":
			if r.Method == http.MethodGet {
				emptyGetHits.Add(1)
			}
			w.Header().Set("ETag", sharedETag)
			w.Header().Set("Content-Type", "text/x-python")
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
		case "/org/repo/resolve/main/empty.json", "/org/repo/resolve/" + commitV1 + "/empty.json":
			if r.Method == http.MethodGet {
				emptyGetHits.Add(1)
			}
			w.Header().Set("ETag", sharedETag)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
		case "/org/repo/resolve/main/cdn-nostore.bin", "/org/repo/resolve/" + commitV1 + "/cdn-nostore.bin":
			w.Header().Set("X-Linked-ETag", noStoreETag)
			w.Header().Set("X-Linked-Size", strconv.Itoa(len(noStoreBody)))
			w.Header().Set("Location", "https://cdn-lfs.hf.co/nostore")
			w.WriteHeader(http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})
	cdn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(noStoreBody)))
		_, _ = io.WriteString(w, noStoreBody)
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
		"huggingface.co": hub,
		"cdn-lfs.hf.co":  cdn,
	}, nil)

	// Two files with identical ETag share one cached blob while keeping distinct per-file Content-Type.
	code, hdr, _ := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/__init__.py", nil)
	if code != http.StatusOK || hdr.Get("Content-Type") != "text/x-python" {
		t.Fatalf("__init__.py GET = (%d, ct=%q)", code, hdr.Get("Content-Type"))
	}
	code, hdr, _ = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/empty.json", nil)
	if code != http.StatusOK || hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("empty.json GET = (%d, ct=%q), want application/json", code, hdr.Get("Content-Type"))
	}
	if emptyGetHits.Load() != 1 {
		t.Fatalf("emptyGetHits = %d, want 1 (shared blob reused)", emptyGetHits.Load())
	}

	// Direct streaming fallback preserves CDN Cache-Control: no-store.
	code, hdr, body := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/cdn-nostore.bin", nil)
	if code != http.StatusOK || body != noStoreBody || hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("cdn no-store GET = (%d, %q, cc=%q), want Cache-Control: no-store", code, body, hdr.Get("Cache-Control"))
	}
}

func TestMultiValueAuthHeaderAndZeroRefTTL(t *testing.T) {
	payload := "public-payload"
	etag := `"` + sha256Hex(payload) + `"`

	var hubHeadHits, cdnHits atomic.Int32
	hub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Cookie")) > 0 {
			w.Header().Set("Location", "https://cdn-lfs.hf.co/private-multi")
			w.WriteHeader(http.StatusFound)
			return
		}
		if r.Method == http.MethodHead {
			hubHeadHits.Add(1)
		}
		w.Header().Set("X-Repo-Commit", commitV1)
		w.Header().Set("X-Linked-ETag", etag)
		w.Header().Set("X-Linked-Size", strconv.Itoa(len(payload)))
		w.Header().Set("Location", "https://cdn-lfs.hf.co/public")
		w.WriteHeader(http.StatusFound)
	})
	cdn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnHits.Add(1)
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = io.WriteString(w, payload)
	})

	env := newTestEnv(t, []string{"huggingface.co"}, map[string]http.Handler{
		"huggingface.co": hub,
		"cdn-lfs.hf.co":  cdn,
	}, func(cfg *Config, _ *diskcache.Config) {
		cfg.RefTTL = 0
	})

	// RefTTL == 0: mutable ref caches only the blob (no dead ref entry), revalidates HEAD, and reuses cached blob.
	code, _, body := env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/file.bin", nil)
	if code != http.StatusOK || body != payload || cdnHits.Load() != 1 {
		t.Fatalf("RefTTL=0 first GET = (%d, %q, cdn=%d)", code, body, cdnHits.Load())
	}
	if entries, _ := os.ReadDir(env.cacheDir); len(entries) != 1 {
		t.Fatalf("cache entries with RefTTL=0 = %d, want 1 (blob only, no dead ref)", len(entries))
	}
	code, _, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/main/file.bin", nil)
	if code != http.StatusOK || body != payload || hubHeadHits.Load() != 2 || cdnHits.Load() != 1 {
		t.Fatalf("RefTTL=0 second GET = (%d, %q, hubHead=%d, cdn=%d), want (200, payload, 2, 1)", code, body, hubHeadHits.Load(), cdnHits.Load())
	}

	// Immutable commit SHA still writes its ref cache entry even when RefTTL == 0.
	code, _, body = env.do(t, http.MethodGet, "huggingface.co", "/org/repo/resolve/"+commitV1+"/file.bin", nil)
	if code != http.StatusOK || body != payload || cdnHits.Load() != 1 {
		t.Fatalf("RefTTL=0 commit GET = (%d, %q, cdn=%d)", code, body, cdnHits.Load())
	}
	if entries, _ := os.ReadDir(env.cacheDir); len(entries) != 2 {
		t.Fatalf("cache entries after immutable commit with RefTTL=0 = %d, want 2 (blob + immutable ref)", len(entries))
	}

	// Multi-value Authorization and Cookie headers with empty first value must bypass the warm cache.
	for _, hdrName := range []string{"Authorization", "Cookie"} {
		req, err := http.NewRequest(http.MethodGet, env.proxy.URL+"/org/repo/resolve/"+commitV1+"/file.bin", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = "huggingface.co"
		req.Header[hdrName] = []string{"", "Bearer hf_second_value"}
		noRedirectClient := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		resp, err := noRedirectClient.Do(req)
		if err != nil {
			t.Fatalf("multi-value %s request: %v", hdrName, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://cdn-lfs.hf.co/private-multi" {
			t.Fatalf("multi-value %s = (%d, loc=%q), want 302 bypass", hdrName, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}
