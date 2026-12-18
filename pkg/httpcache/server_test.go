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
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
)

func TestParseFlags(t *testing.T) {
	var wantDisk diskcache.Config
	wantDisk.InitDefaults()
	var wantHTTP Config
	wantHTTP.InitDefaults()

	defaults, err := parseFlags("httpcache-service-portal", nil, wantHTTP, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags(defaults): %v", err)
	}
	if defaults.listenAddr != ":8080" {
		t.Errorf("listenAddr = %q, want :8080", defaults.listenAddr)
	}
	if defaults.cacheCfg.Disk.Dir != "/cache" {
		t.Errorf("cacheDir = %q, want /cache", defaults.cacheCfg.Disk.Dir)
	}
	if defaults.cacheCfg.Disk.MaxBytes != wantDisk.MaxBytes {
		t.Errorf("maxCacheBytes = %d, want %d", defaults.cacheCfg.Disk.MaxBytes, wantDisk.MaxBytes)
	}
	if defaults.cacheCfg.RemoteURL != "" {
		t.Errorf("remoteCacheURL = %q, want empty", defaults.cacheCfg.RemoteURL)
	}
	if defaults.httpCfg.MaxObjectBytes != wantHTTP.MaxObjectBytes {
		t.Errorf("maxObjectBytes = %d, want %d", defaults.httpCfg.MaxObjectBytes, wantHTTP.MaxObjectBytes)
	}
	if defaults.allowedHosts != "" {
		t.Errorf("allowedHosts = %q, want empty", defaults.allowedHosts)
	}
	if defaults.plainHTTPHosts != "" {
		t.Errorf("plainHTTPHosts = %q, want empty", defaults.plainHTTPHosts)
	}
	if defaults.httpCfg.DefaultTTL != wantHTTP.DefaultTTL {
		t.Errorf("defaultTTL = %v, want %v", defaults.httpCfg.DefaultTTL, wantHTTP.DefaultTTL)
	}
	if defaults.httpCfg.MaxStaleIfError != wantHTTP.MaxStaleIfError {
		t.Errorf("maxStaleIfError = %v, want %v", defaults.httpCfg.MaxStaleIfError, wantHTTP.MaxStaleIfError)
	}
	if defaults.httpCfg.UpstreamScheme != wantHTTP.UpstreamScheme {
		t.Errorf("upstreamScheme = %q, want %q", defaults.httpCfg.UpstreamScheme, wantHTTP.UpstreamScheme)
	}

	custom, err := parseFlags("httpcache-service-portal", []string{
		"--listen-addr=:9090",
		"--cache-dir=/tmp/http-cache",
		"--max-cache-bytes=2048",
		"--remote-cache-url=gs://my-bucket/http",
		"--max-object-bytes=1024",
		"--allowed-hosts=deb.debian.org,*.k8s.io",
		"--plain-http-hosts=deb.debian.org",
		"--default-ttl=30s",
		"--max-stale-if-error=15m",
		"--upstream-scheme=http",
	}, wantHTTP, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags(custom): %v", err)
	}
	if custom.listenAddr != ":9090" {
		t.Errorf("listenAddr = %q, want :9090", custom.listenAddr)
	}
	if custom.cacheCfg.Disk.Dir != "/tmp/http-cache" {
		t.Errorf("cacheDir = %q, want /tmp/http-cache", custom.cacheCfg.Disk.Dir)
	}
	if custom.cacheCfg.Disk.MaxBytes != 2048 {
		t.Errorf("maxCacheBytes = %d, want 2048", custom.cacheCfg.Disk.MaxBytes)
	}
	if custom.cacheCfg.RemoteURL != "gs://my-bucket/http" {
		t.Errorf("remoteCacheURL = %q, want gs://my-bucket/http", custom.cacheCfg.RemoteURL)
	}
	if custom.httpCfg.MaxObjectBytes != 1024 {
		t.Errorf("maxObjectBytes = %d, want 1024", custom.httpCfg.MaxObjectBytes)
	}
	if custom.allowedHosts != "deb.debian.org,*.k8s.io" {
		t.Errorf("allowedHosts = %q, want deb.debian.org,*.k8s.io", custom.allowedHosts)
	}
	if custom.plainHTTPHosts != "deb.debian.org" {
		t.Errorf("plainHTTPHosts = %q, want deb.debian.org", custom.plainHTTPHosts)
	}
	if custom.httpCfg.DefaultTTL != 30*time.Second {
		t.Errorf("defaultTTL = %v, want 30s", custom.httpCfg.DefaultTTL)
	}
	if custom.httpCfg.MaxStaleIfError != 15*time.Minute {
		t.Errorf("maxStaleIfError = %v, want 15m", custom.httpCfg.MaxStaleIfError)
	}
	if custom.httpCfg.UpstreamScheme != "http" {
		t.Errorf("upstreamScheme = %q, want http", custom.httpCfg.UpstreamScheme)
	}

	// Base Config defaults are preserved when flags are omitted and overridden when passed.
	base := wantHTTP
	base.DefaultTTL = 2 * time.Minute
	base.MaxObjectBytes = 4096
	base.Client.AllowPrivateIPs = true
	gotBase, err := parseFlags("custom-portal", nil, base, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags(base): %v", err)
	}
	if gotBase.httpCfg.DefaultTTL != 2*time.Minute || gotBase.httpCfg.MaxObjectBytes != 4096 || !gotBase.httpCfg.Client.AllowPrivateIPs {
		t.Errorf("base defaults not preserved: %+v", gotBase.httpCfg)
	}
	gotOverride, err := parseFlags("custom-portal", []string{"--default-ttl=10s"}, base, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags(override): %v", err)
	}
	if gotOverride.httpCfg.DefaultTTL != 10*time.Second || gotOverride.httpCfg.MaxObjectBytes != 4096 || !gotOverride.httpCfg.Client.AllowPrivateIPs {
		t.Errorf("override did not preserve untouched base fields: %+v", gotOverride.httpCfg)
	}
}

func TestNewServerHandlerValidation(t *testing.T) {
	dir := t.TempDir()
	var baseCfg Config
	baseCfg.InitDefaults()
	cases := []struct {
		name string
		args []string
	}{
		{"bare wildcard allowed host", []string{"--cache-dir=" + dir, "--allowed-hosts=*"}},
		{"trailing comma allowed host", []string{"--cache-dir=" + dir, "--allowed-hosts=deb.debian.org,"}},
		{"bare wildcard plain-http host", []string{"--cache-dir=" + dir, "--plain-http-hosts=*"}},
		{"trailing comma plain-http host", []string{"--cache-dir=" + dir, "--plain-http-hosts=deb.debian.org,"}},
		{"invalid upstream scheme", []string{"--cache-dir=" + dir, "--upstream-scheme=ftp"}},
		{"negative max cache bytes", []string{"--cache-dir=" + dir, "--max-cache-bytes=-1"}},
		{"negative max object bytes", []string{"--cache-dir=" + dir, "--max-object-bytes=-1"}},
		{"negative default ttl", []string{"--cache-dir=" + dir, "--default-ttl=-1s"}},
		{"negative max stale if error", []string{"--cache-dir=" + dir, "--max-stale-if-error=-1s"}},
		{"unsupported remote cache scheme", []string{"--cache-dir=" + dir, "--remote-cache-url=s3://bucket/prefix"}},
		{"invalid remote cache url", []string{"--cache-dir=" + dir, "--remote-cache-url=gs://"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := parseFlags("httpcache-service-portal", tc.args, baseCfg, io.Discard)
			if err != nil {
				t.Fatalf("parseFlags(%v): %v", tc.args, err)
			}
			if _, err := newServerHandler(t.Context(), "httpcache-service-portal", opts); err == nil {
				t.Fatalf("newServerHandler(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestHealthzAndHandlerWiring(t *testing.T) {
	var baseCfg Config
	baseCfg.InitDefaults()

	t.Run("empty allowed-hosts fails closed while healthz succeeds", func(t *testing.T) {
		opts, err := parseFlags("httpcache-service-portal", []string{"--cache-dir=" + t.TempDir()}, baseCfg, io.Discard)
		if err != nil {
			t.Fatalf("parseFlags: %v", err)
		}
		h, err := newServerHandler(t.Context(), "httpcache-service-portal", opts)
		if err != nil {
			t.Fatalf("newServerHandler: %v", err)
		}

		// Simulate kubelet readiness probe hitting /healthz with a pod IP Host header.
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Host = "10.0.0.1:8080"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
			t.Fatalf("GET /healthz = (%d, %q), want (200, %q)", rec.Code, rec.Body.String(), "ok\n")
		}

		req = httptest.NewRequest(http.MethodHead, "/healthz", nil)
		req.Host = "10.0.0.1:8080"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Fatalf("HEAD /healthz = (%d, %q), want (200, empty)", rec.Code, rec.Body.String())
		}

		req = httptest.NewRequest(http.MethodPost, "/healthz", nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("POST /healthz = (%d, Allow=%q), want (405, GET, HEAD)", rec.Code, rec.Header().Get("Allow"))
		}

		req = httptest.NewRequest(http.MethodGet, "/debian/InRelease", nil)
		req.Host = "deb.debian.org"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET /debian/InRelease with empty allowlist = %d, want 403", rec.Code)
		}
	})

	t.Run("allowed-hosts enforced by httpcache handler", func(t *testing.T) {
		opts, err := parseFlags("httpcache-service-portal", []string{
			"--cache-dir=" + t.TempDir(),
			"--allowed-hosts=deb.debian.org,*.k8s.io",
			"--plain-http-hosts=deb.debian.org",
		}, baseCfg, io.Discard)
		if err != nil {
			t.Fatalf("parseFlags: %v", err)
		}
		h, err := newServerHandler(t.Context(), "httpcache-service-portal", opts)
		if err != nil {
			t.Fatalf("newServerHandler: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/file", nil)
		req.Host = "evil.example.com"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET /file disallowed host = %d, want 403", rec.Code)
		}

		req = httptest.NewRequest(http.MethodPost, "/file", nil)
		req.Host = "deb.debian.org"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("POST /file allowed host = (%d, Allow=%q), want (405, GET, HEAD)", rec.Code, rec.Header().Get("Allow"))
		}

		// Allowed hosts pass the allowlist gate; use HEAD with a canceled context
		// so proxyDirect fails immediately without network I/O or background fetches.
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		for _, host := range []string{"deb.debian.org", "dl.k8s.io"} {
			req := httptest.NewRequest(http.MethodHead, "/file", nil).WithContext(canceledCtx)
			req.Host = host
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusForbidden {
				t.Fatalf("HEAD /file allowed host %q returned 403", host)
			}
		}
	})
}

func TestRunGracefulShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	var baseCfg Config
	baseCfg.InitDefaults()
	err := Run(ctx, "test-portal", []string{
		"--listen-addr=127.0.0.1:0",
		"--cache-dir=" + t.TempDir(),
	}, baseCfg)
	if err != nil {
		t.Fatalf("Run with canceled context returned error: %v", err)
	}
}
