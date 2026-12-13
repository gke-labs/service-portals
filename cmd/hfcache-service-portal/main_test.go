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
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/hfcache"
)

func TestParseFlags(t *testing.T) {
	var wantDisk diskcache.Config
	wantDisk.InitDefaults()
	var wantHF hfcache.Config
	wantHF.InitDefaults()

	defaults, err := parseFlags(nil, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags(defaults): %v", err)
	}
	if defaults.listenAddr != ":8080" {
		t.Errorf("listenAddr = %q, want :8080", defaults.listenAddr)
	}
	if defaults.cacheCfg.Dir != "/cache" {
		t.Errorf("cacheDir = %q, want /cache", defaults.cacheCfg.Dir)
	}
	if defaults.cacheCfg.MaxBytes != wantDisk.MaxBytes {
		t.Errorf("maxCacheBytes = %d, want %d", defaults.cacheCfg.MaxBytes, wantDisk.MaxBytes)
	}
	if defaults.allowedHosts != "" {
		t.Errorf("allowedHosts = %q, want empty", defaults.allowedHosts)
	}
	if defaults.hfCfg.RefTTL != wantHF.RefTTL {
		t.Errorf("refTTL = %v, want %v", defaults.hfCfg.RefTTL, wantHF.RefTTL)
	}
	if defaults.hfCfg.UpstreamScheme != wantHF.UpstreamScheme {
		t.Errorf("upstreamScheme = %q, want %q", defaults.hfCfg.UpstreamScheme, wantHF.UpstreamScheme)
	}

	custom, err := parseFlags([]string{
		"--listen-addr=:9090",
		"--cache-dir=/tmp/hf-cache",
		"--max-cache-bytes=2048",
		"--allowed-hosts=huggingface.co,hf.co",
		"--ref-ttl=30s",
		"--upstream-scheme=http",
	}, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags(custom): %v", err)
	}
	if custom.listenAddr != ":9090" {
		t.Errorf("listenAddr = %q, want :9090", custom.listenAddr)
	}
	if custom.cacheCfg.Dir != "/tmp/hf-cache" {
		t.Errorf("cacheDir = %q, want /tmp/hf-cache", custom.cacheCfg.Dir)
	}
	if custom.cacheCfg.MaxBytes != 2048 {
		t.Errorf("maxCacheBytes = %d, want 2048", custom.cacheCfg.MaxBytes)
	}
	if custom.allowedHosts != "huggingface.co,hf.co" {
		t.Errorf("allowedHosts = %q, want huggingface.co,hf.co", custom.allowedHosts)
	}
	if custom.hfCfg.RefTTL != 30*time.Second {
		t.Errorf("refTTL = %v, want 30s", custom.hfCfg.RefTTL)
	}
	if custom.hfCfg.UpstreamScheme != "http" {
		t.Errorf("upstreamScheme = %q, want http", custom.hfCfg.UpstreamScheme)
	}
}

func TestNewHandlerValidation(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		args []string
	}{
		{"bare wildcard host", []string{"--cache-dir=" + dir, "--allowed-hosts=*"}},
		{"trailing comma host", []string{"--cache-dir=" + dir, "--allowed-hosts=huggingface.co,"}},
		{"invalid upstream scheme", []string{"--cache-dir=" + dir, "--upstream-scheme=ftp"}},
		{"negative max cache bytes", []string{"--cache-dir=" + dir, "--max-cache-bytes=-1"}},
		{"negative ref ttl", []string{"--cache-dir=" + dir, "--ref-ttl=-1s"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := parseFlags(tc.args, io.Discard)
			if err != nil {
				t.Fatalf("parseFlags(%v): %v", tc.args, err)
			}
			if _, err := newHandler(t.Context(), opts); err == nil {
				t.Fatalf("newHandler(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestHealthzAndHandlerWiring(t *testing.T) {
	t.Run("empty allowed-hosts fails closed while healthz succeeds", func(t *testing.T) {
		opts, err := parseFlags([]string{"--cache-dir=" + t.TempDir()}, io.Discard)
		if err != nil {
			t.Fatalf("parseFlags: %v", err)
		}
		h, err := newHandler(t.Context(), opts)
		if err != nil {
			t.Fatalf("newHandler: %v", err)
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

		req = httptest.NewRequest(http.MethodGet, "/org/model/resolve/main/config.json", nil)
		req.Host = "huggingface.co"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET /org/model/resolve/main/config.json with empty allowlist = %d, want 403", rec.Code)
		}
	})

	t.Run("allowed-hosts enforced by hfcache handler", func(t *testing.T) {
		opts, err := parseFlags([]string{
			"--cache-dir=" + t.TempDir(),
			"--allowed-hosts=huggingface.co,hf.co",
		}, io.Discard)
		if err != nil {
			t.Fatalf("parseFlags: %v", err)
		}
		h, err := newHandler(t.Context(), opts)
		if err != nil {
			t.Fatalf("newHandler: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/org/model/resolve/main/config.json", nil)
		req.Host = "evil.example.com"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET disallowed host = %d, want 403", rec.Code)
		}

		req = httptest.NewRequest(http.MethodPost, "/org/model/resolve/main/config.json", nil)
		req.Host = "huggingface.co"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("POST allowed host = (%d, Allow=%q), want (405, GET, HEAD)", rec.Code, rec.Header().Get("Allow"))
		}

		// Allowed hosts pass the allowlist gate; use a non-/resolve/ HEAD request with a
		// canceled context so proxyDirect fails immediately without network I/O or background fetches.
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		for _, host := range []string{"huggingface.co", "hf.co"} {
			req := httptest.NewRequest(http.MethodHead, "/api/models/org/model", nil).WithContext(canceledCtx)
			req.Host = host
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusForbidden {
				t.Fatalf("HEAD allowed host %q returned 403", host)
			}
		}
	})
}

func TestRun(t *testing.T) {
	t.Run("help flag returns nil", func(t *testing.T) {
		if err := run(t.Context(), []string{"--help"}); err != nil {
			t.Fatalf("run(--help) = %v, want nil", err)
		}
	})

	t.Run("unknown flag returns error", func(t *testing.T) {
		if err := run(t.Context(), []string{"--unknown-flag"}); err == nil {
			t.Fatal("run(--unknown-flag) = nil, want error")
		}
	})

	t.Run("invalid handler config returns error", func(t *testing.T) {
		err := run(t.Context(), []string{
			"--cache-dir=" + t.TempDir(),
			"--upstream-scheme=ftp",
		})
		if err == nil {
			t.Fatal("run(invalid upstream-scheme) = nil, want error")
		}
	})

	t.Run("invalid listen address returns error", func(t *testing.T) {
		err := run(t.Context(), []string{
			"--listen-addr=127.0.0.1:-1",
			"--cache-dir=" + t.TempDir(),
		})
		if err == nil {
			t.Fatal("run(invalid listen-addr) = nil, want error")
		}
	})

	t.Run("graceful shutdown on context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() {
			errCh <- run(ctx, []string{
				"--listen-addr=127.0.0.1:0",
				"--cache-dir=" + t.TempDir(),
			})
		}()
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("run() = %v, want nil", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("run() did not return after context cancellation")
		}
	})
}
