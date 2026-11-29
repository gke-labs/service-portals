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
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/httpcache"
)

func TestParseFlagsAndEnvDefaults(t *testing.T) {
	env := map[string]string{
		"LISTEN_ADDR":      ":9090",
		"CACHE_DIR":        "/var/cache/httpcache",
		"MAX_CACHE_BYTES":  "1048576",
		"MAX_OBJECT_BYTES": "65536",
		"DEFAULT_TTL":      "2m",
		"DEFAULT_SCHEME":   "http",
		"ALLOWED_HOSTS":    "deb.debian.org, https://dl.k8s.io , *.githubusercontent.com",
	}
	getenv := func(k string) string { return env[k] }

	addr, cfg, err := parseFlags(nil, getenv)
	if err != nil {
		t.Fatalf("parseFlags(env): %v", err)
	}
	if addr != ":9090" ||
		cfg.CacheDir != "/var/cache/httpcache" ||
		cfg.MaxCacheBytes != 1048576 ||
		cfg.MaxObjectBytes != 65536 ||
		cfg.DefaultTTL != 2*time.Minute ||
		cfg.DefaultScheme != "http" {
		t.Fatalf("unexpected cfg from env: addr=%q cfg=%+v", addr, cfg)
	}
	wantHosts := []string{"deb.debian.org", "https://dl.k8s.io", "*.githubusercontent.com"}
	if !slices.Equal(cfg.AllowedHosts, wantHosts) {
		t.Fatalf("AllowedHosts = %v, want %v", cfg.AllowedHosts, wantHosts)
	}

	// CLI flags override env vars.
	addr, cfg, err = parseFlags([]string{
		"--listen-addr=:8081",
		"--default-ttl=30s",
		"--allowed-hosts=pypi.org,files.pythonhosted.org",
	}, getenv)
	if err != nil {
		t.Fatalf("parseFlags(override): %v", err)
	}
	if addr != ":8081" || cfg.DefaultTTL != 30*time.Second {
		t.Fatalf("CLI override failed: addr=%q ttl=%v", addr, cfg.DefaultTTL)
	}
	if !slices.Equal(cfg.AllowedHosts, []string{"pypi.org", "files.pythonhosted.org"}) {
		t.Fatalf("AllowedHosts override = %v", cfg.AllowedHosts)
	}
}

func TestHealthzEndpoint(t *testing.T) {
	var cfg httpcache.Config
	cfg.InitDefaults()
	cfg.CacheDir = t.TempDir()
	cfg.AllowedHosts = []string{"dl.k8s.io"}
	h, err := httpcache.NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	wrapped := withHealthz(h)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	wrapped.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("GET /healthz = (%d, %q), want (200, ok)", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodHead, "/healthz", nil)
	wrapped.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD /healthz = (%d, %q), want (200, empty)", rec.Code, rec.Body.String())
	}

	// Non-healthz request for disallowed host reaches httpcache and gets 403.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/other", nil)
	req.Host = "not-allowed.example.com"
	wrapped.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /other = %d, want 403", rec.Code)
	}
}
