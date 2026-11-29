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
	"slices"
	"testing"
	"time"
)

func TestParseConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		addr, cfg, err := parseConfig(nil, func(string) string { return "" })
		if err != nil {
			t.Fatalf("parseConfig: %v", err)
		}
		if addr != ":8080" {
			t.Fatalf("listenAddr = %q, want :8080", addr)
		}
		if cfg.TagTTL != 5*time.Minute {
			t.Fatalf("TagTTL = %v, want 5m", cfg.TagTTL)
		}
		if !slices.Contains(cfg.AllowedRegistries, "ghcr.io") || !slices.Contains(cfg.AllowedRegistries, "*.pkg.dev") {
			t.Fatalf("unexpected default registries: %v", cfg.AllowedRegistries)
		}
	})

	t.Run("env vars and flag overrides", func(t *testing.T) {
		env := map[string]string{
			"LISTEN_ADDR":        ":9090",
			"CACHE_DIR":          "/var/cache/oci",
			"MAX_CACHE_BYTES":    "4096",
			"TAG_TTL":            "2m",
			"ALLOWED_REGISTRIES": "ghcr.io, quay.io",
		}
		addr, cfg, err := parseConfig(
			[]string{"--tag-ttl=30s", "--allowed-registries=gcr.io,*.pkg.dev"},
			func(k string) string { return env[k] },
		)
		if err != nil {
			t.Fatalf("parseConfig: %v", err)
		}
		if addr != ":9090" {
			t.Fatalf("listenAddr = %q, want :9090", addr)
		}
		if cfg.CacheDir != "/var/cache/oci" {
			t.Fatalf("CacheDir = %q, want /var/cache/oci", cfg.CacheDir)
		}
		if cfg.MaxCacheBytes != 4096 {
			t.Fatalf("MaxCacheBytes = %d, want 4096", cfg.MaxCacheBytes)
		}
		if cfg.TagTTL != 30*time.Second {
			t.Fatalf("TagTTL = %v, want 30s", cfg.TagTTL)
		}
		want := []string{"gcr.io", "*.pkg.dev"}
		if !slices.Equal(cfg.AllowedRegistries, want) {
			t.Fatalf("AllowedRegistries = %v, want %v", cfg.AllowedRegistries, want)
		}
	})

	t.Run("invalid env values fail", func(t *testing.T) {
		if _, _, err := parseConfig(nil, func(k string) string {
			if k == "MAX_CACHE_BYTES" {
				return "not-a-number"
			}
			return ""
		}); err == nil {
			t.Fatal("expected error for invalid MAX_CACHE_BYTES")
		}
		if _, _, err := parseConfig(nil, func(k string) string {
			if k == "TAG_TTL" {
				return "not-a-duration"
			}
			return ""
		}); err == nil {
			t.Fatal("expected error for invalid TAG_TTL")
		}
	})
}
