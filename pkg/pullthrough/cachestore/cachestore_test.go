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

package cachestore

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNewLocalOnly(t *testing.T) {
	var cfg Config
	cfg.InitDefaults()
	cfg.Disk.Dir = t.TempDir()

	store, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New(local): %v", err)
	}
	type meta struct {
		CT string `json:"ct"`
	}
	modTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if err := store.Write(t.Context(), "k1", meta{CT: "text/plain"}, strings.NewReader("hello"), 5, modTime); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var gotMeta meta
	entry, err := store.Open(t.Context(), "k1", &gotMeta)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = entry.Body.Close() }()
	body, err := io.ReadAll(entry.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(body) != "hello" || gotMeta.CT != "text/plain" || !entry.ModTime.Equal(modTime) {
		t.Fatalf("got (%q, %+v, %v), want (hello, {text/plain}, %v)", body, gotMeta, entry.ModTime, modTime)
	}
}

func TestNewValidationErrors(t *testing.T) {
	cases := []struct {
		name      string
		remoteURL string
		wantErr   string
	}{
		{"missing scheme", "my-bucket/prefix", "missing scheme"},
		{"malformed URL", "://bad", "invalid remote cache URL"},
		{"unsupported scheme", "s3://my-bucket/prefix", "unsupported remote cache URL scheme"},
		{"invalid gs URL", "gs://", "invalid gcs URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			cfg.InitDefaults()
			cfg.Disk.Dir = t.TempDir()
			cfg.RemoteURL = tc.remoteURL

			_, err := New(t.Context(), cfg)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("New(%q) error = %v, want substring %q", tc.remoteURL, err, tc.wantErr)
			}
		})
	}
}

func TestNewTieredGCS(t *testing.T) {
	metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Metadata-Flavor", "Google")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600, "token_type": "Bearer"})
	}))
	defer metaSrv.Close()
	mu, err := url.Parse(metaSrv.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("CLOUDSDK_CONFIG", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GCE_METADATA_HOST", mu.Host)

	var cfg Config
	cfg.InitDefaults()
	cfg.Disk.Dir = t.TempDir()
	cfg.RemoteURL = "gs://valid-bucket/prefix"
	if _, err := New(t.Context(), cfg); err != nil {
		t.Fatalf("New(gs://): %v", err)
	}
}
