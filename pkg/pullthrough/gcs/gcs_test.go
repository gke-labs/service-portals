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

package gcs

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseURLAndEndpointValidation(t *testing.T) {
	for _, tc := range []struct{ raw, bucket, prefix string }{
		{"gs://my-bucket", "my-bucket", ""},
		{"gs://my-bucket/", "my-bucket", ""},
		{"gs://my-bucket/cache/", "my-bucket", "cache"},
		{"gs://my.bucket_1/a/b", "my.bucket_1", "a/b"},
	} {
		b, p, err := parseURL(tc.raw)
		if err != nil || b != tc.bucket || p != tc.prefix {
			t.Errorf("parseURL(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.raw, b, p, err, tc.bucket, tc.prefix)
		}
	}

	for _, raw := range []string{
		"", "s3://bucket/p", "https://storage.googleapis.com/bucket",
		"gs://", "gs:///prefix", "gs://user@bucket/p", "gs://bucket:443/p",
		"gs://bucket/p?q=1", "gs://bucket?", "gs://bucket/p#frag",
		"gs://My-Bucket", "gs://bad..bucket", "gs://bucket//", "gs://bucket/a/../b",
	} {
		if b, p, err := parseURL(raw); err == nil {
			t.Errorf("parseURL(%q) = (%q, %q), want error", raw, b, p)
		}
	}

	for _, ep := range []string{
		"", "ftp://bad", "https://",
		"https://user@storage.googleapis.com",
		"https://storage.googleapis.com?q=1",
		"https://storage.googleapis.com#frag",
	} {
		if _, err := New(t.Context(), Config{URL: "gs://my-bucket", Endpoint: ep, HTTPClient: http.DefaultClient}); err == nil {
			t.Errorf("New(endpoint=%q) succeeded, want error", ep)
		}
	}
}

func TestStoreRoundTrip(t *testing.T) {
	type fakeObj struct {
		data    []byte
		modTime string
	}
	fallbackTime := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)

	var mu sync.Mutex
	objects := make(map[string]fakeObj)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			data, err := io.ReadAll(r.Body)
			if err != nil || (r.ContentLength >= 0 && int64(len(data)) != r.ContentLength) {
				http.Error(w, "incomplete upload", http.StatusBadRequest)
				return
			}
			mu.Lock()
			objects[r.URL.Path] = fakeObj{data: data, modTime: r.Header.Get(modTimeHeader)}
			mu.Unlock()
		case http.MethodGet:
			mu.Lock()
			obj, ok := objects[r.URL.Path]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			if obj.modTime != "" {
				w.Header().Set(modTimeHeader, obj.modTime)
			}
			w.Header().Set("Last-Modified", fallbackTime.Format(http.TimeFormat))
			_, _ = w.Write(obj.data)
		}
	}))
	defer srv.Close()

	var cfg Config
	cfg.InitDefaults()
	cfg.URL = "gs://cache-bucket/team/v1/"
	cfg.Endpoint = srv.URL
	cfg.HTTPClient = srv.Client()
	s, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	readObj := func(key string) (string, int64, time.Time) {
		t.Helper()
		obj, err := s.Open(t.Context(), key)
		if err != nil {
			t.Fatalf("Open(%q): %v", key, err)
		}
		defer func() { _ = obj.Body.Close() }()
		b, err := io.ReadAll(obj.Body)
		if err != nil {
			t.Fatalf("ReadAll(%q): %v", key, err)
		}
		return string(b), obj.Size, obj.ModTime
	}

	// Missing key returns os.ErrNotExist.
	if _, err := s.Open(t.Context(), "missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open(missing) = %v, want os.ErrNotExist", err)
	}

	// Arbitrary keys map via SHA-256 under prefix and preserve custom ModTime.
	key := "https://example.com/../../etc/passwd?token=abc#frag"
	wantPath := fmt.Sprintf("/cache-bucket/team/v1/%x", sha256.Sum256([]byte(key)))
	modTime := time.Date(2026, 5, 10, 12, 34, 56, 789123456, time.UTC)
	if err := s.Write(t.Context(), key, strings.NewReader("payload"), 7, modTime); err != nil {
		t.Fatalf("Write: %v", err)
	}
	mu.Lock()
	_, atHashedPath := objects[wantPath]
	mu.Unlock()
	if !atHashedPath {
		t.Fatalf("object not stored at expected SHA-256 path %q", wantPath)
	}
	if body, size, mt := readObj(key); body != "payload" || size != 7 || !mt.Equal(modTime) {
		t.Errorf("Open = (%q, %d, %v), want (%q, 7, %v)", body, size, mt, "payload", modTime)
	}

	// Zero ModTime falls back to Last-Modified; io.Pipe verifies streaming writes.
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("streamed"))
		_ = pw.Close()
	}()
	if err := s.Write(t.Context(), "fallback", pr, 8, time.Time{}); err != nil {
		t.Fatalf("Write(fallback): %v", err)
	}
	if body, _, mt := readObj("fallback"); body != "streamed" || !mt.Equal(fallbackTime) {
		t.Errorf("fallback Open = (%q, %v), want (%q, %v)", body, mt, "streamed", fallbackTime)
	}

	// expectedSize mismatches abort the upload without committing.
	mu.Lock()
	beforeCount := len(objects)
	mu.Unlock()
	for _, tc := range []struct {
		key  string
		body []byte
		size int64
	}{
		{"zero-nonempty", []byte("x"), 0},
		{"short", []byte("abc"), 5},
		{"long-small", []byte("abcdef"), 5},
		{"long-big", bytes.Repeat([]byte("a"), 128<<10), 64 << 10},
	} {
		if err := s.Write(t.Context(), tc.key, bytes.NewReader(tc.body), tc.size, time.Time{}); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("Write(%s) = %v, want io.ErrUnexpectedEOF", tc.key, err)
		}
	}
	mu.Lock()
	afterCount := len(objects)
	mu.Unlock()
	if afterCount != beforeCount {
		t.Errorf("failed writes committed objects: count %d -> %d", beforeCount, afterCount)
	}
}
