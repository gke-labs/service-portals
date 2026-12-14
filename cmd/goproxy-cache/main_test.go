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
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandlerWiring(t *testing.T) {
	dir := t.TempDir()
	for _, rawURL := range []string{"s3://bucket/prefix", "gs://"} {
		opts, err := parseFlags([]string{"--cache-dir=" + dir, "--remote-cache-url=" + rawURL}, io.Discard)
		if err != nil {
			t.Fatalf("parseFlags(%q): %v", rawURL, err)
		}
		if _, err := newHandler(t.Context(), opts); err == nil {
			t.Fatalf("newHandler(%q) succeeded, want error", rawURL)
		}
	}

	const modBody = "module example.com/m\n"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, modBody)
	}))
	defer up.Close()

	opts, err := parseFlags([]string{"--cache-dir=" + t.TempDir(), "--upstream-url=" + up.URL}, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	h, err := newHandler(t.Context(), opts)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/example.com/m/@v/v1.0.0.mod", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != modBody {
		t.Fatalf("GET = (%d, %q), want (200, %q)", rec.Code, rec.Body.String(), modBody)
	}
}
