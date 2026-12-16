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

func TestPortalEndToEnd(t *testing.T) {
	opts, err := parseFlags([]string{"--project-id-header=X-GCE-Project-ID"})
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	h, err := newHandler(opts.cfg)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		method     string
		path       string
		headers    map[string]string
		wantCode   int
		wantBody   string
		wantAllow  string
		wantFlavor string
	}{
		{method: http.MethodGet, path: "/healthz", wantCode: http.StatusOK, wantBody: "ok\n"},
		{method: http.MethodHead, path: "/healthz", wantCode: http.StatusOK},
		{method: http.MethodPost, path: "/healthz", wantCode: http.StatusMethodNotAllowed, wantAllow: "GET, HEAD"},
		{method: http.MethodGet, path: "/", wantCode: http.StatusOK, wantBody: "computeMetadata/\n", wantFlavor: "Google"},
		{method: http.MethodGet, path: "/computeMetadata/v1/project/project-id", wantCode: http.StatusForbidden, wantFlavor: "Google"},
		{
			method:     http.MethodGet,
			path:       "/computeMetadata/v1/project/project-id",
			headers:    map[string]string{"Metadata-Flavor": "Google", "X-GCE-Project-ID": "demo-project"},
			wantCode:   http.StatusOK,
			wantBody:   "demo-project",
			wantFlavor: "Google",
		},
		{
			method:     http.MethodGet,
			path:       "/computeMetadata/v1/instance/service-accounts/default/token",
			headers:    map[string]string{"Metadata-Flavor": "Google"},
			wantCode:   http.StatusOK,
			wantBody:   `{"access_token":"service-portal-placeholder-token","expires_in":3600,"token_type":"Bearer"}`,
			wantFlavor: "Google",
		},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, srv.URL+tc.path, nil)
		if err != nil {
			t.Fatalf("NewRequest(%s %s): %v", tc.method, tc.path, err)
		}
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("reading %s %s body: %v", tc.method, tc.path, err)
		}
		if resp.StatusCode != tc.wantCode {
			t.Errorf("%s %s status = %d, want %d", tc.method, tc.path, resp.StatusCode, tc.wantCode)
		}
		if tc.wantAllow != "" && resp.Header.Get("Allow") != tc.wantAllow {
			t.Errorf("%s %s Allow = %q, want %q", tc.method, tc.path, resp.Header.Get("Allow"), tc.wantAllow)
		}
		if tc.wantFlavor != "" && resp.Header.Get("Metadata-Flavor") != tc.wantFlavor {
			t.Errorf("%s %s Metadata-Flavor = %q, want %q", tc.method, tc.path, resp.Header.Get("Metadata-Flavor"), tc.wantFlavor)
		}
		if (tc.wantBody != "" || tc.method == http.MethodHead) && string(body) != tc.wantBody {
			t.Errorf("%s %s body = %q, want %q", tc.method, tc.path, string(body), tc.wantBody)
		}
	}
}
