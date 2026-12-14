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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
)

func startPortal(t *testing.T, allowedHosts string) (*httptest.Server, *http.Client) {
	t.Helper()
	var opts options
	opts.cacheCfg.InitDefaults()
	opts.cacheCfg.Disk.Dir = t.TempDir()
	opts.hfCfg.InitDefaults()
	opts.hfCfg.UpstreamScheme = "http"
	opts.hfCfg.Client.AllowPrivateIPs = true
	opts.allowedHosts = allowedHosts

	h, err := newHandler(t.Context(), opts)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return srv, client
}

func doReq(t *testing.T, client *http.Client, baseURL, method, host, path, rangeHdr string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, baseURL+path, nil)
	if err != nil {
		t.Fatalf("NewRequest(%s, %s): %v", method, path, err)
	}
	if host != "" {
		req.Host = host
	}
	if rangeHdr != "" {
		req.Header.Set("Range", rangeHdr)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading %s %s body: %v", method, path, err)
	}
	return resp, string(body)
}

func TestPortalEndToEnd(t *testing.T) {
	const (
		commit      = "0123456789abcdef0123456789abcdef01234567"
		etag        = `"sha256-modelblob"`
		payload     = "0123456789abcdefghijklmnopqrstuvwxyz"
		resolvePath = "/org/model/resolve/main/model.safetensors"
		pinnedPath  = "/org/model/resolve/" + commit + "/model.safetensors"
		blobPath    = "/blobs/sha256-modelblob"
	)

	var headHits, blobHits atomic.Int32
	mockHF := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead && r.URL.Path == resolvePath:
			headHits.Add(1)
			w.Header().Set("X-Repo-Commit", commit)
			w.Header().Set("X-Linked-ETag", etag)
			w.Header().Set("X-Linked-Size", strconv.Itoa(len(payload)))
			w.Header().Set("Location", blobPath)
			w.WriteHeader(http.StatusFound)
		case r.Method == http.MethodGet && r.URL.Path == pinnedPath:
			w.Header().Set("Location", blobPath)
			w.WriteHeader(http.StatusFound)
		case r.Method == http.MethodGet && r.URL.Path == blobPath:
			blobHits.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = io.WriteString(w, payload)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(mockHF.Close)

	_, port, err := net.SplitHostPort(mockHF.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	hubHost := "localhost:" + port

	portal, client := startPortal(t, "localhost")

	// /healthz succeeds regardless of Host allowlist; non-GET/HEAD methods are rejected.
	if resp, body := doReq(t, client, portal.URL, http.MethodGet, "", "/healthz", ""); resp.StatusCode != http.StatusOK || body != "ok\n" {
		t.Fatalf("GET /healthz = (%d, %q), want (200, %q)", resp.StatusCode, body, "ok\n")
	}
	if resp, body := doReq(t, client, portal.URL, http.MethodHead, "", "/healthz", ""); resp.StatusCode != http.StatusOK || body != "" {
		t.Fatalf("HEAD /healthz = (%d, %q), want (200, empty)", resp.StatusCode, body)
	}
	if resp, _ := doReq(t, client, portal.URL, http.MethodPost, "", "/healthz", ""); resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /healthz = (%d, Allow=%q), want (405, GET, HEAD)", resp.StatusCode, resp.Header.Get("Allow"))
	}

	// Disallowed hosts fail closed.
	if resp, _ := doReq(t, client, portal.URL, http.MethodGet, "evil.example.com", resolvePath, ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET disallowed host = %d, want 403", resp.StatusCode)
	}

	// HEAD resolves ref metadata once without following redirects or fetching the blob.
	resp, body := doReq(t, client, portal.URL, http.MethodHead, hubHost, resolvePath, "")
	if resp.StatusCode != http.StatusOK || body != "" ||
		resp.Header.Get("X-Repo-Commit") != commit ||
		resp.Header.Get("ETag") != etag ||
		resp.Header.Get("Content-Length") != strconv.Itoa(len(payload)) ||
		resp.Header.Get("Location") != "" {
		t.Fatalf("HEAD %s = (%d, %q, headers=%v)", resolvePath, resp.StatusCode, body, resp.Header)
	}
	if headHits.Load() != 1 || blobHits.Load() != 0 {
		t.Fatalf("after HEAD: headHits=%d blobHits=%d, want (1, 0)", headHits.Load(), blobHits.Load())
	}

	// First GET follows the upstream 302 to fetch and cache the blob; second GET serves from disk cache.
	for attempt := 1; attempt <= 2; attempt++ {
		resp, body := doReq(t, client, portal.URL, http.MethodGet, hubHost, resolvePath, "")
		if resp.StatusCode != http.StatusOK || body != payload ||
			resp.Header.Get("X-Repo-Commit") != commit || resp.Header.Get("ETag") != etag {
			t.Fatalf("GET #%d = (%d, %q, headers=%v)", attempt, resp.StatusCode, body, resp.Header)
		}
	}
	if headHits.Load() != 1 || blobHits.Load() != 1 {
		t.Fatalf("after two GETs: headHits=%d blobHits=%d, want (1, 1)", headHits.Load(), blobHits.Load())
	}

	// Range request is served from the disk cache as 206 Partial Content.
	resp, body = doReq(t, client, portal.URL, http.MethodGet, hubHost, resolvePath, "bytes=5-15")
	wantRange := fmt.Sprintf("bytes 5-15/%d", len(payload))
	if resp.StatusCode != http.StatusPartialContent || body != payload[5:16] || resp.Header.Get("Content-Range") != wantRange {
		t.Fatalf("Range GET = (%d, %q, Content-Range=%q), want (206, %q, %q)",
			resp.StatusCode, body, resp.Header.Get("Content-Range"), payload[5:16], wantRange)
	}
	if headHits.Load() != 1 || blobHits.Load() != 1 {
		t.Fatalf("after Range GET: headHits=%d blobHits=%d, want (1, 1)", headHits.Load(), blobHits.Load())
	}
}

func TestFailClosedWhenAllowedHostsEmpty(t *testing.T) {
	portal, client := startPortal(t, "")
	if resp, body := doReq(t, client, portal.URL, http.MethodGet, "", "/healthz", ""); resp.StatusCode != http.StatusOK || body != "ok\n" {
		t.Fatalf("GET /healthz = (%d, %q), want (200, %q)", resp.StatusCode, body, "ok\n")
	}
	if resp, _ := doReq(t, client, portal.URL, http.MethodGet, "huggingface.co", "/org/model/resolve/main/config.json", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET with empty allowlist = %d, want 403", resp.StatusCode)
	}
}
