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
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
)

const (
	testCommit1 = "0123456789abcdef0123456789abcdef01234567"
	testCommit2 = "fedcba9876543210fedcba9876543210fedcba98"
	testCommit3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newTestHandler(t *testing.T, rt roundTripFunc, refTTL time.Duration, maxBytes ...int64) *Handler {
	t.Helper()
	var dcCfg diskcache.Config
	dcCfg.InitDefaults()
	dcCfg.Dir = t.TempDir()
	if len(maxBytes) > 0 {
		dcCfg.MaxBytes = maxBytes[0]
	}
	dc, _ := diskcache.New(dcCfg)
	allow, _ := pullthrough.ParseAllowlist([]string{"huggingface.co", "hf.co"})
	var cfg Config
	cfg.InitDefaults()
	cfg.AllowedHosts, cfg.Store, cfg.RefTTL = allow, pullthrough.DiskStore(dc), refTTL
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	h.client.Transport = rt
	return h
}

func doReq(h http.Handler, method, target string, hdrs map[string]string) *httptest.ResponseRecorder {
	if strings.HasPrefix(target, "/") {
		target = "https://huggingface.co" + target
	}
	req := httptest.NewRequest(method, target, nil)
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func makeResp(code int, cl int64, hdrs map[string]string) *http.Response {
	h := make(http.Header, len(hdrs))
	for k, v := range hdrs {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: code, ContentLength: cl, Header: h, Body: http.NoBody}
}

func makeBodyResp(code int, body string, hdrs map[string]string) *http.Response {
	resp := makeResp(code, int64(len(body)), hdrs)
	resp.Body = io.NopCloser(strings.NewReader(body))
	return resp
}

func TestResolveRoutingAndGating(t *testing.T) {
	for _, tc := range []struct{ path, repo, rev, file string }{
		{"/gpt2/resolve/main/config.json", "gpt2", "main", "config.json"},
		{"/org/model/resolve/main/a/model.bin", "org/model", "main", "a/model.bin"},
		{"/datasets/org/ds/resolve/refs%2Fpr%2F1/data.parquet", "datasets/org/ds", "refs%2Fpr%2F1", "data.parquet"},
		{"/spaces/org/app/resolve/" + testCommit1 + "/app.py", "spaces/org/app", testCommit1, "app.py"},
	} {
		if repo, rev, file, ok := parseResolve(tc.path); !ok || repo != tc.repo || rev != tc.rev || file != tc.file {
			t.Errorf("parseResolve(%q) = (%q,%q,%q,%v)", tc.path, repo, rev, file, ok)
		}
	}

	var hits atomic.Int32
	h := newTestHandler(t, func(_ *http.Request) (*http.Response, error) {
		hits.Add(1)
		return makeResp(http.StatusTeapot, 0, nil), nil
	}, 5*time.Minute)
	if code := doReq(h, http.MethodPost, "/gpt2/resolve/main/config.json", nil).Code; code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", code)
	}
	if code := doReq(h, http.MethodHead, "https://evil.example/gpt2/resolve/main/config.json", nil).Code; code != http.StatusForbidden {
		t.Fatalf("disallowed host = %d, want 403", code)
	}

	// Non-/resolve/, query-bearing, and non-canonical/traversal paths pass through without synthetic 301s.
	passthroughs := []string{
		"/api/models/gpt2", "/api/foo//bar", "/gpt2/resolve/main/config.json?download=true",
		"/org/repo/resolve/main/..%2Fsecret", "/org/repo/resolve/main/dir/../secret",
		"/org/repo/resolve//file.txt", "/org/repo/resolve/refs%2F..%2F1/file.txt", "/datasets/resolve/main/file.txt",
	}
	for _, p := range passthroughs {
		if rec := doReq(h, http.MethodHead, p, nil); rec.Code != http.StatusTeapot {
			t.Errorf("HEAD %s = %d (loc=%q), want 418", p, rec.Code, rec.Header().Get("Location"))
		}
	}
	if int(hits.Load()) != len(passthroughs) {
		t.Fatalf("upstream hits = %d, want %d", hits.Load(), len(passthroughs))
	}
}

func TestHeadRefCachingAndSanitization(t *testing.T) {
	responses := map[string]*http.Response{
		"/org/repo/resolve/refs%2Fpr%2F1/model.bin": makeResp(http.StatusFound, 0, map[string]string{
			"Location": "https://cdn-lfs.hf.co/ephemeral?sig=1", "X-Repo-Commit": strings.ToUpper(testCommit1),
			"X-Linked-ETag": `"sha256-lfs"`, "ETag": `"pointer-sha1"`, "X-Linked-Size": "1048576",
			"Set-Cookie": "s=1", "X-Xet-Hash": "deadbeef", "Link": `<https://huggingface.co/xet>; rel="xet-auth"`,
		}),
		"/org/repo/resolve/main/no-linked-etag.bin": makeResp(http.StatusFound, 0, map[string]string{
			"Location": "https://cdn-lfs.hf.co/ephemeral?sig=2", "X-Repo-Commit": testCommit1, "ETag": `"pointer-sha1"`, "X-Linked-Size": "2048",
		}),
		"/gpt2/resolve/main/config.json": makeResp(http.StatusOK, 42, map[string]string{"X-Repo-Commit": testCommit1, "ETag": `"cfg"`, "Content-Type": "application/json"}),
		"/gpt2/resolve/main/weak.txt":    makeResp(http.StatusOK, 10, map[string]string{"X-Repo-Commit": testCommit1, "ETag": `W/"weak"`}),
	}
	var hits atomic.Int32
	h := newTestHandler(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "huggingface.co" {
			t.Errorf("HEAD followed redirect to %s", r.URL)
		}
		hits.Add(1)
		return responses[r.URL.EscapedPath()], nil
	}, 5*time.Minute)

	for range 2 {
		rec := doReq(h, http.MethodHead, "/org/repo/resolve/refs%2Fpr%2F1/model.bin", nil)
		if rec.Code != http.StatusOK || rec.Header().Get("X-Repo-Commit") != testCommit1 || rec.Header().Get("ETag") != `"sha256-lfs"` ||
			rec.Header().Get("Content-Length") != "1048576" || rec.Header().Get("Accept-Ranges") != "bytes" || rec.Header().Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("LFS HEAD: code=%d hdr=%v", rec.Code, rec.Header())
		}
		for _, stripped := range []string{"Location", "Set-Cookie", "X-Xet-Hash", "Link"} {
			if v := rec.Header().Get(stripped); v != "" {
				t.Fatalf("header %s leaked: %q", stripped, v)
			}
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("LFS upstream hits = %d, want 1", hits.Load())
	}
	// 302 without X-Linked-ETag must not fall back to redirect ETag; 200 preserves Content-Type; weak ETag omitted.
	for _, tc := range []struct{ path, ct, etag, cl string }{
		{"/org/repo/resolve/main/no-linked-etag.bin", "application/octet-stream", "", "2048"},
		{"/gpt2/resolve/main/config.json", "application/json", `"cfg"`, "42"},
		{"/gpt2/resolve/main/weak.txt", "application/octet-stream", "", "10"},
	} {
		rec := doReq(h, http.MethodHead, tc.path, nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != tc.ct || rec.Header().Get("ETag") != tc.etag || rec.Header().Get("Content-Length") != tc.cl {
			t.Errorf("%s: code=%d hdr=%v", tc.path, rec.Code, rec.Header())
		}
	}
}

func TestCommitValidationRefTTLAndPassthrough(t *testing.T) {
	now, commit := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC), testCommit1
	bypass := map[string]*http.Response{
		"/org/repo/resolve/main/no-commit.bin":  makeResp(http.StatusFound, 0, map[string]string{"Location": "https://cdn.example/x", "X-Linked-ETag": `"e"`, "X-Linked-Size": "10"}),
		"/org/repo/resolve/main/bad-commit.bin": makeResp(http.StatusOK, 10, map[string]string{"X-Repo-Commit": "../bad", "ETag": `"e"`}),
		"/org/repo/resolve/main/no-store.bin":   makeResp(http.StatusOK, 10, map[string]string{"X-Repo-Commit": testCommit1, "Cache-Control": "no-store"}),
	}
	var hits atomic.Int32
	rt := func(r *http.Request) (*http.Response, error) {
		hits.Add(1)
		if resp, ok := bypass[r.URL.Path]; ok {
			return resp, nil
		}
		return makeResp(http.StatusFound, 0, map[string]string{
			"Location": "https://cdn.example/signed", "X-Repo-Commit": commit, "X-Linked-Size": "100",
			"X-Seen-Auth": r.Header.Get("Authorization"), "X-Seen-Cookie": r.Header.Get("Cookie"),
		}), nil
	}

	h := newTestHandler(t, rt, 2*time.Minute)
	h.now = func() time.Time { return now }
	for p, want := range bypass {
		for _, method := range []string{http.MethodHead, http.MethodGet} {
			before := hits.Load()
			rec := doReq(h, method, p, nil)
			doReq(h, method, p, nil)
			if rec.Code != want.StatusCode || hits.Load()-before < 2 {
				t.Errorf("%s %s: code=%d want=%d hits=%d", method, p, rec.Code, want.StatusCode, hits.Load()-before)
			}
		}
	}

	// Mutable ref expires after RefTTL while 40-hex commit SHA stays cached.
	hits.Store(0)
	mutPath, shaPath := "/org/repo/resolve/main/f.bin", "/org/repo/resolve/"+testCommit1+"/f.bin"
	doReq(h, http.MethodHead, mutPath, nil)
	doReq(h, http.MethodHead, shaPath, nil)
	now = now.Add(time.Minute)
	doReq(h, http.MethodHead, mutPath, nil)
	commit = testCommit2
	now = now.Add(24 * time.Hour)
	if rec := doReq(h, http.MethodHead, mutPath, nil); hits.Load() != 3 || rec.Header().Get("X-Repo-Commit") != testCommit2 {
		t.Fatalf("after TTL: hits=%d commit=%q", hits.Load(), rec.Header().Get("X-Repo-Commit"))
	}
	if rec := doReq(h, http.MethodHead, shaPath, nil); hits.Load() != 3 || rec.Header().Get("X-Repo-Commit") != testCommit1 {
		t.Fatalf("immutable SHA expired: hits=%d commit=%q", hits.Load(), rec.Header().Get("X-Repo-Commit"))
	}

	// Auth headers on HEAD and GET pass through directly preserving redirects and Hub headers.
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		if rec := doReq(h, method, mutPath, map[string]string{"Authorization": "Bearer tok"}); rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://cdn.example/signed" || rec.Header().Get("X-Seen-Auth") != "Bearer tok" {
			t.Fatalf("auth %s: code=%d hdr=%v", method, rec.Code, rec.Header())
		}
		if rec := doReq(h, method, mutPath, map[string]string{"Cookie": "k=v"}); rec.Code != http.StatusFound || rec.Header().Get("X-Seen-Cookie") != "k=v" {
			t.Fatalf("cookie %s: code=%d hdr=%v", method, rec.Code, rec.Header())
		}
	}

	// RefTTL == 0 revalidates mutable refs, caches SHAs, and coalesces concurrent misses.
	hits.Store(0)
	h0 := newTestHandler(t, rt, 0)
	for _, p := range []string{mutPath, mutPath, shaPath, shaPath} {
		doReq(h0, http.MethodHead, p, nil)
	}
	if hits.Load() != 3 {
		t.Fatalf("RefTTL=0 hits = %d, want 3", hits.Load())
	}
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		var sfHits atomic.Int32
		h0.client.Transport = roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			if sfHits.Add(1) == 1 {
				close(started)
				<-release
			}
			return makeResp(http.StatusOK, 512, map[string]string{"X-Repo-Commit": testCommit1}), nil
		})
		var wg sync.WaitGroup
		run := func() {
			defer wg.Done()
			if rec := doReq(h0, http.MethodHead, "/org/repo/resolve/main/sf.bin", nil); rec.Code != http.StatusOK || rec.Header().Get("X-Repo-Commit") != testCommit1 {
				t.Errorf("singleflight caller: code=%d commit=%q", rec.Code, rec.Header().Get("X-Repo-Commit"))
			}
		}
		wg.Add(1)
		go run()
		<-started
		for range 4 {
			wg.Add(1)
			go run()
		}
		synctest.Wait()
		close(release)
		wg.Wait()
		if sfHits.Load() != 1 {
			t.Fatalf("singleflight hits = %d, want 1", sfHits.Load())
		}
	})
}

func TestGetBlobCachingRangeAndPassthrough(t *testing.T) {
	const lfsBody, sharedBody, weakBody = "0123456789abcdef-lfs", `{"shared":true}`, "weak-blob"
	bigBody := strings.Repeat("X", 4096)
	var headHits, hubGets, cdnGets atomic.Int32
	h := newTestHandler(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "cdn-lfs.hf.co" {
			cdnGets.Add(1)
			switch r.URL.Path {
			case "/big":
				return makeBodyResp(http.StatusOK, bigBody, map[string]string{"Content-Type": "application/octet-stream"}), nil
			case "/ns":
				return makeBodyResp(http.StatusOK, "ephemeral", map[string]string{"Cache-Control": "no-store"}), nil
			}
			return makeBodyResp(http.StatusOK, lfsBody, map[string]string{
				"Content-Type": "binary/octet-stream", "ETag": `"cdn-etag"`, "Set-Cookie": "cdn=1", "X-Xet-Hash": "cdn-xet",
			}), nil
		}
		if r.Method == http.MethodHead {
			headHits.Add(1)
		} else {
			hubGets.Add(1)
		}
		switch r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:] {
		case "model.bin":
			return makeResp(http.StatusFound, 0, map[string]string{
				"Location": "https://cdn-lfs.hf.co/signed?sig=1", "X-Repo-Commit": testCommit1,
				"X-Linked-ETag": `"sha256-lfs"`, "X-Linked-Size": strconv.Itoa(len(lfsBody)),
				"Set-Cookie": "hub=1", "X-Xet-Hash": "deadbeef", "Link": `<https://huggingface.co/xet>; rel="xet-auth"`,
			}), nil
		case "a.json":
			return makeBodyResp(http.StatusOK, sharedBody, map[string]string{"X-Repo-Commit": testCommit1, "ETag": `"shared"`, "Content-Type": "application/json"}), nil
		case "b.txt":
			return makeBodyResp(http.StatusOK, sharedBody, map[string]string{"X-Repo-Commit": testCommit1, "ETag": `"shared"`, "Content-Type": "text/plain"}), nil
		case "weak.bin":
			return makeBodyResp(http.StatusOK, weakBody, map[string]string{"X-Repo-Commit": testCommit1, "ETag": `W/"weak"`}), nil
		case "big.bin":
			return makeResp(http.StatusFound, 0, map[string]string{"Location": "https://cdn-lfs.hf.co/big", "X-Repo-Commit": testCommit1, "X-Linked-ETag": `"big"`, "X-Linked-Size": strconv.Itoa(len(bigBody))}), nil
		case "ns.txt":
			return makeResp(http.StatusFound, 0, map[string]string{"Location": "https://cdn-lfs.hf.co/ns", "X-Repo-Commit": testCommit1, "X-Linked-ETag": `"ns"`, "X-Linked-Size": "9"}), nil
		}
		return makeResp(http.StatusNotFound, 0, nil), nil
	}, 5*time.Minute, 1024)

	// LFS redirect caches blob bytes, sanitizes headers, and serves 200 hits and 206 Range without upstream traffic.
	for range 2 {
		rec := doReq(h, http.MethodGet, "/org/repo/resolve/main/model.bin", nil)
		if rec.Code != http.StatusOK || rec.Body.String() != lfsBody || rec.Header().Get("X-Repo-Commit") != testCommit1 ||
			rec.Header().Get("ETag") != `"sha256-lfs"` || rec.Header().Get("Content-Length") != strconv.Itoa(len(lfsBody)) ||
			rec.Header().Get("Accept-Ranges") != "bytes" || rec.Header().Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("LFS GET: code=%d body=%q hdr=%v", rec.Code, rec.Body.String(), rec.Header())
		}
		for _, stripped := range []string{"Location", "Set-Cookie", "X-Xet-Hash", "Link"} {
			if v := rec.Header().Get(stripped); v != "" {
				t.Fatalf("GET leaked %s=%q", stripped, v)
			}
		}
	}
	if rec := doReq(h, http.MethodGet, "/org/repo/resolve/main/model.bin", map[string]string{"Range": "bytes=4-9"}); rec.Code != http.StatusPartialContent ||
		rec.Body.String() != "456789" || rec.Header().Get("Content-Range") != "bytes 4-9/20" || rec.Header().Get("X-Repo-Commit") != testCommit1 {
		t.Fatalf("Range GET: code=%d body=%q hdr=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	if headHits.Load() != 1 || hubGets.Load() != 1 || cdnGets.Load() != 1 {
		t.Fatalf("LFS hits head=%d hubGet=%d cdnGet=%d, want 1/1/1", headHits.Load(), hubGets.Load(), cdnGets.Load())
	}

	// Strong ETag deduplicates across paths preserving per-file Content-Type; weak ETag falls back to commit+path.
	if rec := doReq(h, http.MethodGet, "/org/repo/resolve/main/a.json", nil); rec.Code != http.StatusOK || rec.Body.String() != sharedBody || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("a.json: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	getsAfterA := hubGets.Load()
	if rec := doReq(h, http.MethodGet, "/org/repo/resolve/main/b.txt", nil); rec.Code != http.StatusOK || rec.Body.String() != sharedBody || rec.Header().Get("Content-Type") != "text/plain" || hubGets.Load() != getsAfterA {
		t.Fatalf("b.txt dedup: code=%d ct=%q hits=%d", rec.Code, rec.Header().Get("Content-Type"), hubGets.Load())
	}
	doReq(h, http.MethodGet, "/org/repo/resolve/main/weak.bin", nil)
	getsAfterWeak := hubGets.Load()
	if rec := doReq(h, http.MethodGet, "/org/repo/resolve/"+testCommit1+"/weak.bin", nil); rec.Code != http.StatusOK || rec.Body.String() != weakBody || hubGets.Load() != getsAfterWeak {
		t.Fatalf("weak.bin sha: code=%d body=%q hits=%d", rec.Code, rec.Body.String(), hubGets.Load())
	}

	// Oversized (ErrTooLarge) and non-cacheable (no-store) blobs stream directly in a single upstream GET.
	hubBefore, cdnBefore := hubGets.Load(), cdnGets.Load()
	if rec := doReq(h, http.MethodGet, "/org/repo/resolve/main/big.bin", nil); rec.Code != http.StatusOK || rec.Body.String() != bigBody ||
		hubGets.Load()-hubBefore != 1 || cdnGets.Load()-cdnBefore != 1 {
		t.Fatalf("oversized GET: code=%d len=%d hub=%d cdn=%d", rec.Code, rec.Body.Len(), hubGets.Load()-hubBefore, cdnGets.Load()-cdnBefore)
	}
	for range 2 {
		if rec := doReq(h, http.MethodGet, "/org/repo/resolve/main/ns.txt", nil); rec.Code != http.StatusOK || rec.Body.String() != "ephemeral" {
			t.Fatalf("no-store GET: code=%d body=%q", rec.Code, rec.Body.String())
		}
	}
	if hubGets.Load()-hubBefore != 3 || cdnGets.Load()-cdnBefore != 3 {
		t.Fatalf("after no-store GETs: hub=%d cdn=%d, want 3/3", hubGets.Load()-hubBefore, cdnGets.Load()-cdnBefore)
	}
}

func TestGetCommitPinnedAndRevalidation(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	commit, etag, poisoned := testCommit1, `"same-etag"`, false
	var headHits, getHits atomic.Int32
	h := newTestHandler(t, func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodHead {
			headHits.Add(1)
			return makeResp(http.StatusOK, 7, map[string]string{"X-Repo-Commit": commit, "ETag": etag}), nil
		}
		getHits.Add(1)
		switch r.URL.Path {
		case "/org/repo/resolve/main/model.bin":
			if poisoned {
				return makeBodyResp(http.StatusOK, "POISON!", nil), nil
			}
		case "/org/repo/resolve/" + testCommit1 + "/model.bin":
			return makeBodyResp(http.StatusOK, "v1-body", nil), nil
		case "/org/repo/resolve/" + testCommit3 + "/model.bin":
			return makeBodyResp(http.StatusOK, "v3-body", nil), nil
		}
		return makeResp(http.StatusNotFound, 0, nil), nil
	}, 2*time.Minute)
	h.now = func() time.Time { return now }

	// Warm ref for main -> testCommit1, then poison /resolve/main/ to verify GET fetches via commit-pinned URL.
	doReq(h, http.MethodHead, "/org/repo/resolve/main/model.bin", nil)
	poisoned = true
	if rec := doReq(h, http.MethodGet, "/org/repo/resolve/main/model.bin", nil); rec.Code != http.StatusOK || rec.Body.String() != "v1-body" || rec.Header().Get("X-Repo-Commit") != testCommit1 {
		t.Fatalf("pinned GET: code=%d body=%q commit=%q", rec.Code, rec.Body.String(), rec.Header().Get("X-Repo-Commit"))
	}

	// After RefTTL expires, unchanged ETag revalidates HEAD without re-downloading blob; changed ETag fetches new blob.
	commit, now = testCommit2, now.Add(5*time.Minute)
	if rec := doReq(h, http.MethodGet, "/org/repo/resolve/main/model.bin", nil); rec.Code != http.StatusOK || rec.Body.String() != "v1-body" || rec.Header().Get("X-Repo-Commit") != testCommit2 || headHits.Load() != 2 || getHits.Load() != 1 {
		t.Fatalf("revalidated GET: code=%d body=%q commit=%q head=%d get=%d", rec.Code, rec.Body.String(), rec.Header().Get("X-Repo-Commit"), headHits.Load(), getHits.Load())
	}
	commit, etag, now = testCommit3, `"new-etag"`, now.Add(5*time.Minute)
	if rec := doReq(h, http.MethodGet, "/org/repo/resolve/main/model.bin", nil); rec.Code != http.StatusOK || rec.Body.String() != "v3-body" || rec.Header().Get("X-Repo-Commit") != testCommit3 || getHits.Load() != 2 {
		t.Fatalf("updated ETag GET: code=%d body=%q commit=%q get=%d", rec.Code, rec.Body.String(), rec.Header().Get("X-Repo-Commit"), getHits.Load())
	}
}
