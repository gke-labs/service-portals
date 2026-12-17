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

package pullthrough

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type spyStore struct {
	Store
	openCalls  atomic.Int32
	statCalls  atomic.Int32
	writeCalls atomic.Int32
	openCh     chan struct{}
}

func (s *spyStore) Open(ctx context.Context, key string, metaOut any) (*Entry, error) {
	s.openCalls.Add(1)
	if s.openCh != nil {
		s.openCh <- struct{}{}
	}
	return s.Store.Open(ctx, key, metaOut)
}

func waitFlightDone[T any](t *testing.T, sf *Singleflight[T], key string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sf.mu.Lock()
		_, active := sf.inflight[key]
		sf.mu.Unlock()
		if !active {
			return
		}
		runtime.Gosched()
	}
	t.Fatalf("timed out waiting for flight %q to finish", key)
}

func (s *spyStore) Stat(ctx context.Context, key string, metaOut any) (Entry, error) {
	s.statCalls.Add(1)
	return s.Store.Stat(ctx, key, metaOut)
}

func (s *spyStore) Write(ctx context.Context, key string, meta any, body io.Reader, expectedBodySize int64, modTime time.Time) error {
	s.writeCalls.Add(1)
	return s.Store.Write(ctx, key, meta, body, expectedBodySize, modTime)
}

func TestCacheable(t *testing.T) {
	tests := []struct {
		name   string
		resp   *http.Response
		expect bool
	}{
		{name: "nil response", resp: nil, expect: false},
		{name: "200 OK default", resp: &http.Response{StatusCode: http.StatusOK}, expect: true},
		{name: "200 public max-age", resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {"public, max-age=3600"}}}, expect: true},
		{name: "200 no-cache allowed", resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {"no-cache"}}}, expect: true},
		{name: "200 Vary Accept-Encoding", resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Vary": {"Accept-Encoding"}}}, expect: true},
		{name: "200 Cache-Control no-store", resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {"public, NO-STORE"}}}, expect: false},
		{name: "200 Cache-Control private", resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {"private"}}}, expect: false},
		{name: "200 Cache-Control private field", resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {`private="Set-Cookie"`}}}, expect: false},
		{name: "200 Cache-Control multi-line no-store", resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {"max-age=60", "no-store"}}}, expect: false},
		{name: "200 Vary star", resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Vary": {"*"}}}, expect: false},
		{name: "200 Vary list with star", resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Vary": {"Accept-Encoding, *"}}}, expect: false},
		{name: "404 Not Found", resp: &http.Response{StatusCode: http.StatusNotFound}, expect: false},
		{name: "206 Partial Content", resp: &http.Response{StatusCode: http.StatusPartialContent}, expect: false},
		{name: "302 Found", resp: &http.Response{StatusCode: http.StatusFound}, expect: false},
		{name: "500 Internal Server Error", resp: &http.Response{StatusCode: http.StatusInternalServerError}, expect: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Cacheable(tc.resp); got != tc.expect {
				t.Fatalf("Cacheable() = %v, want %v", got, tc.expect)
			}
		})
	}
}

func TestServeEntry(t *testing.T) {
	body := "0123456789abcdef"
	cacheWriteTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("GET omits Last-Modified when upstream omitted it", func(t *testing.T) {
		meta := Meta{Headers: http.Header{
			"Content-Type": {"application/octet-stream"},
			"ETag":         {`"etag-1"`},
			"X-Custom":     {"val"},
		}}
		e := Entry{
			Body: struct {
				*strings.Reader
				io.Closer
			}{strings.NewReader(body), io.NopCloser(nil)},
			Size:    int64(len(body)),
			ModTime: cacheWriteTime,
		}

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/blob", nil)
		// Even with If-Modified-Since newer than cacheWriteTime, omitting Last-Modified must serve 200.
		req.Header.Set("If-Modified-Since", cacheWriteTime.Add(time.Hour).Format(http.TimeFormat))
		ServeEntry(rec, req, meta, e)

		if rec.Code != http.StatusOK || rec.Body.String() != body {
			t.Fatalf("GET: code=%d body=%q", rec.Code, rec.Body.String())
		}
		if lm := rec.Header().Get("Last-Modified"); lm != "" {
			t.Fatalf("Last-Modified = %q, want empty (must not fabricate from Entry.ModTime)", lm)
		}
		if rec.Header().Get("Content-Type") != "application/octet-stream" ||
			rec.Header().Get("ETag") != `"etag-1"` ||
			rec.Header().Get("X-Custom") != "val" ||
			rec.Header().Get("Accept-Ranges") != "bytes" {
			t.Fatalf("unexpected headers: %v", rec.Header())
		}
	})

	t.Run("GET Range and conditional requests", func(t *testing.T) {
		upstreamMod := time.Date(2025, 10, 21, 7, 28, 0, 0, time.UTC)
		meta := Meta{Headers: http.Header{
			"Content-Type":  {"text/plain"},
			"ETag":          {`"v1"`},
			"Last-Modified": {upstreamMod.Format(http.TimeFormat)},
		}}
		makeEntry := func() Entry {
			return Entry{
				Body: struct {
					*strings.Reader
					io.Closer
				}{strings.NewReader(body), io.NopCloser(nil)},
				Size:    int64(len(body)),
				ModTime: cacheWriteTime,
			}
		}

		// Range request returns 206 Partial Content.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/blob", nil)
		req.Header.Set("Range", "bytes=4-9")
		ServeEntry(rec, req, meta, makeEntry())
		if rec.Code != http.StatusPartialContent || rec.Body.String() != "456789" || rec.Header().Get("Content-Range") != "bytes 4-9/16" {
			t.Fatalf("Range: code=%d body=%q cr=%q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Range"))
		}

		// If-None-Match returns 304 Not Modified.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "http://example.com/blob", nil)
		req.Header.Set("If-None-Match", `"v1"`)
		ServeEntry(rec, req, meta, makeEntry())
		if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Fatalf("If-None-Match: code=%d body=%q", rec.Code, rec.Body.String())
		}

		// If-Modified-Since against upstream Last-Modified returns 304 Not Modified.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "http://example.com/blob", nil)
		req.Header.Set("If-Modified-Since", upstreamMod.Format(http.TimeFormat))
		ServeEntry(rec, req, meta, makeEntry())
		if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Fatalf("If-Modified-Since: code=%d body=%q", rec.Code, rec.Body.String())
		}

		// If-Range mismatch falls back to full 200 OK.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "http://example.com/blob", nil)
		req.Header.Set("Range", "bytes=0-3")
		req.Header.Set("If-Range", `"other"`)
		ServeEntry(rec, req, meta, makeEntry())
		if rec.Code != http.StatusOK || rec.Body.String() != body {
			t.Fatalf("If-Range mismatch: code=%d body=%q", rec.Code, rec.Body.String())
		}
	})

	t.Run("HEAD with nil Body suppresses Content-Type sniffing over HTTP", func(t *testing.T) {
		meta := Meta{Headers: http.Header{"ETag": {`"no-ct"`}}}
		entry := Entry{Size: 1234, ModTime: cacheWriteTime}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ServeEntry(w, r, meta, entry)
		}))
		defer srv.Close()

		req, err := http.NewRequestWithContext(t.Context(), http.MethodHead, srv.URL+"/obj", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK || resp.ContentLength != 1234 {
			t.Fatalf("HEAD: status=%d cl=%d", resp.StatusCode, resp.ContentLength)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			t.Fatalf("Content-Type = %q, want empty (must not sniff on HEAD)", ct)
		}
		if lm := resp.Header.Get("Last-Modified"); lm != "" {
			t.Fatalf("Last-Modified = %q, want empty", lm)
		}
		if resp.Header.Get("ETag") != `"no-ct"` || resp.Header.Get("Accept-Ranges") != "bytes" {
			t.Fatalf("unexpected headers: %v", resp.Header)
		}
	})

	t.Run("drops unparseable Last-Modified header", func(t *testing.T) {
		meta := Meta{Headers: http.Header{
			"Content-Type":  {"text/plain"},
			"Last-Modified": {"not-a-valid-http-date"},
		}}
		e := Entry{
			Body: struct {
				*strings.Reader
				io.Closer
			}{strings.NewReader(body), io.NopCloser(nil)},
			Size:    int64(len(body)),
			ModTime: cacheWriteTime,
		}
		rec := httptest.NewRecorder()
		ServeEntry(rec, httptest.NewRequest(http.MethodGet, "http://example.com/badlm", nil), meta, e)
		if rec.Code != http.StatusOK || rec.Body.String() != body {
			t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
		}
		if lm := rec.Header().Get("Last-Modified"); lm != "" {
			t.Fatalf("Last-Modified = %q, want empty", lm)
		}
	})
}

func TestFetcherCacheHitAndHeadWithoutOpen(t *testing.T) {
	spy := &spyStore{Store: newTestStore(t, 1<<20)}
	body := "hello-cached-world"
	meta := Meta{Headers: http.Header{
		"Content-Type": {"application/octet-stream"},
		"ETag":         {`"cached-etag"`},
	}}
	if err := spy.Write(t.Context(), "k1", meta, strings.NewReader(body), int64(len(body)), time.Now()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Also write an entry without Content-Type to verify HEAD never sniffs or opens.
	if err := spy.Write(t.Context(), "k-noct", Meta{Headers: http.Header{"ETag": {`"e2"`}}}, strings.NewReader(body), int64(len(body)), time.Now()); err != nil {
		t.Fatalf("Write k-noct: %v", err)
	}

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	f := &Fetcher{Store: spy, Client: newTestClient(t)}

	// HEAD hit must use Stat only, never Open.
	for _, tc := range []struct {
		key    string
		wantCT string
		rangeH string
		wantSC int
		wantCL string
	}{
		{key: "k1", wantCT: "application/octet-stream", wantSC: http.StatusOK, wantCL: fmt.Sprint(len(body))},
		{key: "k1", wantCT: "application/octet-stream", rangeH: "bytes=0-4", wantSC: http.StatusPartialContent, wantCL: "5"},
		{key: "k-noct", wantCT: "", wantSC: http.StatusOK, wantCL: fmt.Sprint(len(body))},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodHead, "http://example.com/"+tc.key, nil)
		if tc.rangeH != "" {
			req.Header.Set("Range", tc.rangeH)
		}
		f.Serve(rec, req, tc.key, upstream.URL+"/"+tc.key)
		if rec.Code != tc.wantSC || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != tc.wantCL || rec.Header().Get("Content-Type") != tc.wantCT {
			t.Fatalf("HEAD %s: code=%d body=%q cl=%q ct=%q", tc.key, rec.Code, rec.Body.String(), rec.Header().Get("Content-Length"), rec.Header().Get("Content-Type"))
		}
		if rec.Header().Get("Last-Modified") != "" {
			t.Fatalf("HEAD %s fabricated Last-Modified=%q", tc.key, rec.Header().Get("Last-Modified"))
		}
	}
	if spy.openCalls.Load() != 0 || spy.statCalls.Load() != 3 || upstreamHits.Load() != 0 {
		t.Fatalf("HEAD stats: open=%d stat=%d upstream=%d, want 0/3/0", spy.openCalls.Load(), spy.statCalls.Load(), upstreamHits.Load())
	}

	// GET hit and Range hit use Open and never hit upstream.
	rec := httptest.NewRecorder()
	f.Serve(rec, httptest.NewRequest(http.MethodGet, "http://example.com/k1", nil), "k1", upstream.URL+"/k1")
	if rec.Code != http.StatusOK || rec.Body.String() != body {
		t.Fatalf("GET hit: code=%d body=%q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/k1", nil)
	req.Header.Set("Range", "bytes=6-11")
	f.Serve(rec, req, "k1", upstream.URL+"/k1")
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "cached" || rec.Header().Get("Content-Range") != fmt.Sprintf("bytes 6-11/%d", len(body)) {
		t.Fatalf("GET Range hit: code=%d body=%q cr=%q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Range"))
	}
	if spy.openCalls.Load() != 2 || upstreamHits.Load() != 0 {
		t.Fatalf("after GET hits: open=%d upstream=%d, want 2/0", spy.openCalls.Load(), upstreamHits.Load())
	}

	// HEAD miss proxies directly via HEAD without filling the cache.
	rec = httptest.NewRecorder()
	f.Serve(rec, httptest.NewRequest(http.MethodHead, "http://example.com/miss", nil), "miss", upstream.URL+"/miss")
	if rec.Code != http.StatusOK || upstreamHits.Load() != 1 || spy.writeCalls.Load() != 2 {
		t.Fatalf("HEAD miss: code=%d upstream=%d writes=%d", rec.Code, upstreamHits.Load(), spy.writeCalls.Load())
	}
}

func TestFetcherMissCoalescingAndLeaderCancel(t *testing.T) {
	t.Run("coalesces concurrent GET misses into single upstream GET", func(t *testing.T) {
		var upstreamHits atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		payload := "shared-payload-0123456789"

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Range") != "" || r.Header.Get("Authorization") != "" {
				t.Errorf("cache-fill leaked Range=%q or Authorization=%q", r.Header.Get("Range"), r.Header.Get("Authorization"))
			}
			if upstreamHits.Add(1) == 1 {
				close(started)
				<-release
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("ETag", `"shared"`)
			w.Header().Set("X-Strip-Me", "secret")
			_, _ = w.Write([]byte(payload))
		}))
		defer upstream.Close()

		spy := &spyStore{Store: newTestStore(t, 1<<20), openCh: make(chan struct{}, 20)}
		f := &Fetcher{
			Store:  spy,
			Client: newTestClient(t),
			PrepareMeta: func(m *Meta, _ *http.Response) {
				m.Headers.Del("X-Strip-Me")
				m.Headers.Set("X-Prepared", "yes")
			},
		}

		const n = 5
		var wg sync.WaitGroup
		recs := make([]*httptest.ResponseRecorder, n)
		for i := range n {
			recs[i] = httptest.NewRecorder()
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "http://example.com/item", nil)
				req.Header.Set("Authorization", "Bearer should-not-forward")
				if idx == 1 {
					req.Header.Set("Range", "bytes=0-5")
				}
				f.Serve(recs[idx], req, "item", upstream.URL+"/item")
			}(i)
		}

		<-started
		for range n {
			<-spy.openCh
		}
		close(release)
		wg.Wait()

		if upstreamHits.Load() != 1 {
			t.Fatalf("upstreamHits = %d, want 1", upstreamHits.Load())
		}
		for i, rec := range recs {
			if i == 1 {
				if rec.Code != http.StatusPartialContent || rec.Body.String() != "shared" {
					t.Fatalf("range client: code=%d body=%q", rec.Code, rec.Body.String())
				}
				continue
			}
			if rec.Code != http.StatusOK || rec.Body.String() != payload ||
				rec.Header().Get("X-Prepared") != "yes" || rec.Header().Get("X-Strip-Me") != "" ||
				rec.Header().Get("Last-Modified") != "" {
				t.Fatalf("client %d: code=%d body=%q headers=%v", i, rec.Code, rec.Body.String(), rec.Header())
			}
		}
	})

	t.Run("leader cancellation does not abort shared fill", func(t *testing.T) {
		var upstreamHits atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		leaderDone := make(chan struct{})

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			close(started)
			<-release
			_, _ = w.Write([]byte("survived-cancel"))
		}))
		defer upstream.Close()

		spy := &spyStore{Store: newTestStore(t, 1<<20), openCh: make(chan struct{}, 10)}
		f := &Fetcher{Store: spy, Client: newTestClient(t)}

		leaderCtx, cancelLeader := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(leaderDone)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "http://example.com/c", nil).WithContext(leaderCtx)
			f.Serve(rec, req, "c", upstream.URL+"/c")
		}()

		<-started
		<-spy.openCh
		followerRec := httptest.NewRecorder()
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "http://example.com/c", nil)
			f.Serve(followerRec, req, "c", upstream.URL+"/c")
		}()

		<-spy.openCh
		cancelLeader()
		<-leaderDone
		close(release)
		wg.Wait()

		if upstreamHits.Load() != 1 {
			t.Fatalf("upstreamHits = %d, want 1", upstreamHits.Load())
		}
		if followerRec.Code != http.StatusOK || followerRec.Body.String() != "survived-cancel" {
			t.Fatalf("follower: code=%d body=%q", followerRec.Code, followerRec.Body.String())
		}
	})
}

func TestFetcherSingleFetchPassthrough(t *testing.T) {
	oversizedBody := bytes.Repeat([]byte("Z"), 4096)

	tests := []struct {
		name     string
		status   int
		headers  http.Header
		body     []byte
		maxBytes int64
	}{
		{
			name:     "non-200 status",
			status:   http.StatusNotFound,
			headers:  http.Header{"X-Err": {"missing"}},
			body:     []byte("not found"),
			maxBytes: 1 << 20,
		},
		{
			name:     "Cache-Control no-store",
			status:   http.StatusOK,
			headers:  http.Header{"Cache-Control": {"no-store"}, "X-Tag": {"ns"}},
			body:     []byte("ephemeral"),
			maxBytes: 1 << 20,
		},
		{
			name:     "Cache-Control private",
			status:   http.StatusOK,
			headers:  http.Header{"Cache-Control": {"private, max-age=60"}},
			body:     []byte("private-data"),
			maxBytes: 1 << 20,
		},
		{
			name:     "Vary star",
			status:   http.StatusOK,
			headers:  http.Header{"Vary": {"*"}},
			body:     []byte("uncacheable-vary"),
			maxBytes: 1 << 20,
		},
		{
			name:     "oversized ErrTooLarge",
			status:   http.StatusOK,
			headers:  http.Header{"Content-Type": {"application/octet-stream"}, "X-Big": {"1"}},
			body:     oversizedBody,
			maxBytes: 1024,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamHits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamHits.Add(1)
				for k, vals := range tc.headers {
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(tc.body)))
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			defer upstream.Close()

			store := newTestStore(t, tc.maxBytes)
			f := &Fetcher{Store: store, Client: newTestClient(t)}

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "http://example.com/p", nil)
			f.Serve(rec, req, "p", upstream.URL+"/p")

			if upstreamHits.Load() != 1 {
				t.Fatalf("upstreamHits = %d, want 1 (single-fetch passthrough)", upstreamHits.Load())
			}
			if rec.Code != tc.status || !bytes.Equal(rec.Body.Bytes(), tc.body) {
				t.Fatalf("response: code=%d len=%d, want %d/%d", rec.Code, rec.Body.Len(), tc.status, len(tc.body))
			}
			for k, vals := range tc.headers {
				if got := rec.Header().Get(k); got != vals[0] {
					t.Fatalf("header %s = %q, want %q", k, got, vals[0])
				}
			}
			// Nothing should have been stored in the cache.
			if f.ServeCached(httptest.NewRecorder(), httptest.NewRequest(http.MethodHead, "http://example.com/p", nil), "p") {
				t.Fatal("entry was unexpectedly cached")
			}
		})
	}

	t.Run("chunked oversized response falls back cleanly", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Flush headers without Content-Length to force chunked transfer encoding.
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			_, _ = w.Write(oversizedBody)
		}))
		defer upstream.Close()

		f := &Fetcher{Store: newTestStore(t, 1024), Client: newTestClient(t)}
		rec := httptest.NewRecorder()
		f.Serve(rec, httptest.NewRequest(http.MethodGet, "http://example.com/chunked", nil), "chunked", upstream.URL+"/chunked")
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), oversizedBody) {
			t.Fatalf("chunked oversized: code=%d len=%d, want 200/%d", rec.Code, rec.Body.Len(), len(oversizedBody))
		}
	})

	t.Run("streamed direct handoff outlives singleflight context", func(t *testing.T) {
		var upstreamHits atomic.Int32
		headersFlushed := make(chan struct{})
		releaseTail := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("head-"))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			close(headersFlushed)
			<-releaseTail
			_, _ = w.Write([]byte("tail"))
		}))
		defer upstream.Close()

		f := &Fetcher{Store: newTestStore(t, 1<<20), Client: newTestClient(t)}
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.Serve(rec, httptest.NewRequest(http.MethodGet, "http://example.com/stream", nil), "stream", upstream.URL+"/stream")
		}()
		<-headersFlushed
		// Wait until Singleflight removes the flight (which runs after its defer cancel()).
		waitFlightDone(t, &f.flights, "stream")
		close(releaseTail)
		<-done

		if upstreamHits.Load() != 1 || rec.Code != http.StatusOK || rec.Body.String() != "head-tail" {
			t.Fatalf("streamed handoff: hits=%d code=%d body=%q", upstreamHits.Load(), rec.Code, rec.Body.String())
		}
	})

	t.Run("concurrent follower falls back cleanly on non-cacheable response", func(t *testing.T) {
		var upstreamHits atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := upstreamHits.Add(1)
			if n == 1 {
				close(started)
				<-release
			}
			w.Header().Set("Cache-Control", "no-store")
			_, _ = fmt.Fprintf(w, "resp-%d", n)
		}))
		defer upstream.Close()

		spy := &spyStore{Store: newTestStore(t, 1<<20), openCh: make(chan struct{}, 10)}
		f := &Fetcher{Store: spy, Client: newTestClient(t)}
		leaderRec, followerRec := httptest.NewRecorder(), httptest.NewRecorder()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.Serve(leaderRec, httptest.NewRequest(http.MethodGet, "http://example.com/nc", nil), "nc", upstream.URL+"/nc")
		}()
		<-started
		<-spy.openCh
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.Serve(followerRec, httptest.NewRequest(http.MethodGet, "http://example.com/nc", nil), "nc", upstream.URL+"/nc")
		}()
		<-spy.openCh
		close(release)
		wg.Wait()

		if upstreamHits.Load() != 2 {
			t.Fatalf("upstreamHits = %d, want 2 (1 leader passthrough + 1 follower fallback)", upstreamHits.Load())
		}
		if leaderRec.Code != http.StatusOK || leaderRec.Body.String() != "resp-1" {
			t.Fatalf("leader: code=%d body=%q", leaderRec.Code, leaderRec.Body.String())
		}
		if followerRec.Code != http.StatusOK || followerRec.Body.String() != "resp-2" {
			t.Fatalf("follower: code=%d body=%q", followerRec.Code, followerRec.Body.String())
		}
	})

	t.Run("timeout returns 502", func(t *testing.T) {
		release := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(release)
			upstream.Close()
		}()

		f := &Fetcher{Store: newTestStore(t, 1<<20), Client: newTestClient(t), Timeout: 30 * time.Millisecond}
		rec := httptest.NewRecorder()
		f.Serve(rec, httptest.NewRequest(http.MethodGet, "http://example.com/slow", nil), "slow", upstream.URL+"/slow")
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("code = %d, want 502", rec.Code)
		}
	})

	t.Run("upstream error returns 502", func(t *testing.T) {
		f := &Fetcher{Store: newTestStore(t, 1<<20), Client: newTestClient(t)}
		rec := httptest.NewRecorder()
		f.Serve(rec, httptest.NewRequest(http.MethodGet, "http://example.com/bad", nil), "bad", "http://127.0.0.1:1/unreachable")
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("code = %d, want 502", rec.Code)
		}
	})
}

func TestFetcherCacheHeader(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Service-Portal-Cache", "spoofed")
		w.Header().Set("X-Service-Portal-Extra", "untrusted")
		if r.URL.Path == "/nostore" {
			w.Header().Set("Cache-Control", "no-store")
		}
		_, _ = w.Write([]byte("payload"))
	}))
	defer upstream.Close()

	serve := func(t *testing.T, f *Fetcher, method, key, path, wantCache string) {
		t.Helper()
		rec := httptest.NewRecorder()
		f.Serve(rec, httptest.NewRequest(method, "http://example.com"+path, nil), key, upstream.URL+path)
		if rec.Code != http.StatusOK || rec.Header().Get(CacheHeader) != wantCache || rec.Header().Get("X-Service-Portal-Extra") != "" {
			t.Fatalf("%s %s: code=%d cache=%q extra=%q, want 200/%q/empty",
				method, path, rec.Code, rec.Header().Get(CacheHeader), rec.Header().Get("X-Service-Portal-Extra"), wantCache)
		}
	}

	t.Run("single-tier store outcomes and metadata sanitization", func(t *testing.T) {
		store := newTestStore(t, 1<<20)
		f := &Fetcher{Store: store, Client: newTestClient(t)}

		serve(t, f, http.MethodGet, "k1", "/obj", CacheMiss)
		serve(t, f, http.MethodGet, "k1", "/obj", cacheHit)
		serve(t, f, http.MethodHead, "k1", "/obj", cacheHit)
		serve(t, f, http.MethodHead, "k-head-miss", "/obj", CacheBypass)
		serve(t, f, http.MethodGet, "k-nostore", "/nostore", CacheBypass)
		serve(t, f, http.MethodPost, "k1", "/obj", CacheBypass)

		var stored Meta
		if _, err := store.Stat(t.Context(), "k1", &stored); err != nil {
			t.Fatalf("Stat stored meta: %v", err)
		}
		for k := range stored.Headers {
			if strings.HasPrefix(http.CanonicalHeaderKey(k), portalHeaderPrefix) {
				t.Fatalf("persisted portal header %q in cached Meta.Headers: %v", k, stored.Headers)
			}
		}
	})

	t.Run("tiered store distinguishes miss, hit-l1, and hit-l2", func(t *testing.T) {
		l2 := newMemRemoteStore()
		s1, err := NewTieredStore(newTestDiskCache(t, 1<<20), l2)
		if err != nil {
			t.Fatalf("NewTieredStore s1: %v", err)
		}
		f1 := &Fetcher{Store: s1, Client: newTestClient(t)}
		serve(t, f1, http.MethodGet, "k-tiered", "/obj", CacheMiss)
		serve(t, f1, http.MethodGet, "k-tiered", "/obj", cacheHitL1)
		serve(t, f1, http.MethodHead, "k-tiered", "/obj", cacheHitL1)

		// Cold L1 sharing L2 backfills on GET (hit-l2) and serves subsequent reads from L1 (hit-l1).
		s2, err := NewTieredStore(newTestDiskCache(t, 1<<20), l2)
		if err != nil {
			t.Fatalf("NewTieredStore s2: %v", err)
		}
		f2 := &Fetcher{Store: s2, Client: newTestClient(t)}
		serve(t, f2, http.MethodGet, "k-tiered", "/obj", cacheHitL2)
		serve(t, f2, http.MethodGet, "k-tiered", "/obj", cacheHitL1)

		// Cold L1 sharing L2 also reports hit-l2 on HEAD backfill.
		s3, err := NewTieredStore(newTestDiskCache(t, 1<<20), l2)
		if err != nil {
			t.Fatalf("NewTieredStore s3: %v", err)
		}
		f3 := &Fetcher{Store: s3, Client: newTestClient(t)}
		serve(t, f3, http.MethodHead, "k-tiered", "/obj", cacheHitL2)
		serve(t, f3, http.MethodHead, "k-tiered", "/obj", cacheHitL1)
	})
}
