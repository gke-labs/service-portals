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
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
)

func newTestClient(t *testing.T) *http.Client {
	t.Helper()
	var cfg ClientConfig
	cfg.InitDefaults()
	cfg.AllowPrivateIPs = true
	return NewClient(cfg)
}

func newTestStore(t *testing.T, maxBytes int64) Store {
	t.Helper()
	dc, err := diskcache.New(diskcache.Config{Dir: t.TempDir(), MaxBytes: maxBytes})
	if err != nil {
		t.Fatalf("diskcache.New: %v", err)
	}
	return DiskStore(dc)
}

func TestDiskStore(t *testing.T) {
	if DiskStore(nil) != nil {
		t.Fatal("DiskStore(nil) != nil")
	}
	store := newTestStore(t, 1024)
	ctx := t.Context()

	if _, err := store.Open(ctx, "missing", nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open missing err = %v, want os.ErrNotExist", err)
	}
	if _, err := store.Stat(ctx, "missing", nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Stat missing err = %v, want os.ErrNotExist", err)
	}

	type testMeta struct {
		ContentType string `json:"content_type"`
		Immutable   bool   `json:"immutable"`
	}
	mod := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	wantMeta := testMeta{ContentType: "text/plain", Immutable: true}
	body := "0123456789abcdef"
	if err := store.Write(ctx, "k1", wantMeta, strings.NewReader(body), int64(len(body)), mod); err != nil {
		t.Fatalf("Write: %v", err)
	}

	var statMeta testMeta
	info, err := store.Stat(ctx, "k1", &statMeta)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Body != nil || info.Size != int64(len(body)) || !info.ModTime.Equal(mod) || statMeta != wantMeta {
		t.Fatalf("Stat = %+v meta=%+v, want size=%d mod=%v meta=%+v", info, statMeta, len(body), mod, wantMeta)
	}

	var openMeta testMeta
	entry, err := store.Open(ctx, "k1", &openMeta)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = entry.Body.Close() }()
	if _, err := entry.Body.Seek(10, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	got, err := io.ReadAll(entry.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "abcdef" || openMeta != wantMeta {
		t.Fatalf("got body=%q meta=%+v", got, openMeta)
	}

	// Oversized write returns diskcache.ErrTooLarge.
	big := bytes.Repeat([]byte("x"), 2048)
	if err := store.Write(ctx, "big", wantMeta, bytes.NewReader(big), int64(len(big)), mod); !errors.Is(err, diskcache.ErrTooLarge) {
		t.Fatalf("oversized Write err = %v, want diskcache.ErrTooLarge", err)
	}
	// Expected size mismatch returns io.ErrUnexpectedEOF.
	if err := store.Write(ctx, "short", wantMeta, strings.NewReader("hi"), 10, mod); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short Write err = %v, want io.ErrUnexpectedEOF", err)
	}

	// Canceled context fails fast.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.Open(cctx, "k1", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open canceled err = %v, want context.Canceled", err)
	}
	if _, err := store.Stat(cctx, "k1", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Stat canceled err = %v, want context.Canceled", err)
	}
	if err := store.Write(cctx, "k2", wantMeta, strings.NewReader("x"), 1, mod); !errors.Is(err, context.Canceled) {
		t.Fatalf("Write canceled err = %v, want context.Canceled", err)
	}
}

func TestGateAndHasAuth(t *testing.T) {
	allowed, err := ParseAllowlist([]string{"allowed.example.com"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	var calls atomic.Int32
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	// Nil allowlist is fail-closed.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://allowed.example.com/", nil)
	Gate(nil, next).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || calls.Load() != 0 {
		t.Fatalf("nil allowlist: code=%d calls=%d, want 403/0", rec.Code, calls.Load())
	}

	h := Gate(allowed, next)
	// Non-GET/HEAD rejected with 405 and Allow header.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://allowed.example.com/", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" || calls.Load() != 0 {
		t.Fatalf("POST: code=%d allow=%q calls=%d", rec.Code, rec.Header().Get("Allow"), calls.Load())
	}

	// Disallowed host rejected with 403.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://evil.example.com/", nil))
	if rec.Code != http.StatusForbidden || calls.Load() != 0 {
		t.Fatalf("disallowed host: code=%d calls=%d", rec.Code, calls.Load())
	}

	// Allowed host with GET and HEAD passes through.
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "http://allowed.example.com/ok", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s allowed host: code=%d, want 200", m, rec.Code)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}

	// HasAuth checks Authorization and Cookie.
	r := httptest.NewRequest(http.MethodGet, "http://allowed.example.com/", nil)
	if HasAuth(r) {
		t.Fatal("HasAuth = true for anonymous request")
	}
	r.Header.Set("Authorization", "Bearer tok")
	if !HasAuth(r) {
		t.Fatal("HasAuth = false with Authorization")
	}
	r.Header.Del("Authorization")
	r.Header.Set("Cookie", "sid=1")
	if !HasAuth(r) {
		t.Fatal("HasAuth = false with Cookie")
	}
}

func TestCopyHeaders(t *testing.T) {
	src := http.Header{
		"Connection":          {"keep-alive, X-Hop-Custom"},
		"Keep-Alive":          {"timeout=5"},
		"Proxy-Authenticate":  {"Basic"},
		"Proxy-Authorization": {"Basic abc"},
		"Te":                  {"trailers"},
		"Trailer":             {"X-Checksum"},
		"Transfer-Encoding":   {"chunked"},
		"Upgrade":             {"websocket"},
		"X-Hop-Custom":        {"drop-me"},
		"X-Keep":              {"v1", "v2"},
		"Content-Type":        {"application/octet-stream"},
	}
	dst := make(http.Header)
	CopyHeaders(dst, nil)
	CopyHeaders(dst, src)

	for _, dropped := range []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade", "X-Hop-Custom",
	} {
		if got := dst.Values(dropped); len(got) != 0 {
			t.Errorf("CopyHeaders preserved hop-by-hop %s=%v", dropped, got)
		}
	}
	if got := dst.Values("X-Keep"); len(got) != 2 || got[0] != "v1" || got[1] != "v2" {
		t.Errorf("X-Keep = %v, want [v1 v2]", got)
	}
	if got := dst.Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("Content-Type = %q", got)
	}
}

func TestProxyDirect(t *testing.T) {
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("X-Final", "yes")
		_, _ = w.Write([]byte("final-body"))
	}))
	defer targetSrv.Close()

	var seenAuth, seenHop string
	var seenContentLength int64
	var seenPostBody string
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenHop = r.Header.Get("X-Secret-Hop")
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("X-Repo-Commit", "abc123")
			w.Header().Set("Location", targetSrv.URL+"/blob")
			w.WriteHeader(http.StatusFound)
		case "/ok":
			w.Header().Set("Connection", "X-Resp-Hop")
			w.Header().Set("X-Resp-Hop", "drop")
			w.Header().Set("X-Keep", "kept")
			_, _ = w.Write([]byte("hello"))
		case "/post":
			seenContentLength = r.ContentLength
			b, _ := io.ReadAll(r.Body)
			seenPostBody = string(b)
			w.WriteHeader(http.StatusCreated)
		}
	}))
	defer originSrv.Close()

	client := newTestClient(t)

	t.Run("no-redirect preserves 302 and Location", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/redirect", nil)
		req.Header.Set("Authorization", "Bearer hf_tok")
		req.Header.Set("Connection", "X-Secret-Hop")
		req.Header.Set("X-Secret-Hop", "drop-me")
		ProxyDirect(rec, req, client, originSrv.URL+"/redirect", false)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != targetSrv.URL+"/blob" || rec.Header().Get("X-Repo-Commit") != "abc123" {
			t.Fatalf("no-redirect: code=%d loc=%q commit=%q", rec.Code, rec.Header().Get("Location"), rec.Header().Get("X-Repo-Commit"))
		}
		if targetHits.Load() != 0 {
			t.Fatalf("targetHits = %d, want 0", targetHits.Load())
		}
		if seenAuth != "Bearer hf_tok" || seenHop != "" {
			t.Fatalf("upstream saw auth=%q hop=%q", seenAuth, seenHop)
		}
	})

	t.Run("follow-redirects reaches target", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/redirect", nil)
		ProxyDirect(rec, req, client, originSrv.URL+"/redirect", true)
		if rec.Code != http.StatusOK || rec.Body.String() != "final-body" || rec.Header().Get("X-Final") != "yes" {
			t.Fatalf("follow-redirects: code=%d body=%q", rec.Code, rec.Body.String())
		}
	})

	t.Run("HEAD omits body and strips response hop headers", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodHead, "http://example.com/ok", nil)
		ProxyDirect(rec, req, client, originSrv.URL+"/ok", true)
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("X-Keep") != "kept" || rec.Header().Get("X-Resp-Hop") != "" {
			t.Fatalf("HEAD: code=%d body=%q headers=%v", rec.Code, rec.Body.String(), rec.Header())
		}
	})

	t.Run("POST preserves ContentLength for known-length body", func(t *testing.T) {
		payload := "known-length-payload"
		rec := httptest.NewRecorder()
		// Wrap reader in io.NopCloser so NewRequestWithContext cannot infer length from concrete type.
		req := httptest.NewRequest(http.MethodPost, "http://example.com/post", io.NopCloser(strings.NewReader(payload)))
		req.ContentLength = int64(len(payload))
		ProxyDirect(rec, req, client, originSrv.URL+"/post", true)
		if rec.Code != http.StatusCreated || seenContentLength != int64(len(payload)) || seenPostBody != payload {
			t.Fatalf("POST: code=%d contentLength=%d body=%q", rec.Code, seenContentLength, seenPostBody)
		}
	})

	t.Run("upstream error returns 502", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/err", nil)
		ProxyDirect(rec, req, client, "http://127.0.0.1:1/unreachable", true)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("code = %d, want 502", rec.Code)
		}
	})
}

func TestSingleflight(t *testing.T) {
	t.Run("deduplicates and survives leader cancel", func(t *testing.T) {
		var sf Singleflight[string]
		var calls atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		leaderDone := make(chan struct{})

		leaderCtx, cancelLeader := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		var leaderErr, followerErr error
		var followerVal string

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(leaderDone)
			_, leaderErr = sf.Do(leaderCtx, "k", func(ctx context.Context) (string, error) {
				calls.Add(1)
				close(started)
				<-release
				if ctx.Err() != nil {
					return "", ctx.Err()
				}
				return "shared-value", nil
			})
		}()

		<-started
		wg.Add(1)
		go func() {
			defer wg.Done()
			followerVal, followerErr = sf.Do(t.Context(), "k", func(context.Context) (string, error) {
				calls.Add(1)
				return "unexpected", nil
			})
		}()

		// Cancel leader and wait for it to return before releasing fn so leader cancellation
		// cannot race with flight completion, while giving the follower time to attach.
		time.Sleep(50 * time.Millisecond)
		cancelLeader()
		<-leaderDone
		close(release)
		wg.Wait()

		if !errors.Is(leaderErr, context.Canceled) {
			t.Fatalf("leaderErr = %v, want context.Canceled", leaderErr)
		}
		if followerErr != nil || followerVal != "shared-value" {
			t.Fatalf("follower = (%q, %v), want (shared-value, nil)", followerVal, followerErr)
		}
		if calls.Load() != 1 {
			t.Fatalf("calls = %d, want 1", calls.Load())
		}
	})

	t.Run("enforces timeout", func(t *testing.T) {
		sf := Singleflight[int]{Timeout: 30 * time.Millisecond}
		_, err := sf.Do(t.Context(), "slow", func(ctx context.Context) (int, error) {
			<-ctx.Done()
			return 0, ctx.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want DeadlineExceeded", err)
		}
	})

	t.Run("already canceled context skips fn", func(t *testing.T) {
		var sf Singleflight[int]
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		var called atomic.Bool
		_, err := sf.Do(ctx, "k", func(context.Context) (int, error) {
			called.Store(true)
			return 1, nil
		})
		if !errors.Is(err, context.Canceled) || called.Load() {
			t.Fatalf("err=%v called=%v", err, called.Load())
		}
	})
}
