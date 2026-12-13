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
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"k8s.io/klog/v2"
	"k8s.io/klog/v2/textlogger"
)

type memRemoteEntry struct {
	data    []byte
	modTime time.Time
}

type memRemoteStore struct {
	mu      sync.Mutex
	entries map[string]memRemoteEntry

	openCalls  int
	writeCalls int
	lastSize   int64

	openErr  error
	writeErr error
	openHook func(ctx context.Context, key string) (*RemoteObject, error)
}

func newMemRemoteStore() *memRemoteStore {
	return &memRemoteStore{entries: make(map[string]memRemoteEntry)}
}

func (m *memRemoteStore) Open(ctx context.Context, key string) (*RemoteObject, error) {
	m.mu.Lock()
	m.openCalls++
	hook := m.openHook
	openErr := m.openErr
	entry, ok := m.entries[key]
	m.mu.Unlock()

	if hook != nil {
		return hook(ctx, key)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if openErr != nil {
		return nil, openErr
	}
	if !ok {
		return nil, os.ErrNotExist
	}
	return &RemoteObject{
		Body:    io.NopCloser(bytes.NewReader(entry.data)),
		Size:    int64(len(entry.data)),
		ModTime: entry.modTime,
	}, nil
}

func (m *memRemoteStore) Write(ctx context.Context, key string, r io.Reader, expectedSize int64, modTime time.Time) error {
	m.mu.Lock()
	m.writeCalls++
	m.lastSize = expectedSize
	writeErr := m.writeErr
	m.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if writeErr != nil {
		return writeErr
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if expectedSize >= 0 && int64(len(data)) != expectedSize {
		return io.ErrUnexpectedEOF
	}
	m.mu.Lock()
	m.entries[key] = memRemoteEntry{data: data, modTime: modTime}
	m.mu.Unlock()
	return nil
}

func newTestDiskCache(t *testing.T, maxBytes int64) *diskcache.Cache {
	t.Helper()
	dc, err := diskcache.New(diskcache.Config{Dir: t.TempDir(), MaxBytes: maxBytes})
	if err != nil {
		t.Fatalf("diskcache.New: %v", err)
	}
	return dc
}

func ctxWithLogBuf(t *testing.T) (context.Context, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	logger := textlogger.NewLogger(textlogger.NewConfig(textlogger.Output(&buf)))
	return klog.NewContext(t.Context(), logger), &buf
}

type tieredMeta struct {
	ContentType string `json:"content_type"`
	ETag        string `json:"etag"`
}

func TestNewTieredStore(t *testing.T) {
	if _, err := NewTieredStore(nil, newMemRemoteStore()); err == nil {
		t.Fatal("NewTieredStore(nil, l2) = nil error, want error")
	}
	l1 := newTestDiskCache(t, 1024)
	s, err := NewTieredStore(l1, nil)
	if err != nil {
		t.Fatalf("NewTieredStore(l1, nil): %v", err)
	}
	mod := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if err := s.Write(t.Context(), "k", tieredMeta{ContentType: "text/plain"}, strings.NewReader("ok"), 2, mod); err != nil {
		t.Fatalf("Write: %v", err)
	}
	e, err := s.Open(t.Context(), "k", nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	_ = e.Body.Close()
}

func TestTieredStoreReadL1HitSkipsL2(t *testing.T) {
	l1 := newTestDiskCache(t, 4096)
	l2 := newMemRemoteStore()
	s, err := NewTieredStore(l1, l2)
	if err != nil {
		t.Fatalf("NewTieredStore: %v", err)
	}

	ctx := t.Context()
	mod := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	wantMeta := tieredMeta{ContentType: "application/octet-stream", ETag: `"v1"`}
	if err := s.Write(ctx, "k1", wantMeta, strings.NewReader("0123456789"), -1, mod); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if l2.writeCalls != 1 || l2.lastSize <= 10 {
		t.Fatalf("l2 writeCalls=%d lastSize=%d, want 1 and >10 (framed size)", l2.writeCalls, l2.lastSize)
	}

	var gotMeta tieredMeta
	e, err := s.Open(ctx, "k1", &gotMeta)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = e.Body.Close() }()
	if l2.openCalls != 0 {
		t.Fatalf("l2.openCalls = %d on L1 hit, want 0", l2.openCalls)
	}
	got, err := io.ReadAll(e.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "0123456789" || gotMeta != wantMeta || !e.ModTime.Equal(mod) {
		t.Fatalf("Open = body:%q meta:%+v mod:%v", got, gotMeta, e.ModTime)
	}

	var statMeta tieredMeta
	info, err := s.Stat(ctx, "k1", &statMeta)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if l2.openCalls != 0 || info.Body != nil || info.Size != 10 || !info.ModTime.Equal(mod) || statMeta != wantMeta {
		t.Fatalf("Stat = %+v meta:%+v l2.openCalls=%d", info, statMeta, l2.openCalls)
	}
}

func TestTieredStoreReadL2BackfillAndSeek(t *testing.T) {
	l2 := newMemRemoteStore()
	writerStore, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
	if err != nil {
		t.Fatalf("NewTieredStore writer: %v", err)
	}

	ctx := t.Context()
	mod := time.Date(2026, 3, 15, 8, 30, 0, 0, time.UTC)
	wantMeta := tieredMeta{ContentType: "application/gzip", ETag: `"abc"`}
	body := "0123456789abcdef"
	if err := writerStore.Write(ctx, "k-backfill", wantMeta, strings.NewReader(body), int64(len(body)), mod); err != nil {
		t.Fatalf("Write: %v", err)
	}

	// Second node starts with a cold L1 sharing the same L2.
	coldL1 := newTestDiskCache(t, 4096)
	readerStore, err := NewTieredStore(coldL1, l2)
	if err != nil {
		t.Fatalf("NewTieredStore reader: %v", err)
	}

	var gotMeta tieredMeta
	e, err := readerStore.Open(ctx, "k-backfill", &gotMeta)
	if err != nil {
		t.Fatalf("Open from L2: %v", err)
	}
	if l2.openCalls != 1 {
		t.Fatalf("l2.openCalls = %d, want 1", l2.openCalls)
	}
	if !e.ModTime.Equal(mod) || e.Size != int64(len(body)) || gotMeta != wantMeta {
		_ = e.Body.Close()
		t.Fatalf("backfilled entry = size:%d mod:%v meta:%+v, want size:%d mod:%v meta:%+v", e.Size, e.ModTime, gotMeta, len(body), mod, wantMeta)
	}
	// Verify returned entry is seekable from local L1 (for Range reads).
	if _, err := e.Body.Seek(10, io.SeekStart); err != nil {
		_ = e.Body.Close()
		t.Fatalf("Seek: %v", err)
	}
	got, err := io.ReadAll(e.Body)
	_ = e.Body.Close()
	if err != nil || string(got) != "abcdef" {
		t.Fatalf("range read = (%q, %v), want (abcdef, nil)", got, err)
	}

	// Second Open hits L1 without touching L2 again.
	e2, err := readerStore.Open(ctx, "k-backfill", nil)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	_ = e2.Body.Close()
	if l2.openCalls != 1 {
		t.Fatalf("l2.openCalls after warm L1 = %d, want 1", l2.openCalls)
	}

	// Stat on a cold L1 also backfills L1 and preserves ModTime.
	statStore, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
	if err != nil {
		t.Fatalf("NewTieredStore stat: %v", err)
	}
	var statMeta tieredMeta
	info, err := statStore.Stat(ctx, "k-backfill", &statMeta)
	if err != nil {
		t.Fatalf("Stat from L2: %v", err)
	}
	if info.Body != nil || info.Size != int64(len(body)) || !info.ModTime.Equal(mod) || statMeta != wantMeta {
		t.Fatalf("Stat = %+v meta:%+v", info, statMeta)
	}
	if l2.openCalls != 2 {
		t.Fatalf("l2.openCalls after Stat backfill = %d, want 2", l2.openCalls)
	}
}

func TestTieredStoreConcurrentBackfill(t *testing.T) {
	l2 := newMemRemoteStore()
	writerStore, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
	if err != nil {
		t.Fatalf("NewTieredStore writer: %v", err)
	}

	ctx := t.Context()
	mod := time.Date(2026, 4, 20, 9, 0, 0, 0, time.UTC)
	wantMeta := tieredMeta{ContentType: "application/octet-stream", ETag: `"layer1"`}
	body := "0123456789abcdef"
	if err := writerStore.Write(ctx, "k-concurrent", wantMeta, strings.NewReader(body), int64(len(body)), mod); err != nil {
		t.Fatalf("Write: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	l2.openHook = func(fetchCtx context.Context, key string) (*RemoteObject, error) {
		startOnce.Do(func() { close(started) })
		<-release
		l2.mu.Lock()
		entry, ok := l2.entries[key]
		l2.mu.Unlock()
		if !ok {
			return nil, os.ErrNotExist
		}
		return &RemoteObject{
			Body:    io.NopCloser(bytes.NewReader(entry.data)),
			Size:    int64(len(entry.data)),
			ModTime: entry.modTime,
		}, nil
	}

	readerStore, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
	if err != nil {
		t.Fatalf("NewTieredStore reader: %v", err)
	}

	const concurrency = 8
	errs := make(chan error, concurrency)
	var wg sync.WaitGroup
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var gotMeta tieredMeta
			e, err := readerStore.Open(ctx, "k-concurrent", &gotMeta)
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = e.Body.Close() }()
			if gotMeta != wantMeta || !e.ModTime.Equal(mod) || e.Size != int64(len(body)) {
				errs <- errors.New("unexpected entry metadata or modtime")
				return
			}
			if _, err := e.Body.Seek(10, io.SeekStart); err != nil {
				errs <- err
				return
			}
			got, err := io.ReadAll(e.Body)
			if err != nil {
				errs <- err
				return
			}
			if string(got) != "abcdef" {
				errs <- errors.New("unexpected range body: " + string(got))
			}
		}()
	}

	<-started
	time.Sleep(30 * time.Millisecond)
	unblock()
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent Open failed: %v", err)
	}
	l2.mu.Lock()
	openCalls := l2.openCalls
	l2.mu.Unlock()
	if openCalls != 1 {
		t.Fatalf("l2.openCalls = %d, want 1", openCalls)
	}
}

func TestTieredStoreReadErrors(t *testing.T) {
	t.Run("L2 not found does not log", func(t *testing.T) {
		ctx, logBuf := ctxWithLogBuf(t)
		s, err := NewTieredStore(newTestDiskCache(t, 4096), newMemRemoteStore())
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		if _, err := s.Open(ctx, "missing", nil); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open missing err = %v, want os.ErrNotExist", err)
		}
		if logBuf.Len() != 0 {
			t.Fatalf("unexpected log on not-found: %q", logBuf.String())
		}
	})

	t.Run("L2 transient error logs and returns miss", func(t *testing.T) {
		ctx, logBuf := ctxWithLogBuf(t)
		l2 := newMemRemoteStore()
		l2.openErr = errors.New("backend 503 unavailable")
		s, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		if _, err := s.Open(ctx, "k1", nil); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open on L2 error = %v, want os.ErrNotExist", err)
		}
		if !strings.Contains(logBuf.String(), "backend 503 unavailable") {
			t.Fatalf("expected L2 error logged via klog, got %q", logBuf.String())
		}
	})

	t.Run("L2 oversized for L1 logs and returns miss", func(t *testing.T) {
		ctx, logBuf := ctxWithLogBuf(t)
		l2 := newMemRemoteStore()
		bigStore, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		big := bytes.Repeat([]byte("a"), 2048)
		if err := bigStore.Write(ctx, "big", tieredMeta{}, bytes.NewReader(big), int64(len(big)), time.Now()); err != nil {
			t.Fatalf("Write: %v", err)
		}

		smallStore, err := NewTieredStore(newTestDiskCache(t, 512), l2)
		if err != nil {
			t.Fatalf("NewTieredStore small: %v", err)
		}
		if _, err := smallStore.Open(ctx, "big", nil); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open oversized L2 entry = %v, want os.ErrNotExist", err)
		}
		if !strings.Contains(logBuf.String(), "backfilling L1 cache from L2") {
			t.Fatalf("expected backfill error logged, got %q", logBuf.String())
		}
	})

	t.Run("L2 nil body logs and returns miss", func(t *testing.T) {
		ctx, logBuf := ctxWithLogBuf(t)
		l2 := newMemRemoteStore()
		l2.openHook = func(context.Context, string) (*RemoteObject, error) {
			return &RemoteObject{}, nil
		}
		s, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		if _, err := s.Open(ctx, "k", nil); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open nil body = %v, want os.ErrNotExist", err)
		}
		if !strings.Contains(logBuf.String(), "nil object body") {
			t.Fatalf("expected nil body error logged, got %q", logBuf.String())
		}
	})

	t.Run("L2 backfill timeout logs and returns miss", func(t *testing.T) {
		ctx, logBuf := ctxWithLogBuf(t)
		l2 := newMemRemoteStore()
		l2.openHook = func(fetchCtx context.Context, _ string) (*RemoteObject, error) {
			<-fetchCtx.Done()
			return nil, fetchCtx.Err()
		}
		s, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		s.(*tieredStore).backfills.Timeout = 20 * time.Millisecond
		if _, err := s.Open(ctx, "slow", nil); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open on backfill timeout = %v, want os.ErrNotExist", err)
		}
		if !strings.Contains(logBuf.String(), context.DeadlineExceeded.Error()) {
			t.Fatalf("expected timeout error logged via klog, got %q", logBuf.String())
		}
	})

	t.Run("context cancellation propagates", func(t *testing.T) {
		l2 := newMemRemoteStore()
		s, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		cctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := s.Open(cctx, "k", nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("Open canceled = %v, want context.Canceled", err)
		}
		if _, err := s.Stat(cctx, "k", nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("Stat canceled = %v, want context.Canceled", err)
		}
		if err := s.Write(cctx, "k", tieredMeta{}, strings.NewReader("x"), 1, time.Now()); !errors.Is(err, context.Canceled) {
			t.Fatalf("Write canceled = %v, want context.Canceled", err)
		}

		// Canceled mid-L2 open returns context.Canceled immediately without leaking the flight goroutine.
		reqCtx, cancelReq := context.WithCancel(t.Context())
		started := make(chan struct{})
		release := make(chan struct{})
		hookDone := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(unblock)
		l2.openHook = func(context.Context, string) (*RemoteObject, error) {
			defer close(hookDone)
			close(started)
			<-release
			return nil, os.ErrNotExist
		}
		errCh := make(chan error, 1)
		go func() {
			_, err := s.Open(reqCtx, "k", nil)
			errCh <- err
		}()
		<-started
		cancelReq()
		err = <-errCh
		unblock()
		<-hookDone
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Open mid-cancel = %v, want context.Canceled", err)
		}
	})
}

func TestTieredStoreWritePaths(t *testing.T) {
	t.Run("L2 write error logs and succeeds from L1", func(t *testing.T) {
		ctx, logBuf := ctxWithLogBuf(t)
		l2 := newMemRemoteStore()
		l2.writeErr = errors.New("bucket quota exceeded")
		s, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		mod := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
		if err := s.Write(ctx, "k1", tieredMeta{ContentType: "text/plain"}, strings.NewReader("hello"), 5, mod); err != nil {
			t.Fatalf("Write with failing L2 = %v, want nil", err)
		}
		if !strings.Contains(logBuf.String(), "bucket quota exceeded") {
			t.Fatalf("expected L2 write error logged, got %q", logBuf.String())
		}
		e, err := s.Open(ctx, "k1", nil)
		if err != nil {
			t.Fatalf("Open from L1 after L2 write failure: %v", err)
		}
		got, _ := io.ReadAll(e.Body)
		_ = e.Body.Close()
		if string(got) != "hello" || l2.openCalls != 0 {
			t.Fatalf("got %q l2.openCalls=%d", got, l2.openCalls)
		}
	})

	t.Run("oversized entry propagates ErrTooLarge and skips L2", func(t *testing.T) {
		l2 := newMemRemoteStore()
		s, err := NewTieredStore(newTestDiskCache(t, 512), l2)
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		big := bytes.Repeat([]byte("x"), 1024)
		err = s.Write(t.Context(), "big", tieredMeta{}, bytes.NewReader(big), int64(len(big)), time.Now())
		if !errors.Is(err, diskcache.ErrTooLarge) {
			t.Fatalf("Write oversized err = %v, want diskcache.ErrTooLarge", err)
		}
		if l2.writeCalls != 0 {
			t.Fatalf("l2.writeCalls = %d on oversized entry, want 0", l2.writeCalls)
		}
		if _, err := s.Open(t.Context(), "big", nil); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open oversized = %v, want os.ErrNotExist", err)
		}
	})

	t.Run("short body propagates ErrUnexpectedEOF and skips L2", func(t *testing.T) {
		l2 := newMemRemoteStore()
		s, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		err = s.Write(t.Context(), "short", tieredMeta{}, strings.NewReader("hi"), 10, time.Now())
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("Write short err = %v, want io.ErrUnexpectedEOF", err)
		}
		if l2.writeCalls != 0 {
			t.Fatalf("l2.writeCalls = %d on short write, want 0", l2.writeCalls)
		}
	})

	t.Run("zero modTime records L1 file modTime in L2", func(t *testing.T) {
		l2 := newMemRemoteStore()
		s, err := NewTieredStore(newTestDiskCache(t, 4096), l2)
		if err != nil {
			t.Fatalf("NewTieredStore: %v", err)
		}
		if err := s.Write(t.Context(), "k-zero-mod", tieredMeta{}, strings.NewReader("data"), 4, time.Time{}); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if l2.entries["k-zero-mod"].modTime.IsZero() {
			t.Fatal("expected non-zero modTime persisted to L2 when caller passes zero modTime")
		}
	})
}
