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

package diskcache

import (
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testFramedMeta struct {
	ContentType string `json:"content_type"`
	ETag        string `json:"etag"`
	Digest      string `json:"digest,omitempty"`
}

func assertNoOpenFD(t *testing.T, targetPath string) {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return // non-Linux environments without procfs
	}
	cleanTarget := filepath.Clean(targetPath)
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
		if err != nil {
			continue
		}
		if filepath.Clean(link) == cleanTarget {
			t.Fatalf("file descriptor %s still open for %q", fd.Name(), cleanTarget)
		}
	}
}

func TestFramedRoundTripAndRangeReads(t *testing.T) {
	dir := t.TempDir()
	c, err := New(Config{Dir: dir, MaxBytes: 4096})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	wantMeta := testFramedMeta{
		ContentType: "application/octet-stream",
		ETag:        `"abc123"`,
		Digest:      "sha256:deadbeef",
	}
	wantBody := "0123456789abcdef"
	wantMod := time.Now().Add(-5 * time.Minute).Truncate(time.Second)

	if err := c.WriteFramed("item", wantMeta, strings.NewReader(wantBody), int64(len(wantBody)), wantMod); err != nil {
		t.Fatalf("WriteFramed: %v", err)
	}

	var gotMeta testFramedMeta
	entry, err := c.OpenFramed("item", &gotMeta)
	if err != nil {
		t.Fatalf("OpenFramed: %v", err)
	}
	if gotMeta != wantMeta {
		t.Fatalf("meta = %+v, want %+v", gotMeta, wantMeta)
	}
	if entry.BodySize != int64(len(wantBody)) {
		t.Fatalf("BodySize = %d, want %d", entry.BodySize, len(wantBody))
	}
	if !entry.ModTime.Equal(wantMod) {
		t.Fatalf("ModTime = %v, want %v", entry.ModTime, wantMod)
	}

	// Full read must yield only the body, never the JSON header prefix.
	gotBody, err := io.ReadAll(entry.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(gotBody) != wantBody {
		t.Fatalf("body = %q, want %q", gotBody, wantBody)
	}

	// Seeking and Range requests via http.ServeContent operate strictly over body bytes.
	if _, err := entry.Body.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/item", nil)
	req.Header.Set("Range", "bytes=4-9")
	rec := httptest.NewRecorder()
	http.ServeContent(rec, req, "item.bin", entry.ModTime, entry.Body)
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("Range status = %d, want %d", rec.Code, http.StatusPartialContent)
	}
	if got := rec.Body.String(); got != "456789" {
		t.Fatalf("Range body = %q, want %q", got, "456789")
	}

	// Close closes the underlying file descriptor.
	if err := entry.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := entry.Body.ReadAt(buf, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("ReadAt after Close = %v, want os.ErrClosed", err)
	}
	assertNoOpenFD(t, filepath.Join(dir, fileName("item")))

	// OpenFramed preserves ModTime on disk and allows nil metaOut and empty bodies.
	info, err := c.Stat("item")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if !info.ModTime().Equal(wantMod) {
		t.Fatalf("ModTime changed after OpenFramed: got %v, want %v", info.ModTime(), wantMod)
	}

	// Missing key preserves os.ErrNotExist.
	if _, err := c.OpenFramed("missing", &gotMeta); !os.IsNotExist(err) {
		t.Fatalf("OpenFramed(missing) = %v, want os.ErrNotExist", err)
	}

	if err := c.WriteFramed("empty", wantMeta, nil, 0, wantMod); err != nil {
		t.Fatalf("WriteFramed empty: %v", err)
	}
	emptyEntry, err := c.OpenFramed("empty", nil)
	if err != nil {
		t.Fatalf("OpenFramed empty: %v", err)
	}
	defer func() { _ = emptyEntry.Close() }()
	if emptyEntry.BodySize != 0 {
		t.Fatalf("empty BodySize = %d, want 0", emptyEntry.BodySize)
	}
	if b, err := io.ReadAll(emptyEntry.Body); err != nil || len(b) != 0 {
		t.Fatalf("empty body = %q, %v; want empty, nil", b, err)
	}
}

func TestFramedWriteErrorsAndLRUEviction(t *testing.T) {
	now := time.Now().Truncate(time.Second)

	t.Run("expectedBodySize mismatch leaves no partial file", func(t *testing.T) {
		dir := t.TempDir()
		c, err := New(Config{Dir: dir, MaxBytes: 1024})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		meta := testFramedMeta{ContentType: "text/plain"}

		if err := c.WriteFramed("short", meta, strings.NewReader("abc"), 10, now); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("short WriteFramed = %v, want ErrUnexpectedEOF", err)
		}
		if err := c.WriteFramed("long", meta, strings.NewReader("abcdef"), 3, now); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("long WriteFramed = %v, want ErrUnexpectedEOF", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected 0 files after failed writes, got %d", len(entries))
		}
	})

	t.Run("metadata exceeding max header size is rejected", func(t *testing.T) {
		c, err := New(Config{Dir: t.TempDir(), MaxBytes: 1 << 20})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		hugeMeta := testFramedMeta{ETag: strings.Repeat("x", maxFramedMetaBytes)}
		if err := c.WriteFramed("huge-meta", hugeMeta, strings.NewReader("ok"), 2, now); err == nil {
			t.Fatal("WriteFramed accepted oversized metadata, want error")
		}
	})

	t.Run("MaxBytes returns ErrTooLarge and drives LRU eviction", func(t *testing.T) {
		dir := t.TempDir()
		// Each entry with {"content_type":"a","etag":"1"} is 4 + 30 + 10 = 44 bytes.
		// MaxBytes = 100 fits two entries (88B) but evicts LRU when a third arrives.
		c, err := New(Config{Dir: dir, MaxBytes: 100})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		meta := testFramedMeta{ContentType: "a", ETag: "1"}
		body := strings.Repeat("b", 10)

		if err := c.WriteFramed("k1", meta, strings.NewReader(body), 10, now); err != nil {
			t.Fatalf("WriteFramed k1: %v", err)
		}
		if err := c.WriteFramed("k2", meta, strings.NewReader(body), 10, now); err != nil {
			t.Fatalf("WriteFramed k2: %v", err)
		}
		// Oversized entry (known and unknown body size) must fail with ErrTooLarge.
		if err := c.WriteFramed("too-big-known", meta, strings.NewReader(strings.Repeat("x", 90)), 90, now); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("WriteFramed too-big-known = %v, want ErrTooLarge", err)
		}
		if err := c.WriteFramed("too-big-stream", meta, strings.NewReader(strings.Repeat("x", 90)), -1, now); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("WriteFramed too-big-stream = %v, want ErrTooLarge", err)
		}
		if err := c.WriteFramed("too-big-header", testFramedMeta{ETag: strings.Repeat("h", 120)}, strings.NewReader(""), -1, now); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("WriteFramed too-big-header = %v, want ErrTooLarge", err)
		}

		// Touch k1 via OpenFramed so k2 becomes the LRU victim.
		e, err := c.OpenFramed("k1", &testFramedMeta{})
		if err != nil {
			t.Fatalf("OpenFramed k1: %v", err)
		}
		if err := e.Close(); err != nil {
			t.Fatalf("Close k1: %v", err)
		}

		if err := c.WriteFramed("k3", meta, strings.NewReader(body), -1, now); err != nil {
			t.Fatalf("WriteFramed k3: %v", err)
		}
		if _, err := c.Stat("k2"); !os.IsNotExist(err) {
			t.Fatalf("expected k2 evicted, err=%v", err)
		}
		if _, err := c.Stat("k1"); err != nil {
			t.Fatalf("expected k1 retained, err=%v", err)
		}
		if got := dirBytes(t, dir); got > 100 {
			t.Fatalf("dirBytes = %d, want <= 100", got)
		}
	})
}

func TestOpenFramedCorruptHeadersCloseFD(t *testing.T) {
	dir := t.TempDir()
	c, err := New(Config{Dir: dir, MaxBytes: 4096})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	makeRaw := func(metaLen uint32, payload string) []byte {
		buf := make([]byte, framedHeaderLenSize+len(payload))
		binary.BigEndian.PutUint32(buf[:framedHeaderLenSize], metaLen)
		copy(buf[framedHeaderLenSize:], payload)
		return buf
	}

	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "empty file", raw: nil},
		{name: "truncated prefix", raw: []byte{0x00, 0x01}},
		{name: "length exceeds max", raw: makeRaw(maxFramedMetaBytes+1, "{}")},
		{name: "length exceeds file size", raw: makeRaw(50, `{"a":1}`)},
		{name: "zero length metadata", raw: makeRaw(0, "body")},
		{name: "invalid JSON", raw: makeRaw(5, "{bad!")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, fileName(tc.name))
			if err := os.WriteFile(path, tc.raw, 0644); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			var meta testFramedMeta
			for _, dst := range []any{&meta, nil} {
				entry, err := c.OpenFramed(tc.name, dst)
				if err == nil {
					_ = entry.Close()
					t.Fatalf("OpenFramed(%q, %T) succeeded, want error", tc.name, dst)
				}
				if entry != nil {
					t.Fatalf("OpenFramed(%q, %T) returned non-nil entry on error", tc.name, dst)
				}
				assertNoOpenFD(t, path)
			}
		})
	}
}
