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
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"time"
)

// On-disk framed layout:
// [4-byte big-endian uint32 metaLen][metaLen bytes of JSON][raw body bytes]
const (
	framedHeaderLenSize = 4
	maxFramedMetaBytes  = 64 << 10 // 64 KiB
)

// FramedEntry is an open cached entry whose body is exposed as an
// *io.SectionReader starting immediately after the framed JSON metadata header.
type FramedEntry struct {
	Body     *io.SectionReader
	BodySize int64
	ModTime  time.Time

	file *os.File
}

// Close closes the underlying cached file.
func (e *FramedEntry) Close() error {
	if e == nil || e.file == nil {
		return nil
	}
	return e.file.Close()
}

// WriteFramed atomically writes JSON-encoded meta and body into a single cache
// file under key. If expectedBodySize >= 0, WriteFramed verifies that body
// yields exactly expectedBodySize bytes, returning io.ErrUnexpectedEOF
// otherwise. If MaxBytes is set and the framed entry exceeds MaxBytes,
// WriteFramed returns ErrTooLarge without modifying the cache.
func (c *Cache) WriteFramed(key string, meta any, body io.Reader, expectedBodySize int64, modTime time.Time) error {
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshaling framed metadata: %w", err)
	}
	if len(metaBytes) > maxFramedMetaBytes {
		return fmt.Errorf("framed metadata size %d exceeds max %d", len(metaBytes), maxFramedMetaBytes)
	}
	var prefix [framedHeaderLenSize]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(metaBytes)))
	headerSize := int64(len(prefix)) + int64(len(metaBytes))

	if c.maxBytes > 0 && headerSize > c.maxBytes {
		return ErrTooLarge
	}
	expectedTotal := int64(-1)
	if expectedBodySize >= 0 {
		if expectedBodySize > math.MaxInt64-headerSize {
			return ErrTooLarge
		}
		expectedTotal = headerSize + expectedBodySize
	}
	if body == nil {
		body = bytes.NewReader(nil)
	}
	r := io.MultiReader(bytes.NewReader(prefix[:]), bytes.NewReader(metaBytes), body)
	return c.Write(key, r, expectedTotal, modTime)
}

// OpenFramed opens a framed cache entry, updates its LRU recency in memory
// without modifying ModTime, unmarshals the JSON header into metaOut (if
// non-nil), and returns a FramedEntry positioned over the body bytes.
func (c *Cache) OpenFramed(key string, metaOut any) (*FramedEntry, error) {
	f, info, err := c.Open(key)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			logErr("closing framed cache file", f.Close())
		}
	}()

	var prefix [framedHeaderLenSize]byte
	if _, err := io.ReadFull(f, prefix[:]); err != nil {
		return nil, fmt.Errorf("reading framed header length: %w", err)
	}
	metaLen := binary.BigEndian.Uint32(prefix[:])
	if metaLen > maxFramedMetaBytes {
		return nil, fmt.Errorf("framed metadata length %d exceeds max %d", metaLen, maxFramedMetaBytes)
	}
	bodyOffset := int64(framedHeaderLenSize) + int64(metaLen)
	if bodyOffset > info.Size() {
		return nil, fmt.Errorf("framed metadata length %d exceeds file size %d: %w", metaLen, info.Size(), io.ErrUnexpectedEOF)
	}
	metaBytes := make([]byte, metaLen)
	if _, err := io.ReadFull(f, metaBytes); err != nil {
		return nil, fmt.Errorf("reading framed metadata: %w", err)
	}
	if metaOut != nil {
		if err := json.Unmarshal(metaBytes, metaOut); err != nil {
			return nil, fmt.Errorf("unmarshaling framed metadata: %w", err)
		}
	} else if !json.Valid(metaBytes) {
		return nil, errors.New("invalid framed metadata JSON")
	}

	bodySize := info.Size() - bodyOffset
	ok = true
	return &FramedEntry{
		Body:     io.NewSectionReader(f, bodyOffset, bodySize),
		BodySize: bodySize,
		ModTime:  info.ModTime(),
		file:     f,
	}, nil
}
