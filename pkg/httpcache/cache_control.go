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

package httpcache

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	pathpkg "path"
	"strconv"
	"strings"
	"time"
)

const (
	// Framed single-file format: 4-byte magic + 4-byte big-endian JSON length + JSON metadata + raw body.
	// Keeping metadata and body in one diskcache file preserves atomic renames and single-unit LRU eviction.
	cacheMagic   = "HC01"
	maxMetaBytes = 64 << 10
)

type cacheMeta struct {
	ContentType  string    `json:"content_type,omitempty"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	CacheControl string    `json:"cache_control,omitempty"`
	FetchedAt    time.Time `json:"fetched_at"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	Immutable    bool      `json:"immutable,omitempty"`
}

func encodeCacheHeader(meta cacheMeta) ([]byte, error) {
	raw, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxMetaBytes {
		return nil, fmt.Errorf("cache metadata exceeds %d bytes", maxMetaBytes)
	}
	hdr := make([]byte, 8+len(raw))
	copy(hdr[:4], cacheMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(raw)))
	copy(hdr[8:], raw)
	return hdr, nil
}

func readCacheHeader(f *os.File, fileSize int64) (cacheMeta, int64, error) {
	var prefix [8]byte
	if _, err := io.ReadFull(f, prefix[:]); err != nil {
		return cacheMeta{}, 0, err
	}
	if string(prefix[:4]) != cacheMagic {
		return cacheMeta{}, 0, errors.New("invalid cache entry magic")
	}
	metaLen := binary.BigEndian.Uint32(prefix[4:8])
	if metaLen == 0 || metaLen > maxMetaBytes {
		return cacheMeta{}, 0, fmt.Errorf("invalid cache metadata length %d", metaLen)
	}
	offset := int64(8) + int64(metaLen)
	if offset > fileSize {
		return cacheMeta{}, 0, io.ErrUnexpectedEOF
	}
	raw := make([]byte, metaLen)
	if _, err := io.ReadFull(f, raw); err != nil {
		return cacheMeta{}, 0, err
	}
	var meta cacheMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return cacheMeta{}, 0, err
	}
	return meta, offset, nil
}

type cacheControl struct {
	noStore   bool
	private   bool
	noCache   bool
	immutable bool
	hasMaxAge bool
	maxAge    time.Duration
	hasSMax   bool
	sMaxAge   time.Duration
}

func parseCacheControl(values []string) cacheControl {
	var cc cacheControl
	for _, header := range values {
		for _, part := range strings.Split(header, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}
			name, val, hasVal := strings.Cut(token, "=")
			name = strings.ToLower(strings.TrimSpace(name))
			if hasVal {
				val = strings.Trim(strings.TrimSpace(val), `"`)
			}
			switch name {
			case "no-store":
				cc.noStore = true
			case "private":
				cc.private = true
			case "no-cache":
				cc.noCache = true
			case "immutable":
				cc.immutable = true
			case "max-age":
				if secs, err := strconv.ParseInt(val, 10, 64); err == nil && secs >= 0 {
					cc.hasMaxAge = true
					cc.maxAge = time.Duration(secs) * time.Second
				}
			case "s-maxage":
				if secs, err := strconv.ParseInt(val, 10, 64); err == nil && secs >= 0 {
					cc.hasSMax = true
					cc.sMaxAge = time.Duration(secs) * time.Second
				}
			}
		}
	}
	return cc
}

func hasWildcardVary(hdr http.Header) bool {
	for _, v := range hdr.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if strings.TrimSpace(part) == "*" {
				return true
			}
		}
	}
	return false
}

func isMutablePath(p string) bool {
	lower := strings.ToLower(p)
	if lower == "/simple" || strings.HasPrefix(lower, "/simple/") {
		return true
	}
	base := pathpkg.Base(lower)
	switch base {
	case "inrelease", "release", "release.gpg", "packages", "sources", "index.yaml", "repomd.xml", "apkindex.tar.gz":
		return true
	}
	return strings.HasPrefix(base, "packages.") ||
		strings.HasPrefix(base, "sources.") ||
		strings.HasPrefix(base, "translation-") ||
		strings.HasPrefix(base, "contents-")
}

var immutableExts = []string{
	".tar.gz",
	".tar.xz",
	".tar.bz2",
	".tar.zst",
	".deb",
	".udeb",
	".ddeb",
	".whl",
	".tgz",
	".txz",
	".zip",
	".rpm",
	".apk",
	".crate",
	".jar",
}

func isImmutablePath(p string) bool {
	lower := strings.ToLower(p)
	if strings.Contains(lower, "/by-hash/") {
		return true
	}
	for _, ext := range immutableExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func computeCacheMeta(reqPath string, hdr http.Header, now time.Time, defaultTTL time.Duration) (cacheMeta, bool) {
	if hasWildcardVary(hdr) {
		return cacheMeta{}, false
	}
	ccVals := hdr.Values("Cache-Control")
	cc := parseCacheControl(ccVals)
	if cc.noStore || cc.private {
		return cacheMeta{}, false
	}

	meta := cacheMeta{
		ContentType:  hdr.Get("Content-Type"),
		ETag:         hdr.Get("ETag"),
		LastModified: hdr.Get("Last-Modified"),
		CacheControl: strings.Join(ccVals, ", "),
		FetchedAt:    now,
	}

	switch {
	case cc.noCache:
		meta.ExpiresAt = now
	case cc.hasSMax:
		meta.ExpiresAt = now.Add(cc.sMaxAge)
	case cc.hasMaxAge:
		meta.ExpiresAt = now.Add(cc.maxAge)
	case cc.immutable:
		meta.Immutable = true
	case hdr.Get("Expires") != "":
		if exp, err := http.ParseTime(hdr.Get("Expires")); err == nil {
			meta.ExpiresAt = exp
		} else {
			meta.ExpiresAt = now
		}
	case isMutablePath(reqPath):
		meta.ExpiresAt = now.Add(defaultTTL)
	case isImmutablePath(reqPath):
		meta.Immutable = true
	default:
		meta.ExpiresAt = now.Add(defaultTTL)
	}

	return meta, true
}

func mergeRevalidationHeaders(old cacheMeta, respHdr http.Header) http.Header {
	merged := make(http.Header)
	if old.ContentType != "" {
		merged.Set("Content-Type", old.ContentType)
	}
	if old.ETag != "" {
		merged.Set("ETag", old.ETag)
	}
	if old.LastModified != "" {
		merged.Set("Last-Modified", old.LastModified)
	}
	if old.CacheControl != "" {
		merged.Set("Cache-Control", old.CacheControl)
	}
	for _, key := range []string{"Content-Type", "ETag", "Last-Modified", "Expires", "Vary"} {
		if v := respHdr.Get(key); v != "" {
			merged.Set(key, v)
		}
	}
	if cc := respHdr.Values("Cache-Control"); len(cc) > 0 {
		merged["Cache-Control"] = append([]string(nil), cc...)
	}
	return merged
}
