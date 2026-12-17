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

// Package hfcache implements a pull-through HTTP cache handler for Hugging Face
// Hub /resolve/ ref metadata and content-addressed blobs on top of pkg/pullthrough.
package hfcache

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gke-labs/service-portals/pkg/pullthrough"
	"k8s.io/klog/v2"
)

// Config configures the Hugging Face Hub pull-through cache handler.
type Config struct {
	// AllowedHosts is the fail-closed host allowlist enforced by ReadOnlyMiddleware.
	AllowedHosts *pullthrough.Allowlist

	// Store persists cached ref metadata and content-addressed blob entries.
	Store pullthrough.Store

	// RefTTL controls how long mutable refs (branches, tags, PR refs) remain fresh.
	// RefTTL == 0 revalidates mutable refs on every request while keeping 40-hex
	// commit SHA revisions cached immutably.
	RefTTL time.Duration

	// UpstreamScheme is the scheme ("http" or "https") used for upstream Hub fetches.
	UpstreamScheme string

	// Client configures the SSRF-safe HTTP client used for upstream requests.
	Client pullthrough.ClientConfig
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	c.RefTTL = 5 * time.Minute
	c.UpstreamScheme = "https"
	c.Client.InitDefaults()
}

// refMeta is the JSON metadata stored in pullthrough.Store for a resolved Hub file.
type refMeta struct {
	Size    int64       `json:"size"`
	Headers http.Header `json:"headers,omitempty"`
	entry   pullthrough.Entry
	missed  bool
}

type refMetaKey struct{}

// blobStore wraps pullthrough.Store to overlay per-request sanitized ref headers
// onto cached blob opens. Stored blobs carry empty metadata (cleared by
// PrepareMeta) so identical content shared across paths or commits is reused
// without cross-file Content-Type bleed or stale X-Repo-Commit values.
type blobStore struct {
	pullthrough.Store
}

// Open delegates to the underlying store and populates metaOut.Headers with the
// request's resolved refMeta headers when serving via pullthrough.Fetcher.
func (s blobStore) Open(ctx context.Context, key string, metaOut any) (*pullthrough.Entry, error) {
	entry, err := s.Store.Open(ctx, key, metaOut)
	if err != nil {
		return nil, err
	}

	if ref, ok := ctx.Value(refMetaKey{}).(*refMeta); ok {
		if meta, ok := metaOut.(*pullthrough.Meta); ok {
			meta.Headers = ref.Headers
		}
	}

	return entry, nil
}

// Handler is a Hugging Face Hub pull-through cache handler.
type Handler struct {
	cfg        Config
	handler    http.Handler
	client     *http.Client
	fetcher    pullthrough.Fetcher
	now        func() time.Time
	refFlights pullthrough.Singleflight[*refMeta]
}

// NewHandler creates a new Hugging Face Hub pull-through cache handler.
// Callers should call cfg.InitDefaults() before overriding fields.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Store == nil {
		return nil, errors.New("cache store is required")
	}
	if cfg.AllowedHosts == nil {
		return nil, errors.New("allowed hosts allowlist is required")
	}

	cfg.UpstreamScheme = strings.ToLower(cfg.UpstreamScheme)
	if cfg.UpstreamScheme != "http" && cfg.UpstreamScheme != "https" {
		return nil, fmt.Errorf("invalid upstream scheme %q", cfg.UpstreamScheme)
	}
	if cfg.RefTTL < 0 {
		return nil, fmt.Errorf("ref TTL must be non-negative, got %v", cfg.RefTTL)
	}

	client := pullthrough.NewClient(cfg.Client)
	h := &Handler{
		cfg:    cfg,
		client: client,
		fetcher: pullthrough.Fetcher{
			Store:  blobStore{Store: cfg.Store},
			Client: client,
			// Strip upstream CDN/Hub headers from persisted blob metadata; per-request
			// sanitized headers from refMeta are overlaid in blobStore.Open instead.
			PrepareMeta: func(m *pullthrough.Meta, _ *http.Response) {
				m.Headers = nil
			},
		},
		now: time.Now,
	}
	h.handler = cfg.AllowedHosts.ReadOnlyMiddleware(http.HandlerFunc(h.serveAllowed))
	return h, nil
}

// ServeHTTP handles read-only Hugging Face Hub requests forwarded with their original Host header.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.handler.ServeHTTP(w, r)
}

// serveAllowed routes an allowlisted GET or HEAD request to cached /resolve/
// ref and blob serving, or directly to upstream via pullthrough.ProxyDirect.
//
// Requests are parsed directly with parseResolve rather than via http.ServeMux
// because ServeMux cleans paths containing ".", "..", or "//" and emits
// synthetic 301 redirects before the handler runs; non-canonical and traversal
// paths should instead pass straight through to upstream unchanged.
func (h *Handler) serveAllowed(w http.ResponseWriter, r *http.Request) {
	if r.URL.Opaque != "" || !strings.HasPrefix(r.URL.Path, "/") {
		http.Error(w, "invalid request path", http.StatusBadRequest)
		return
	}

	host := strings.ToLower(r.Host)
	if hostname, port, ok := strings.Cut(host, ":"); ok {
		defaultHTTPS := h.cfg.UpstreamScheme == "https" && port == "443"
		defaultHTTP := h.cfg.UpstreamScheme == "http" && port == "80"
		if defaultHTTPS || defaultHTTP {
			host = hostname
		}
	}

	escapedPath := r.URL.EscapedPath()
	target := h.cfg.UpstreamScheme + "://" + host + escapedPath
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
		pullthrough.ProxyDirect(w, r, h.client, target, false)
		return
	}

	// Authenticated requests (private/gated repos) bypass the shared cache and
	// proxy directly so redirects and Hub headers are preserved.
	if pullthrough.HasAuth(r) {
		pullthrough.ProxyDirect(w, r, h.client, target, false)
		return
	}

	repoPrefix, rev, filePath, ok := parseResolve(escapedPath)
	if !ok {
		pullthrough.ProxyDirect(w, r, h.client, target, false)
		return
	}

	ref, err := h.resolveRef(r.Context(), host, repoPrefix, rev, filePath, target)
	if err != nil {
		if r.Context().Err() == nil {
			klog.FromContext(r.Context()).Error(err, "resolving ref metadata")
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if ref == nil {
		pullthrough.ProxyDirect(w, r, h.client, target, false)
		return
	}

	if r.Method == http.MethodHead {
		meta := pullthrough.Meta{Headers: ref.Headers}
		entry := ref.entry
		entry.Size = ref.Size
		if ref.missed {
			w.Header().Set(pullthrough.CacheHeader, pullthrough.CacheMiss)
		}
		pullthrough.ServeEntry(w, r, meta, entry)
		return
	}

	commit, ok := parseCommitSHA(ref.Headers.Get("X-Repo-Commit"))
	if !ok {
		pullthrough.ProxyDirect(w, r, h.client, target, false)
		return
	}

	// Fetch blobs via the validated 40-hex commit-pinned URL rather than the
	// caller's mutable ref URL so a moving branch cannot poison an immutable
	// blob cache entry between HEAD resolution and GET download.
	pinnedTarget := h.cfg.UpstreamScheme + "://" + host + "/" + repoPrefix + "/resolve/" + commit + "/" + filePath
	key := blobCacheKey(host, repoPrefix, commit, filePath, strongETag(ref.Headers.Get("ETag")))
	blobReq := r.WithContext(context.WithValue(r.Context(), refMetaKey{}, ref))
	h.fetcher.Serve(w, blobReq, key, pinnedTarget)
}

// blobCacheKey builds an immutable content-addressed cache key scoped to host
// and repository. When a strong ETag is present it keys by ETag so identical
// files across commits or paths deduplicate; otherwise it falls back to the
// validated commit SHA and file path.
func blobCacheKey(host, repoPrefix, commit, filePath, etag string) string {
	if etag != "" {
		return "blob\x00etag\x00" + host + "\x00" + repoPrefix + "\x00" + etag
	}
	return "blob\x00commit\x00" + host + "\x00" + repoPrefix + "\x00" + commit + "\x00" + filePath
}

// resolveRef looks up cached metadata for a /resolve/ path or coalesces a single
// upstream HEAD fetch across concurrent callers via pullthrough.Singleflight.
// 40-hex commit SHA revisions are normalized lowercase and cached immutably;
// mutable refs (such as "main" or "refs%2Fpr%2F1") expire after RefTTL.
func (h *Handler) resolveRef(ctx context.Context, host, repoPrefix, rev, filePath, target string) (*refMeta, error) {
	sha, immutable := parseCommitSHA(rev)
	keyRev := cmp.Or(sha, rev)
	key := "ref\x00" + host + "\x00" + repoPrefix + "\x00" + keyRev + "\x00" + filePath

	if ref, ok := h.cachedRef(ctx, key, immutable); ok {
		return ref, nil
	}

	return h.refFlights.Do(ctx, key, func(fetchCtx context.Context) (*refMeta, error) {
		if ref, ok := h.cachedRef(fetchCtx, key, immutable); ok {
			return ref, nil
		}
		return h.fetchRef(fetchCtx, key, target, immutable)
	})
}

// cachedRef returns a valid, fresh cached refMeta entry from Store if present.
// When RefTTL == 0, mutable refs always miss so they revalidate upstream on
// every request, while immutable 40-hex commit SHAs remain cached indefinitely.
func (h *Handler) cachedRef(ctx context.Context, key string, immutable bool) (*refMeta, bool) {
	if !immutable && h.cfg.RefTTL == 0 {
		return nil, false
	}

	var meta refMeta
	entry, err := h.cfg.Store.Stat(ctx, key, &meta)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && ctx.Err() == nil {
			klog.FromContext(ctx).Error(err, "reading cached ref")
		}
		return nil, false
	}

	if !immutable && h.now().Sub(entry.ModTime) >= h.cfg.RefTTL {
		return nil, false
	}
	if _, ok := parseCommitSHA(meta.Headers.Get("X-Repo-Commit")); !ok {
		return nil, false
	}
	if meta.Size < 0 {
		return nil, false
	}
	meta.entry = entry

	return &meta, true
}

// fetchRef resolves metadata for a /resolve/ target via an upstream HEAD request.
// It returns (nil, nil) when the upstream response is not cacheable so the caller
// can proxy it directly to the client with original status and headers intact.
func (h *Handler) fetchRef(ctx context.Context, key, target string, immutable bool) (*refMeta, error) {
	// Shallow-copy the client with redirects disabled so HEAD resolution inspects
	// the Hub's metadata headers directly and never hits ephemeral signed CDN URLs.
	noRedirect := *h.client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return nil, err
	}

	resp, err := noRedirect.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			klog.FromContext(ctx).Error(err, "closing upstream body")
		}
	}()

	isOK := resp.StatusCode == http.StatusOK
	isRedirect := resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect
	if !isOK && !isRedirect {
		return nil, nil
	}

	// pullthrough.Cacheable checks RFC 9111 directives for 200 responses; check
	// a shallow copy with 200 so 302/307 Hub redirects still honor Cache-Control.
	check := *resp
	check.StatusCode = http.StatusOK
	if !pullthrough.Cacheable(&check) {
		return nil, nil
	}

	// Require a validated 40-hex commit SHA before caching so a mutable ref with
	// a missing or malformed commit header cannot poison commit-pinned entries.
	commit, ok := parseCommitSHA(resp.Header.Get("X-Repo-Commit"))
	if !ok {
		return nil, nil
	}

	// On 302/307 redirects, only trust X-Linked-Size and X-Linked-ETag: the
	// redirect's own Content-Length is the redirect body size and its ETag is
	// the LFS pointer's SHA-1 rather than the linked blob's SHA-256.
	size := int64(-1)
	if raw := strings.TrimSpace(resp.Header.Get("X-Linked-Size")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, nil
		}
		size = parsed
	} else if isOK {
		size = resp.ContentLength
	}
	if size < 0 {
		return nil, nil
	}

	rawETag := strings.TrimSpace(resp.Header.Get("X-Linked-ETag"))
	if rawETag == "" && isOK {
		rawETag = resp.Header.Get("ETag")
	}

	// Build cached headers from a strict allowlist rather than copying upstream
	// headers. Omitting Location prevents clients from chasing ephemeral CDN URLs,
	// omitting Set-Cookie prevents session leakage across callers, and omitting
	// X-Xet-* and Link prevents huggingface_hub from switching to Xet CAS downloads.
	hdr := http.Header{
		"X-Repo-Commit": {commit},
		"Content-Type":  {"application/octet-stream"},
	}
	if isOK {
		hdr.Set("Content-Type", cmp.Or(resp.Header.Get("Content-Type"), "application/octet-stream"))
		if lm := resp.Header.Get("Last-Modified"); lm != "" {
			hdr.Set("Last-Modified", lm)
		}
	}
	if etag := strongETag(rawETag); etag != "" {
		hdr.Set("ETag", etag)
	}

	ref := &refMeta{
		Size:    size,
		Headers: hdr,
		missed:  true,
	}

	// Persist immutable commit SHAs even when RefTTL == 0; skip writing mutable
	// refs when RefTTL == 0 since they must revalidate on every request.
	if immutable || h.cfg.RefTTL > 0 {
		if err := h.cfg.Store.Write(ctx, key, ref, nil, 0, h.now()); err != nil {
			klog.FromContext(ctx).Error(err, "writing cached ref")
		}
	}

	return ref, nil
}

// parseResolve parses canonical Hugging Face Hub /resolve/ paths of the form:
//   - /{repo}/resolve/{rev}/{path...}
//   - /{org}/{repo}/resolve/{rev}/{path...}
//   - /datasets/{repo-or-org/repo}/resolve/{rev}/{path...}
//   - /spaces/{repo-or-org/repo}/resolve/{rev}/{path...}
//
// Percent-encoded slashes are permitted only in {rev} (e.g. refs%2Fpr%2F1).
// Non-/resolve/ paths (such as /api/...) and non-canonical or traversal paths
// return ok=false so callers proxy them directly to upstream.
func parseResolve(escapedPath string) (string, string, string, bool) {
	rest, ok := strings.CutPrefix(escapedPath, "/")
	if !ok {
		return "", "", "", false
	}

	segs := strings.Split(rest, "/")
	if segs[0] == "api" {
		return "", "", "", false
	}

	// Optional "datasets" or "spaces" namespace prefix precedes the repo name.
	repoStart := 0
	if segs[0] == "datasets" || segs[0] == "spaces" {
		repoStart = 1
	}

	// Repo may be one segment (/{repo}) or two segments (/{org}/{repo}).
	resolveIdx := repoStart + 1
	if resolveIdx < len(segs) && segs[resolveIdx] != "resolve" {
		resolveIdx = repoStart + 2
	}
	if resolveIdx+2 >= len(segs) || segs[repoStart] == "resolve" || segs[resolveIdx] != "resolve" {
		return "", "", "", false
	}

	for i := repoStart; i < len(segs); i++ {
		if i == resolveIdx {
			continue
		}
		allowEncodedSlash := i == resolveIdx+1
		if !isValidSegment(segs[i], allowEncodedSlash) {
			return "", "", "", false
		}
	}

	repoPrefix := strings.Join(segs[:resolveIdx], "/")
	rev := segs[resolveIdx+1]
	filePath := strings.Join(segs[resolveIdx+2:], "/")
	return repoPrefix, rev, filePath, true
}

// isValidSegment rejects empty, malformed, NUL/backslash-containing, and "."/".."
// dot segments (including percent-encoded forms). Encoded slashes are allowed
// only when allowSlash is true (for branch/PR revisions like refs%2Fpr%2F1).
func isValidSegment(seg string, allowSlash bool) bool {
	if seg == "" {
		return false
	}

	unescaped, err := url.PathUnescape(seg)
	if err != nil || unescaped == "" {
		return false
	}
	if !allowSlash && strings.Contains(unescaped, "/") {
		return false
	}
	if strings.ContainsFunc(unescaped, func(r rune) bool { return r == 0 || r == '\\' }) {
		return false
	}

	for part := range strings.SplitSeq(unescaped, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}

	return true
}

// parseCommitSHA validates that s is a 40-character hexadecimal Git commit SHA
// and returns its canonical lowercase form.
func parseCommitSHA(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) != 40 {
		return "", false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", false
	}
	return strings.ToLower(s), true
}

// strongETag returns s if it is a valid RFC 9110 strong entity-tag (quoted,
// non-empty, no W/ prefix, and no embedded quotes or control characters).
func strongETag(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 3 || s[0] != '"' || s[len(s)-1] != '"' {
		return ""
	}
	inner := s[1 : len(s)-1]
	if strings.ContainsFunc(inner, func(r rune) bool { return r == '"' || r < 0x20 || r == 0x7f }) {
		return ""
	}
	return s
}
