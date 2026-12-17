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

// Package ocicache implements a read-only OCI Distribution Spec pull-through
// cache handler on top of pkg/pullthrough.
package ocicache

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
	"k8s.io/klog/v2"
)

const (
	defaultTagTTL       = 5 * time.Minute
	defaultFetchTimeout = 10 * time.Minute
	maxErrorBodyBytes   = 64 << 10
)

var (
	errStreamDirect = errors.New("stream response directly")
	repoNameRe      = regexp.MustCompile(`^[a-zA-Z0-9]+([._-]+[a-zA-Z0-9]+)*(/[a-zA-Z0-9]+([._-]+[a-zA-Z0-9]+)*)*$`)
	sha256DigestRe  = regexp.MustCompile(`^sha256:[0-9a-fA-F]{64}$`)
	tagRe           = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
)

// Config configures the OCI registry pull-through cache handler.
type Config struct {
	// AllowedHosts is the fail-closed host allowlist enforced by ReadOnlyMiddleware.
	AllowedHosts *pullthrough.Allowlist

	// Store persists cached blobs and manifests with framed metadata.
	Store pullthrough.Store

	// TagTTL controls how long mutable tag manifests remain fresh before revalidation.
	// TagTTL == 0 revalidates tag manifests on every request while keeping immutable
	// blobs and digest manifests cached indefinitely.
	TagTTL time.Duration

	// UpstreamScheme is the scheme ("http" or "https") used for upstream registry fetches.
	UpstreamScheme string

	// Client configures the SSRF-safe HTTP client used for upstream requests.
	Client pullthrough.ClientConfig
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	c.TagTTL = defaultTagTTL
	c.UpstreamScheme = "https"
	c.Client.InitDefaults()
}

type routeKind int

const (
	routePassthrough routeKind = iota
	routeBlob
	routeDigestManifest
	routeTagManifest
)

type fetchResult struct {
	status int
	header http.Header
	body   []byte
}

// Handler is a read-only OCI Distribution Spec pull-through cache handler.
type Handler struct {
	cfg     Config
	handler http.Handler
	client  *http.Client
	now     func() time.Time
	flights pullthrough.Singleflight[fetchResult]
}

// NewHandler creates a new OCI pull-through cache handler.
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
	if cfg.TagTTL < 0 {
		return nil, fmt.Errorf("tag TTL must be non-negative, got %v", cfg.TagTTL)
	}
	h := &Handler{
		cfg:     cfg,
		client:  pullthrough.NewClient(cfg.Client),
		now:     time.Now,
		flights: pullthrough.Singleflight[fetchResult]{Timeout: defaultFetchTimeout},
	}
	h.handler = cfg.AllowedHosts.ReadOnlyMiddleware(http.HandlerFunc(h.serveAllowed))
	return h, nil
}

// ServeHTTP handles read-only OCI registry requests forwarded with their original Host header.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.handler.ServeHTTP(w, r)
}

// serveAllowed routes an allowlisted GET or HEAD request to cached OCI blob or
// manifest serving, or directly to upstream via pullthrough.ProxyDirect.
//
// Requests are classified directly with classifyPath rather than via
// http.ServeMux because ServeMux cleans paths containing ".", "..", or "//"
// and emits synthetic 301 redirects before the handler runs; non-canonical and
// traversal paths should instead pass straight through to upstream unchanged.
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

	path := r.URL.EscapedPath()
	target := h.cfg.UpstreamScheme + "://" + host + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
		pullthrough.ProxyDirect(w, r, h.client, target, true)
		return
	}

	kind, digest := classifyPath(path)
	if kind == routePassthrough {
		pullthrough.ProxyDirect(w, r, h.client, target, true)
		return
	}

	key := cacheKey(kind, host, path, r.Header.Values("Accept"))
	if h.serveCached(w, r, key, kind, false) {
		return
	}
	if r.Method == http.MethodHead {
		// Proxy HEAD misses directly so a HEAD check does not trigger a full GET download.
		pullthrough.ProxyDirect(w, r, h.client, target, true)
		return
	}

	// Scope singleflight by Authorization presence so unauthenticated 401
	// challenges and authenticated 200 pulls do not coalesce into one flight.
	flightKey := key
	if r.Header.Get("Authorization") != "" {
		flightKey += "\x00auth"
	}
	reqHeaders := make(http.Header, 3)
	for _, k := range []string{"Authorization", "Accept", "User-Agent"} {
		if vals := r.Header.Values(k); len(vals) > 0 {
			reqHeaders[k] = slices.Clone(vals)
		}
	}

	res, err := h.flights.Do(r.Context(), flightKey, func(fetchCtx context.Context) (fetchResult, error) {
		return h.fetchAndCache(fetchCtx, key, target, kind, digest, reqHeaders)
	})
	if err != nil {
		if errors.Is(err, diskcache.ErrTooLarge) || errors.Is(err, errStreamDirect) {
			pullthrough.ProxyDirect(w, r, h.client, target, true)
			return
		}
		if r.Context().Err() == nil {
			klog.FromContext(r.Context()).Error(err, "upstream fetch failed")
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if res.status == http.StatusOK {
		// Fall back to direct proxying if the entry was evicted between Write and Open.
		if !h.serveCached(w, r, key, kind, true) {
			pullthrough.ProxyDirect(w, r, h.client, target, true)
		}
		return
	}
	pullthrough.CopyHeaders(w.Header(), res.header)
	w.Header().Set(pullthrough.CacheHeader, pullthrough.CacheBypass)
	w.WriteHeader(res.status)
	if _, err := w.Write(res.body); err != nil {
		klog.FromContext(r.Context()).Error(err, "writing upstream error response")
	}
}

func (h *Handler) isFresh(modTime time.Time, kind routeKind) bool {
	return kind != routeTagManifest || (h.cfg.TagTTL > 0 && h.now().Sub(modTime) < h.cfg.TagTTL)
}

// serveCached serves key from Store if present and fresh (or when ignoreTTL is
// true, immediately after a fill/revalidation including when TagTTL == 0).
// HEAD uses Store.Stat to avoid opening the cached body stream.
func (h *Handler) serveCached(w http.ResponseWriter, r *http.Request, key string, kind routeKind, ignoreTTL bool) bool {
	var meta pullthrough.Meta
	var entry pullthrough.Entry
	var err error
	if r.Method == http.MethodHead {
		entry, err = h.cfg.Store.Stat(r.Context(), key, &meta)
	} else if e, openErr := h.cfg.Store.Open(r.Context(), key, &meta); openErr == nil {
		defer closeLogged(r.Context(), e.Body)
		entry = *e
	} else {
		err = openErr
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && r.Context().Err() == nil {
			klog.FromContext(r.Context()).Error(err, "opening cached entry")
		}
		return false
	}
	if !ignoreTTL && !h.isFresh(entry.ModTime, kind) {
		return false
	}
	if ignoreTTL {
		w.Header().Set(pullthrough.CacheHeader, pullthrough.CacheMiss)
	}
	pullthrough.ServeEntry(w, r, meta, entry)
	return true
}

// fetchAndCache populates or revalidates key in Store via an upstream GET.
func (h *Handler) fetchAndCache(ctx context.Context, key, target string, kind routeKind, digest string, reqHeaders http.Header) (fetchResult, error) {
	var staleEntry *pullthrough.Entry
	var staleMeta pullthrough.Meta
	// Open stale tag manifests to revalidate with If-None-Match and rewrite the
	// body on 304; immutable routes only need a Stat check.
	if kind == routeTagManifest {
		if entry, err := h.cfg.Store.Open(ctx, key, &staleMeta); err != nil {
			if !errors.Is(err, os.ErrNotExist) && ctx.Err() == nil {
				klog.FromContext(ctx).Error(err, "opening cached entry")
			}
		} else if h.isFresh(entry.ModTime, kind) {
			closeLogged(ctx, entry.Body)
			return fetchResult{status: http.StatusOK}, nil
		} else {
			staleEntry = entry
			defer closeLogged(ctx, staleEntry.Body)
		}
	} else if _, err := h.cfg.Store.Stat(ctx, key, nil); err == nil {
		return fetchResult{status: http.StatusOK}, nil
	} else if !errors.Is(err, os.ErrNotExist) && ctx.Err() == nil {
		klog.FromContext(ctx).Error(err, "checking cached entry")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fetchResult{}, err
	}
	req.Header = reqHeaders
	if staleEntry != nil {
		// Fall back to quoted Docker-Content-Digest when ETag is absent.
		if etag := staleMeta.Headers.Get("ETag"); etag != "" {
			req.Header.Set("If-None-Match", etag)
		} else if d := staleMeta.Headers.Get("Docker-Content-Digest"); d != "" {
			req.Header.Set("If-None-Match", `"`+d+`"`)
		}
	}

	resp, err := h.client.Do(req)
	if err != nil {
		return fetchResult{}, err
	}
	defer closeLogged(ctx, resp.Body)

	if resp.StatusCode == http.StatusNotModified && staleEntry != nil {
		// Rewrite the cached body with merged 304 headers to refresh ModTime/TTL and metadata.
		merged := mergeMeta(staleMeta, resp.Header, kind, digest)
		return fetchResult{status: http.StatusOK}, h.cfg.Store.Write(ctx, key, merged, staleEntry.Body, staleEntry.Size, h.now())
	}
	if resp.StatusCode != http.StatusOK {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes+1))
		if err != nil {
			return fetchResult{}, err
		}
		if len(body) > maxErrorBodyBytes {
			// Bound buffered error memory in singleflight; stream larger responses directly.
			return fetchResult{}, errStreamDirect
		}
		return fetchResult{status: resp.StatusCode, header: resp.Header.Clone(), body: body}, nil
	}

	meta := mergeMeta(pullthrough.Meta{}, resp.Header, kind, digest)
	return fetchResult{status: http.StatusOK}, h.cfg.Store.Write(ctx, key, meta, resp.Body, resp.ContentLength, h.now())
}

// classifyPath classifies canonical OCI v2 blob and manifest paths, returning
// routePassthrough for other or non-canonical paths.
func classifyPath(p string) (routeKind, string) {
	rest, ok := strings.CutPrefix(p, "/v2/")
	if !ok {
		return routePassthrough, ""
	}
	i := strings.LastIndex(rest, "/")
	if i <= 0 || i == len(rest)-1 {
		return routePassthrough, ""
	}
	before, ref := rest[:i], rest[i+1:]
	if name, ok := strings.CutSuffix(before, "/blobs"); ok && repoNameRe.MatchString(name) && sha256DigestRe.MatchString(ref) {
		return routeBlob, ref
	}
	if name, ok := strings.CutSuffix(before, "/manifests"); ok && repoNameRe.MatchString(name) {
		if sha256DigestRe.MatchString(ref) {
			return routeDigestManifest, ref
		}
		if tagRe.MatchString(ref) {
			return routeTagManifest, ""
		}
	}
	return routePassthrough, ""
}

// cacheKey builds a cache key scoped to route kind, host, and path, plus
// normalized Accept media types for tag manifests.
func cacheKey(kind routeKind, host, path string, accept []string) string {
	if kind != routeTagManifest {
		return fmt.Sprintf("%d\x00%s\x00%s", kind, host, path)
	}
	var parts []string
	for _, v := range accept {
		for item := range strings.SplitSeq(v, ",") {
			if s := strings.TrimSpace(item); s != "" {
				parts = append(parts, strings.ToLower(s))
			}
		}
	}
	slices.Sort(parts)
	return fmt.Sprintf("%d\x00%s\x00%s\x00%s", kind, host, path, strings.Join(slices.Compact(parts), ","))
}

// mergeMeta merges sanitized upstream headers into base metadata, stripping
// framing headers (Content-Length, Content-Range, Accept-Ranges) so
// http.ServeContent computes them from the stored body and backfilling missing
// blob Content-Type and digest-addressed Docker-Content-Digest.
func mergeMeta(base pullthrough.Meta, hdr http.Header, kind routeKind, digest string) pullthrough.Meta {
	merged := base.Headers.Clone()
	if merged == nil {
		merged = make(http.Header)
	}
	incoming := make(http.Header)
	pullthrough.CopyHeaders(incoming, hdr)
	incoming.Del("Content-Length")
	incoming.Del("Content-Range")
	incoming.Del("Accept-Ranges")
	for k, vals := range incoming {
		merged[k] = vals
	}
	if merged.Get("Content-Type") == "" && kind == routeBlob {
		merged.Set("Content-Type", "application/octet-stream")
	}
	if merged.Get("Docker-Content-Digest") == "" && digest != "" {
		merged.Set("Docker-Content-Digest", digest)
	}
	return pullthrough.Meta{Headers: merged}
}

func closeLogged(ctx context.Context, c io.Closer) {
	if err := c.Close(); err != nil {
		klog.FromContext(ctx).Error(err, "closing body")
	}
}
