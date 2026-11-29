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

package ocicache

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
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
	AllowedHosts   *pullthrough.Allowlist
	Cache          *diskcache.Cache
	TagTTL         time.Duration
	UpstreamScheme string
	Client         pullthrough.ClientConfig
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

type entryMeta struct {
	ContentType         string `json:"content_type,omitempty"`
	DockerContentDigest string `json:"docker_content_digest,omitempty"`
	ETag                string `json:"etag,omitempty"`
}

type flight struct {
	done   chan struct{}
	status int
	header http.Header
	body   []byte
	err    error
}

// Handler is a read-only OCI Distribution Spec pull-through cache handler.
type Handler struct {
	allowedHosts   *pullthrough.Allowlist
	cache          *diskcache.Cache
	tagTTL         time.Duration
	upstreamScheme string
	client         *http.Client
	now            func() time.Time
	fetchTimeout   time.Duration

	mu       sync.Mutex
	inflight map[string]*flight
}

// NewHandler creates a new OCI pull-through cache handler.
// Callers should call cfg.InitDefaults() before overriding fields.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Cache == nil {
		return nil, errors.New("cache is required")
	}
	if cfg.AllowedHosts == nil {
		return nil, errors.New("allowed hosts allowlist is required")
	}
	if cfg.UpstreamScheme != "http" && cfg.UpstreamScheme != "https" {
		return nil, fmt.Errorf("invalid upstream scheme %q", cfg.UpstreamScheme)
	}
	if cfg.TagTTL < 0 {
		return nil, fmt.Errorf("tag TTL must be non-negative, got %v", cfg.TagTTL)
	}
	return &Handler{
		allowedHosts:   cfg.AllowedHosts,
		cache:          cfg.Cache,
		tagTTL:         cfg.TagTTL,
		upstreamScheme: cfg.UpstreamScheme,
		client:         pullthrough.NewClient(cfg.Client),
		now:            time.Now,
		fetchTimeout:   defaultFetchTimeout,
		inflight:       make(map[string]*flight),
	}, nil
}

// ServeHTTP handles read-only OCI registry requests forwarded with their original Host header.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.allowedHosts.Allowed(r.Host) {
		http.Error(w, "host not allowed", http.StatusForbidden)
		return
	}

	host, path := strings.ToLower(r.Host), r.URL.EscapedPath()
	kind, digest := routePassthrough, ""
	if r.URL.RawQuery == "" {
		kind, digest = classifyPath(path)
	}
	if kind == routePassthrough {
		h.proxyDirect(w, r, host)
		return
	}

	key := cacheKey(kind, host, path, r.Header.Values("Accept"))
	if h.serveCached(w, r, key, kind, false) {
		return
	}
	if r.Method == http.MethodHead {
		h.proxyDirect(w, r, host)
		return
	}

	f, err := h.doFlight(r, key, host, path, kind, digest)
	if err != nil {
		if errors.Is(err, diskcache.ErrTooLarge) || errors.Is(err, errStreamDirect) {
			h.proxyDirect(w, r, host)
			return
		}
		if r.Context().Err() == nil {
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if f.status == http.StatusOK {
		if !h.serveCached(w, r, key, kind, true) {
			h.proxyDirect(w, r, host)
		}
		return
	}
	copyHeaders(w.Header(), f.header)
	w.WriteHeader(f.status)
	_, err = w.Write(f.body)
	logErr("writing upstream error response", err)
}

func (h *Handler) isFresh(modTime time.Time, kind routeKind) bool {
	return kind != routeTagManifest || (h.tagTTL > 0 && h.now().Sub(modTime) < h.tagTTL)
}

func (h *Handler) serveCached(w http.ResponseWriter, r *http.Request, key string, kind routeKind, ignoreTTL bool) bool {
	var meta entryMeta
	entry, err := h.cache.OpenFramed(key, &meta)
	if err != nil {
		logErr("opening cached entry", err)
		return false
	}
	defer func() { logErr("closing cached entry", entry.Close()) }()
	if !ignoreTTL && !h.isFresh(entry.ModTime, kind) {
		return false
	}
	hdr := w.Header()
	hdr.Set("Docker-Distribution-Api-Version", "registry/2.0")
	if meta.ContentType != "" {
		hdr.Set("Content-Type", meta.ContentType)
	}
	if meta.DockerContentDigest != "" {
		hdr.Set("Docker-Content-Digest", meta.DockerContentDigest)
	}
	if meta.ETag != "" {
		hdr.Set("ETag", meta.ETag)
	}
	http.ServeContent(w, r, "", entry.ModTime, entry.Body)
	return true
}

func (h *Handler) doFlight(r *http.Request, key, host, path string, kind routeKind, digest string) (*flight, error) {
	flightKey := key
	if r.Header.Get("Authorization") != "" {
		flightKey += "\x00auth"
	}
	reqHeaders := make(http.Header)
	for _, k := range []string{"Authorization", "Accept", "User-Agent"} {
		if vals := r.Header.Values(k); len(vals) > 0 {
			reqHeaders[k] = slices.Clone(vals)
		}
	}

	h.mu.Lock()
	f, ok := h.inflight[flightKey]
	if !ok {
		f = &flight{done: make(chan struct{})}
		h.inflight[flightKey] = f
		go func() {
			// Detach from leader cancellation so one client disconnect does not abort shared fetches.
			fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), h.fetchTimeout)
			defer cancel()
			f.status, f.header, f.body, f.err = h.fetchAndCache(fetchCtx, key, host, path, kind, digest, reqHeaders)
			h.mu.Lock()
			delete(h.inflight, flightKey)
			h.mu.Unlock()
			close(f.done)
		}()
	}
	h.mu.Unlock()

	select {
	case <-f.done:
		return f, f.err
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
}

func (h *Handler) fetchAndCache(ctx context.Context, key, host, path string, kind routeKind, digest string, reqHeaders http.Header) (int, http.Header, []byte, error) {
	var staleEntry *diskcache.FramedEntry
	var staleMeta entryMeta
	if entry, err := h.cache.OpenFramed(key, &staleMeta); err != nil {
		logErr("opening cached entry", err)
	} else if h.isFresh(entry.ModTime, kind) {
		logErr("closing fresh cache entry", entry.Close())
		return http.StatusOK, nil, nil, nil
	} else {
		staleEntry = entry
		defer func() { logErr("closing stale cache entry", staleEntry.Close()) }()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.upstreamScheme+"://"+host+path, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header = reqHeaders
	if kind == routeTagManifest && staleEntry != nil {
		if staleMeta.ETag != "" {
			req.Header.Set("If-None-Match", staleMeta.ETag)
		} else if staleMeta.DockerContentDigest != "" {
			req.Header.Set("If-None-Match", `"`+staleMeta.DockerContentDigest+`"`)
		}
	}

	resp, err := h.client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { logErr("closing upstream body", resp.Body.Close()) }()

	if resp.StatusCode == http.StatusNotModified && staleEntry != nil {
		merged := mergeMeta(staleMeta, resp.Header, kind, digest)
		return http.StatusOK, nil, nil, h.cache.WriteFramed(key, merged, staleEntry.Body, staleEntry.BodySize, h.now())
	}
	if resp.StatusCode != http.StatusOK {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes+1))
		if err != nil {
			return 0, nil, nil, err
		}
		if len(body) > maxErrorBodyBytes {
			return 0, nil, nil, errStreamDirect
		}
		return resp.StatusCode, resp.Header.Clone(), body, nil
	}

	meta := mergeMeta(entryMeta{}, resp.Header, kind, digest)
	return http.StatusOK, nil, nil, h.cache.WriteFramed(key, meta, resp.Body, resp.ContentLength, h.now())
}

func (h *Handler) proxyDirect(w http.ResponseWriter, r *http.Request, host string) {
	if r.URL.Opaque != "" || !strings.HasPrefix(r.URL.Path, "/") {
		http.Error(w, "invalid request path", http.StatusBadRequest)
		return
	}
	target := (&url.URL{Scheme: h.upstreamScheme, Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}).String()
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, nil)
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}
	copyHeaders(req.Header, r.Header)

	resp, err := h.client.Do(req)
	if err != nil {
		if r.Context().Err() == nil {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		}
		return
	}
	defer func() { logErr("closing upstream body", resp.Body.Close()) }()

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, err := io.Copy(w, resp.Body)
		logErr("streaming response", err)
	}
}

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

func cacheKey(kind routeKind, host, path string, accept []string) string {
	if kind != routeTagManifest {
		return fmt.Sprintf("%d\x00%s\x00%s", kind, host, path)
	}
	var parts []string
	for _, v := range accept {
		for _, item := range strings.Split(v, ",") {
			if s := strings.TrimSpace(item); s != "" {
				parts = append(parts, strings.ToLower(s))
			}
		}
	}
	slices.Sort(parts)
	return fmt.Sprintf("%d\x00%s\x00%s\x00%s", kind, host, path, strings.Join(slices.Compact(parts), ","))
}

func mergeMeta(base entryMeta, hdr http.Header, kind routeKind, digest string) entryMeta {
	if ct := hdr.Get("Content-Type"); ct != "" {
		base.ContentType = ct
	} else if base.ContentType == "" && kind == routeBlob {
		base.ContentType = "application/octet-stream"
	}
	if d := hdr.Get("Docker-Content-Digest"); d != "" {
		base.DockerContentDigest = d
	} else if base.DockerContentDigest == "" && digest != "" {
		base.DockerContentDigest = digest
	}
	if etag := hdr.Get("ETag"); etag != "" {
		base.ETag = etag
	}
	return base
}

func copyHeaders(dst, src http.Header) {
	connTokens := make(map[string]struct{})
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if s := strings.TrimSpace(tok); s != "" {
				connTokens[http.CanonicalHeaderKey(s)] = struct{}{}
			}
		}
	}
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		switch ck {
		case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
			continue
		}
		if _, skip := connTokens[ck]; skip {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func logErr(desc string, err error) {
	if err != nil && !os.IsNotExist(err) {
		log.Printf("ocicache: %s: %v", desc, err)
	}
}
