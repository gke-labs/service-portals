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
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
	"k8s.io/klog/v2"
)

const (
	defaultTTL          = 5 * time.Minute
	defaultFetchTimeout = 5 * time.Minute
	maxTTLSeconds       = 100 * 365 * 24 * 3600
)

var (
	errObjectTooLarge = errors.New("object exceeds max object bytes")
	passRespHeaders   = []string{
		"Accept-Ranges", "Cache-Control", "Content-Encoding", "Content-Length",
		"Content-Range", "Content-Type", "ETag", "Last-Modified", "Retry-After", "WWW-Authenticate",
	}
)

// Config configures the pull-through HTTP cache handler.
type Config struct {
	DefaultTTL     time.Duration
	MaxObjectBytes int64
	Client         pullthrough.ClientConfig
	UpstreamScheme string
	AllowedHosts   *pullthrough.Allowlist
	PlainHTTPHosts *pullthrough.Allowlist
	Cache          *diskcache.Cache
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	c.DefaultTTL = defaultTTL
	c.MaxObjectBytes = 0
	c.Client.InitDefaults()
	c.UpstreamScheme = "https"
}

type entryMeta struct {
	ContentType  string    `json:"content_type,omitempty"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	Immutable    bool      `json:"immutable,omitempty"`
}

type flight struct {
	done       chan struct{}
	directResp chan *http.Response
	leaderDone chan struct{}
	cached     bool
	err        error
}

// Handler is a pull-through HTTP cache backed by diskcache.
type Handler struct {
	cfg          Config
	client       *http.Client
	now          func() time.Time
	fetchTimeout time.Duration

	mu       sync.Mutex
	inflight map[string]*flight
}

// NewHandler creates a new pull-through HTTP cache handler.
// Callers should call cfg.InitDefaults() before overriding fields.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Cache == nil {
		return nil, errors.New("cache is required")
	}
	if cfg.AllowedHosts == nil {
		return nil, errors.New("allowed hosts allowlist is required")
	}
	cfg.UpstreamScheme = strings.ToLower(cfg.UpstreamScheme)
	if cfg.UpstreamScheme != "http" && cfg.UpstreamScheme != "https" {
		return nil, fmt.Errorf("invalid upstream scheme %q", cfg.UpstreamScheme)
	}
	if cfg.DefaultTTL < 0 || cfg.MaxObjectBytes < 0 {
		return nil, fmt.Errorf("default TTL (%v) and max object bytes (%d) must be non-negative", cfg.DefaultTTL, cfg.MaxObjectBytes)
	}
	return &Handler{
		cfg:          cfg,
		client:       pullthrough.NewClient(cfg.Client),
		now:          time.Now,
		fetchTimeout: defaultFetchTimeout,
		inflight:     make(map[string]*flight),
	}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.AllowedHosts.Allowed(r.Host) {
		http.Error(w, "host not allowed", http.StatusForbidden)
		return
	}
	scheme := h.cfg.UpstreamScheme
	if h.cfg.PlainHTTPHosts != nil && h.cfg.PlainHTTPHosts.Allowed(r.Host) {
		scheme = "http"
	}
	target := targetURL(scheme, r.Host, r.URL.EscapedPath(), r.URL.RawQuery)
	// Bypass shared cache for authenticated requests (RFC 9111 §3.5).
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		h.proxyDirect(w, r, target)
		return
	}
	if h.serveCached(w, r, target, false) {
		return
	}
	if r.Method == http.MethodHead {
		h.proxyDirect(w, r, target)
		return
	}
	f, directResp, err := h.doFlight(r.Context(), target, r.Header.Clone())
	if directResp != nil {
		defer func() {
			if err := directResp.Body.Close(); err != nil {
				klog.FromContext(r.Context()).Error(err, "closing upstream body")
			}
		}()
		streamResponse(w, r, directResp)
		return
	}
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if f.cached && h.serveCached(w, r, target, true) {
		return
	}
	h.proxyDirect(w, r, target)
}

// serveCached serves key from diskcache if present and fresh (or when ignoreTTL is true), reporting whether it handled the request.
func (h *Handler) serveCached(w http.ResponseWriter, r *http.Request, key string, ignoreTTL bool) bool {
	var meta entryMeta
	entry, err := h.cfg.Cache.OpenFramed(key, &meta)
	if err != nil {
		return false
	}
	defer func() {
		if err := entry.Close(); err != nil {
			klog.FromContext(r.Context()).Error(err, "closing cache entry")
		}
	}()
	if !ignoreTTL && !meta.Immutable && !h.now().Before(meta.ExpiresAt) {
		return false
	}
	setIfNonEmpty(w.Header(), "Content-Type", meta.ContentType)
	setIfNonEmpty(w.Header(), "ETag", meta.ETag)
	var modTime time.Time
	if t, err := http.ParseTime(meta.LastModified); err == nil {
		modTime = t
	} else {
		setIfNonEmpty(w.Header(), "Last-Modified", meta.LastModified)
	}
	http.ServeContent(w, r, "", modTime, entry.Body)
	return true
}

// doFlight deduplicates concurrent upstream fetches for key and waits for the shared cache fill or a direct response handoff.
func (h *Handler) doFlight(ctx context.Context, key string, reqHeaders http.Header) (*flight, *http.Response, error) {
	h.mu.Lock()
	f, ok := h.inflight[key]
	var directCh <-chan *http.Response
	if !ok {
		f = &flight{done: make(chan struct{}), directResp: make(chan *http.Response), leaderDone: make(chan struct{})}
		h.inflight[key] = f
		directCh = f.directResp
		defer close(f.leaderDone)
		go func() {
			defer func() {
				h.mu.Lock()
				delete(h.inflight, key)
				h.mu.Unlock()
				close(f.done)
			}()
			// Detach from leader cancellation so one client disconnect does not abort shared fetches.
			fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), h.fetchTimeout)
			defer cancel()
			h.fetchAndCache(fetchCtx, key, reqHeaders, f)
		}()
	}
	h.mu.Unlock()
	select {
	case resp := <-directCh:
		return f, resp, nil
	case <-f.done:
		return f, nil, f.err
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

// fetchAndCache fetches key from upstream (revalidating stale entries when possible) and caches the response or hands it off directly.
func (h *Handler) fetchAndCache(ctx context.Context, key string, reqHeaders http.Header, f *flight) {
	log := klog.FromContext(ctx)
	var staleMeta entryMeta
	staleEntry, err := h.cfg.Cache.OpenFramed(key, &staleMeta)
	if err == nil {
		if staleMeta.Immutable || h.now().Before(staleMeta.ExpiresAt) {
			if err := staleEntry.Close(); err != nil {
				log.Error(err, "closing cache entry")
			}
			f.cached = true
			return
		}
		if staleMeta.ETag == "" && staleMeta.LastModified == "" {
			if err := staleEntry.Close(); err != nil {
				log.Error(err, "closing cache entry")
			}
			staleEntry = nil
		}
	}
	defer func() {
		if staleEntry != nil {
			if err := staleEntry.Close(); err != nil {
				log.Error(err, "closing stale cache entry")
			}
		}
	}()

	req, err := newUpstreamRequest(ctx, http.MethodGet, key, reqHeaders, false)
	if err != nil {
		f.err = err
		return
	}
	if staleEntry != nil {
		setIfNonEmpty(req.Header, "If-None-Match", staleMeta.ETag)
		setIfNonEmpty(req.Header, "If-Modified-Since", staleMeta.LastModified)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		f.err = err
		return
	}
	if resp.StatusCode == http.StatusNotModified && staleEntry != nil {
		if err := resp.Body.Close(); err != nil {
			log.Error(err, "closing upstream body")
		}
		if expiresAt, immutable, ok := h.computeExpiry(resp.Header); ok {
			refreshed := mergeMeta(staleMeta, resp.Header, expiresAt, immutable)
			if err := h.cfg.Cache.WriteFramed(key, refreshed, staleEntry.Body, staleEntry.BodySize, h.now()); err != nil {
				if !errors.Is(err, diskcache.ErrTooLarge) {
					f.err = err
				}
				return
			}
		}
		f.cached = true
		return
	}
	if staleEntry != nil {
		if err := staleEntry.Close(); err != nil {
			log.Error(err, "closing stale cache entry")
		}
		staleEntry = nil
	}

	expiresAt, immutable, cacheable := h.computeExpiry(resp.Header)
	if resp.StatusCode != http.StatusOK || !cacheable || (h.cfg.MaxObjectBytes > 0 && resp.ContentLength > h.cfg.MaxObjectBytes) {
		handoffDirect(ctx, f, resp)
		return
	}
	limiter := &bodyLimiter{r: resp.Body, limit: h.cfg.MaxObjectBytes}
	writeErr := h.cfg.Cache.WriteFramed(key, mergeMeta(entryMeta{}, resp.Header, expiresAt, immutable), limiter, resp.ContentLength, h.now())
	tooLarge := errors.Is(writeErr, diskcache.ErrTooLarge) || errors.Is(writeErr, errObjectTooLarge)
	if tooLarge && limiter.read == 0 {
		handoffDirect(ctx, f, resp)
		return
	}
	if err := resp.Body.Close(); err != nil {
		log.Error(err, "closing upstream body")
	}
	if writeErr == nil {
		f.cached = true
	} else if !tooLarge {
		f.err = writeErr
	}
}

// handoffDirect passes resp to the flight leader for direct streaming, closing it if the leader has already returned.
func handoffDirect(ctx context.Context, f *flight, resp *http.Response) {
	select {
	case f.directResp <- resp:
	case <-f.leaderDone:
		if err := resp.Body.Close(); err != nil {
			klog.FromContext(ctx).Error(err, "closing upstream body")
		}
	}
}

// proxyDirect forwards r directly to target without using the cache.
func (h *Handler) proxyDirect(w http.ResponseWriter, r *http.Request, target string) {
	req, err := newUpstreamRequest(r.Context(), r.Method, target, r.Header, true)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	resp, err := h.client.Do(req)
	if err != nil {
		if r.Context().Err() == nil {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		}
		return
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			klog.FromContext(r.Context()).Error(err, "closing upstream body")
		}
	}()
	streamResponse(w, r, resp)
}

// streamResponse copies allowed response headers, status, and body from resp to w.
func streamResponse(w http.ResponseWriter, r *http.Request, resp *http.Response) {
	for _, k := range passRespHeaders {
		for _, v := range resp.Header.Values(k) {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		if _, err := io.Copy(w, resp.Body); err != nil {
			klog.FromContext(r.Context()).Error(err, "streaming response")
		}
	}
}

// newUpstreamRequest builds an upstream request forwarding cache-safe headers, plus auth/range/conditional headers when direct is true.
func newUpstreamRequest(ctx context.Context, method, target string, src http.Header, direct bool) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, err
	}
	names := []string{"Accept", "User-Agent"}
	if direct {
		names = append(names, "Authorization", "Cookie", "Range", "If-None-Match", "If-Modified-Since", "If-Range")
	}
	for _, name := range names {
		for _, v := range src.Values(name) {
			if v != "" {
				req.Header.Add(name, v)
			}
		}
	}
	return req, nil
}

// computeExpiry parses Vary, Cache-Control, and Age headers to determine expiry time, immutability, and cacheability.
func (h *Handler) computeExpiry(hdr http.Header) (time.Time, bool, bool) {
	for _, v := range hdr.Values("Vary") {
		if strings.Contains(v, "*") {
			return time.Time{}, false, false
		}
	}
	var noCache, immutable, hasTTL, hasSMax bool
	ttl := h.cfg.DefaultTTL
	for _, v := range hdr.Values("Cache-Control") {
		for _, part := range strings.Split(v, ",") {
			name, val, hasVal := strings.Cut(strings.TrimSpace(part), "=")
			val = strings.Trim(strings.TrimSpace(val), `"`)
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "private":
				return time.Time{}, false, false
			case "no-cache":
				noCache = true
			case "immutable":
				immutable = true
			case "max-age":
				if d, ok := parseTTLSeconds(val); hasVal && !hasSMax && ok {
					hasTTL, ttl = true, d
				}
			case "s-maxage":
				if d, ok := parseTTLSeconds(val); hasVal && ok {
					hasSMax, hasTTL, ttl = true, true, d
				}
			}
		}
	}
	if noCache {
		return h.now(), false, true
	}
	if hasTTL {
		if age, ok := parseTTLSeconds(strings.TrimSpace(hdr.Get("Age"))); ok && age > 0 {
			ttl = max(ttl-age, 0)
		}
		immutable = immutable && ttl > 0
	}
	return h.now().Add(ttl), immutable, true
}

func parseTTLSeconds(s string) (time.Duration, bool) {
	secs, err := strconv.ParseInt(s, 10, 64)
	if err != nil || secs < 0 {
		return 0, false
	}
	return time.Duration(min(secs, maxTTLSeconds)) * time.Second, true
}

func mergeMeta(base entryMeta, hdr http.Header, expiresAt time.Time, immutable bool) entryMeta {
	if v := hdr.Get("Content-Type"); v != "" {
		base.ContentType = v
	}
	if v := hdr.Get("ETag"); v != "" {
		base.ETag = v
	}
	if v := hdr.Get("Last-Modified"); v != "" {
		base.LastModified = v
	}
	base.ExpiresAt, base.Immutable = expiresAt, immutable
	return base
}

// targetURL builds the canonical upstream URL and cache key, normalizing host case and stripping default ports.
func targetURL(scheme, rawHost, escapedPath, rawQuery string) string {
	h := strings.ToLower(rawHost)
	if host, port, ok := strings.Cut(h, ":"); ok && ((scheme == "https" && port == "443") || (scheme == "http" && port == "80")) {
		h = host
	}
	if !strings.HasPrefix(escapedPath, "/") {
		escapedPath = "/" + escapedPath
	}
	if rawQuery != "" {
		return scheme + "://" + h + escapedPath + "?" + rawQuery
	}
	return scheme + "://" + h + escapedPath
}

type bodyLimiter struct {
	r     io.Reader
	limit int64
	read  int64
}

func (l *bodyLimiter) Read(p []byte) (int, error) {
	if l.limit > 0 && int64(len(p)) > l.limit-l.read+1 {
		p = p[:max(l.limit-l.read+1, 0)]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.limit > 0 && l.read > l.limit {
		return n, errObjectTooLarge
	}
	return n, err
}

func setIfNonEmpty(hdr http.Header, k, v string) {
	if v != "" {
		hdr.Set(k, v)
	}
}
