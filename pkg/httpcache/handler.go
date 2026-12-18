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
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
	"k8s.io/klog/v2"
)

const (
	defaultTTL             = 5 * time.Minute
	defaultMaxStaleIfError = time.Hour
	maxTTLSeconds          = 100 * 365 * 24 * 3600
)

// Config configures the pull-through HTTP cache handler.
type Config struct {
	DefaultTTL     time.Duration
	MaxObjectBytes int64
	Client         pullthrough.ClientConfig
	// Transport optionally overrides the RoundTripper on the upstream HTTP client.
	// When nil, pullthrough.NewClient's default SSRF-safe transport is used.
	Transport        http.RoundTripper
	UpstreamScheme   string
	AllowedHosts     *pullthrough.Allowlist
	PlainHTTPHosts   *pullthrough.Allowlist
	Store            pullthrough.Store
	MatchRule        func(host, escapedPath, rawQuery string) Rule
	DefaultUserAgent string

	// MaxStaleIfError bounds how long past ExpiresAt an expired entry may still
	// be served on upstream 5xx/429 or transport errors. Zero disables stale-if-error.
	MaxStaleIfError time.Duration
	// PathMaxStaleIfError overrides MaxStaleIfError for requests matching a
	// net/http ServeMux host/path pattern (e.g. "/dists/" or "security.debian.org/").
	PathMaxStaleIfError map[string]time.Duration
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	c.DefaultTTL = defaultTTL
	c.MaxStaleIfError = defaultMaxStaleIfError
	c.MaxObjectBytes = 0
	c.Client.InitDefaults()
	c.UpstreamScheme = "https"
}

// entryMeta is the framed JSON metadata persisted in Store alongside a cached body.
type entryMeta struct {
	pullthrough.Meta
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Immutable bool      `json:"immutable,omitempty"`
}

// directStream carries an unread upstream response and its detached cancel func
// from a Singleflight fill back to the flight leader so uncacheable, non-200,
// or pre-rejected oversized responses stream without a second upstream GET.
type directStream struct {
	resp   *http.Response
	cancel context.CancelFunc
}

// leaderClosed is swapped into the handoff pointer once the leader exits so a
// racing fill sees the leader is gone and closes the upstream response itself.
var leaderClosed = new(directStream)

type fetchOutcome uint8

const (
	outcomeBypass fetchOutcome = iota
	outcomeHit
	outcomeMiss
	outcomeStale
)

func (o fetchOutcome) cacheStatus() string {
	switch o {
	case outcomeMiss:
		return pullthrough.CacheMiss
	case outcomeStale:
		return pullthrough.CacheStale
	default:
		return ""
	}
}

// Handler is a pull-through HTTP cache backed by pullthrough.Store.
type Handler struct {
	cfg      Config
	client   *http.Client
	handler  http.Handler
	ruleMux  *http.ServeMux
	staleMux *http.ServeMux
	now      func() time.Time
	flights  pullthrough.Singleflight[fetchOutcome]
}

// NewHandler creates a new pull-through HTTP cache handler.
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
	if cfg.DefaultTTL < 0 || cfg.MaxStaleIfError < 0 || cfg.MaxObjectBytes < 0 {
		return nil, fmt.Errorf("default TTL (%v), max stale-if-error (%v), and max object bytes (%d) must be non-negative", cfg.DefaultTTL, cfg.MaxStaleIfError, cfg.MaxObjectBytes)
	}
	staleMux, err := newStaleMux(cfg.PathMaxStaleIfError)
	if err != nil {
		return nil, err
	}
	cfg.PathMaxStaleIfError = nil

	client := pullthrough.NewClient(cfg.Client)
	if cfg.Transport != nil {
		client.Transport = cfg.Transport
	}
	var ruleMux *http.ServeMux
	if cfg.MatchRule == nil {
		ruleMux = newRuleMux()
	}

	h := &Handler{
		cfg:      cfg,
		client:   client,
		ruleMux:  ruleMux,
		staleMux: staleMux,
		now:      time.Now,
	}
	h.handler = cfg.AllowedHosts.ReadOnlyMiddleware(http.HandlerFunc(h.serveAllowed))
	return h, nil
}

// ServeHTTP handles read-only HTTP requests forwarded with their original Host header.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.handler.ServeHTTP(w, r)
}

func (h *Handler) matchRule(host, escapedPath, rawQuery string) Rule {
	if h.cfg.MatchRule != nil {
		return h.cfg.MatchRule(host, escapedPath, rawQuery)
	}
	return matchRule(h.ruleMux, host, escapedPath, rawQuery)
}

// fillHeaders forwards only Accept and User-Agent on cache fills so Accept-Encoding,
// auth, Range, and conditional headers cannot leak into shared entries.
func (h *Handler) fillHeaders(r *http.Request) http.Header {
	hdr := make(http.Header, 2)
	for _, k := range []string{"Accept", "User-Agent"} {
		if v := r.Header.Values(k); len(v) > 0 {
			hdr[k] = append([]string(nil), v...)
		}
	}
	if h.cfg.DefaultUserAgent != "" && hdr.Get("User-Agent") == "" {
		hdr.Set("User-Agent", h.cfg.DefaultUserAgent)
	}
	return hdr
}

func (h *Handler) proxyDirect(w http.ResponseWriter, r *http.Request, target string) {
	if h.cfg.DefaultUserAgent != "" && r.Header.Get("User-Agent") == "" {
		r = r.Clone(r.Context())
		if r.Header == nil {
			r.Header = make(http.Header, 1)
		}
		r.Header.Set("User-Agent", h.cfg.DefaultUserAgent)
	}
	pullthrough.ProxyDirect(w, r, h.client, target, true)
}

// serveAllowed routes an allowlisted GET or HEAD request through the shared
// cache or directly to upstream via pullthrough.ProxyDirect.
func (h *Handler) serveAllowed(w http.ResponseWriter, r *http.Request) {
	scheme := h.cfg.UpstreamScheme
	if h.cfg.PlainHTTPHosts != nil && h.cfg.PlainHTTPHosts.Allowed(r.Host) {
		scheme = "http"
	}
	host := canonicalHost(scheme, r.Host)
	escapedPath := r.URL.EscapedPath()
	target := targetURL(scheme, host, escapedPath, r.URL.RawQuery)

	rule := h.matchRule(host, escapedPath, r.URL.RawQuery)
	if rule.Deny {
		http.Error(w, "path not allowed", http.StatusForbidden)
		return
	}
	cacheKey := cmp.Or(rule.CacheKey, target)

	// Bypass shared cache for authenticated requests (RFC 9111 §3.5).
	if pullthrough.HasAuth(r) {
		h.proxyDirect(w, r, target)
		return
	}
	if h.serveCached(w, r, cacheKey, false, "") {
		return
	}
	if r.Method == http.MethodHead {
		h.proxyDirect(w, r, target)
		return
	}

	applyStaleRule(h.staleMux, host, r.URL.Path, &rule)
	hdr := h.fillHeaders(r)
	var handoff atomic.Pointer[directStream]
	outcome, err := h.flights.Do(r.Context(), cacheKey, func(fetchCtx context.Context) (fetchOutcome, error) {
		return h.fetchAndCache(fetchCtx, cacheKey, target, hdr, rule, &handoff)
	})

	// Atomically claim any handed-off stream and install leaderClosed so a late
	// fill (e.g. after client disconnect) cannot leave an unclosed response.
	if d := handoff.Swap(leaderClosed); d != nil {
		defer d.cancel()
		if err == nil {
			defer context.AfterFunc(r.Context(), d.cancel)()
			streamResponse(w, r, d.resp)
			return
		}
		closeLogged(r.Context(), d.resp.Body)
	}

	if err != nil {
		if r.Context().Err() == nil {
			klog.FromContext(r.Context()).Error(err, "upstream fetch failed")
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if outcome != outcomeBypass && h.serveCached(w, r, cacheKey, true, outcome.cacheStatus()) {
		return
	}
	h.proxyDirect(w, r, target)
}

// serveCached serves key from Store if present and fresh (or when ignoreTTL is true),
// reporting whether it handled the request. HEAD hits use Store.Stat without opening the body.
// When cacheStatus is non-empty, it overrides X-Service-Portal-Cache on the response.
func (h *Handler) serveCached(w http.ResponseWriter, r *http.Request, key string, ignoreTTL bool, cacheStatus string) bool {
	var meta entryMeta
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
			klog.FromContext(r.Context()).Error(err, "reading cache entry")
		}
		return false
	}

	if !ignoreTTL && !meta.Immutable && !h.now().Before(meta.ExpiresAt) {
		return false
	}
	if cacheStatus != "" {
		w.Header().Set(pullthrough.CacheHeader, cacheStatus)
	}
	pullthrough.ServeEntry(w, r, meta.Meta, entry)
	return true
}

// fetchAndCache fetches target from upstream (revalidating stale entries under
// key when validators exist) and persists cacheable responses, falls back to an
// existing stale entry within the staleness bound on transient upstream errors
// (5xx/429/transport), or hands off an unread uncacheable/oversized response to
// the flight leader.
func (h *Handler) fetchAndCache(ctx context.Context, key, target string, reqHeaders http.Header, rule Rule, handoff *atomic.Pointer[directStream]) (fetchOutcome, error) {
	staleEntry, staleMeta, fresh, canServeStale := h.openStaleForRevalidation(ctx, key, h.maxStaleIfError(rule))
	if fresh {
		return outcomeHit, nil
	}
	defer func() {
		if staleEntry != nil {
			closeLogged(ctx, staleEntry.Body)
		}
	}()

	// Detach reqCtx so a directly handed-off response outlives Singleflight's
	// defer cancel(), while stopTimeout enforces the timeout until handoff.
	reqCtx, reqCancel := context.WithCancel(context.WithoutCancel(ctx))
	stopTimeout := context.AfterFunc(ctx, reqCancel)
	var resp *http.Response
	defer func() {
		if reqCancel != nil {
			stopTimeout()
			if resp != nil {
				closeLogged(ctx, resp.Body)
			}
			reqCancel()
		}
	}()

	req, err := newFillRequest(reqCtx, target, reqHeaders, staleMeta)
	if err != nil {
		return outcomeBypass, err
	}
	if resp, err = h.client.Do(req); err != nil {
		if canServeStale && ctx.Err() == nil {
			klog.FromContext(ctx).Error(err, "upstream revalidation failed, serving stale entry")
			return outcomeStale, nil
		}
		return outcomeBypass, err
	}
	if resp.StatusCode == http.StatusNotModified && staleEntry != nil {
		return h.refreshNotModified(ctx, key, staleEntry, staleMeta, resp, rule)
	}
	if canServeStale && ctx.Err() == nil && canServeStaleStatus(resp.StatusCode) {
		klog.FromContext(ctx).V(1).Info("upstream revalidation returned error status, serving stale entry", "status", resp.StatusCode)
		return outcomeStale, nil
	}
	if staleEntry != nil {
		closeLogged(ctx, staleEntry.Body)
		staleEntry = nil
	}

	cached, canHandoff, err := h.writeResponse(ctx, key, resp, rule)
	if err != nil {
		if canServeStale && ctx.Err() == nil {
			klog.FromContext(ctx).Error(err, "upstream cache fill failed, serving stale entry")
			return outcomeStale, nil
		}
		return outcomeBypass, err
	}
	if cached {
		return outcomeMiss, nil
	}
	if !canHandoff {
		return outcomeBypass, nil
	}

	// !stopTimeout() means ctx expired and canceled reqCancel, aborting handoff.
	if !stopTimeout() {
		return outcomeBypass, ctx.Err()
	}
	// Transfer response/cancel ownership to the leader; clearing resp and
	// reqCancel disables cleanup in defer. On CAS failure the leader already
	// swapped in leaderClosed and exited, so defer cleans up instead.
	if handoff.CompareAndSwap(nil, &directStream{resp, reqCancel}) {
		resp, reqCancel = nil, nil
	}
	return outcomeBypass, nil
}

func (h *Handler) maxStaleIfError(rule Rule) time.Duration {
	if rule.hasMaxStale {
		return rule.maxStaleIfError
	}
	return h.cfg.MaxStaleIfError
}

func canServeStaleStatus(code int) bool {
	return code == http.StatusTooManyRequests || (code >= http.StatusInternalServerError && code <= 599)
}

// openStaleForRevalidation checks Store inside the singleflight for an entry
// that became fresh concurrently or is stale. When stale, it keeps the body
// open only if validators (ETag/Last-Modified) exist for 304 revalidation, and
// reports canServeStale when the entry is within maxStale past ExpiresAt so
// transient upstream errors may serve it without extending ExpiresAt.
func (h *Handler) openStaleForRevalidation(ctx context.Context, key string, maxStale time.Duration) (*pullthrough.Entry, entryMeta, bool, bool) {
	var meta entryMeta
	entry, err := h.cfg.Store.Open(ctx, key, &meta)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && ctx.Err() == nil {
			klog.FromContext(ctx).Error(err, "reading cache entry before fill")
		}
		return nil, entryMeta{}, false, false
	}

	now := h.now()
	if meta.Immutable || now.Before(meta.ExpiresAt) {
		closeLogged(ctx, entry.Body)
		return nil, entryMeta{}, true, false
	}
	canServeStale := maxStale > 0 && !meta.ExpiresAt.IsZero() && now.Sub(meta.ExpiresAt) <= maxStale
	if meta.Headers.Get("ETag") == "" && meta.Headers.Get("Last-Modified") == "" {
		closeLogged(ctx, entry.Body)
		return nil, entryMeta{}, false, canServeStale
	}
	return entry, meta, false, canServeStale
}

// newFillRequest builds the upstream GET for a cache fill, attaching conditional
// revalidation headers when staleMeta carries ETag or Last-Modified validators.
func newFillRequest(ctx context.Context, target string, reqHeaders http.Header, staleMeta entryMeta) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header = reqHeaders
	if etag := staleMeta.Headers.Get("ETag"); etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lm := staleMeta.Headers.Get("Last-Modified"); lm != "" {
		req.Header.Set("If-Modified-Since", lm)
	}
	return req, nil
}

// refreshNotModified updates cached metadata and expiry after an upstream 304
// Not Modified response without re-downloading the body.
func (h *Handler) refreshNotModified(ctx context.Context, key string, staleEntry *pullthrough.Entry, staleMeta entryMeta, resp *http.Response, rule Rule) (fetchOutcome, error) {
	// Check Vary, Cache-Control, and rule invariants on 304 via rule.cacheable with a synthetic 200 status.
	if rule.cacheable(&http.Response{StatusCode: http.StatusOK, Header: resp.Header, Request: resp.Request}) {
		expiresAt, immutable := h.expiryFor(resp.Header, rule)
		refreshed := mergeMeta(staleMeta, resp.Header, expiresAt, immutable)
		if err := h.cfg.Store.Write(ctx, key, refreshed, staleEntry.Body, staleEntry.Size, h.now()); err != nil {
			if errors.Is(err, diskcache.ErrTooLarge) {
				return outcomeBypass, nil
			}
			return outcomeBypass, err
		}
	}
	return outcomeMiss, nil
}

// writeResponse persists a cacheable 200 OK response in Store while enforcing
// MaxObjectBytes, reporting whether it was cached or remains unread for handoff.
func (h *Handler) writeResponse(ctx context.Context, key string, resp *http.Response, rule Rule) (bool, bool, error) {
	if !rule.cacheable(resp) || (h.cfg.MaxObjectBytes > 0 && resp.ContentLength > h.cfg.MaxObjectBytes) {
		return false, true, nil
	}

	expiresAt, immutable := h.expiryFor(resp.Header, rule)
	limiter := &bodyLimiter{r: resp.Body, limit: h.cfg.MaxObjectBytes}
	meta := mergeMeta(entryMeta{}, resp.Header, expiresAt, immutable)
	err := h.cfg.Store.Write(ctx, key, meta, limiter, resp.ContentLength, h.now())
	if !errors.Is(err, diskcache.ErrTooLarge) {
		return err == nil, false, err
	}

	// A partially read oversized body (e.g. chunked) cannot be handed off, so
	// return canHandoff=false to fall back to ProxyDirect; limiter.read == 0
	// means Store rejected ContentLength up front and resp is still untouched.
	return false, limiter.read == 0, nil
}

func (h *Handler) expiryFor(hdr http.Header, rule Rule) (time.Time, bool) {
	if rule.Immutable {
		return time.Time{}, true
	}
	return h.computeExpiry(hdr)
}

// streamResponse copies non-hop-by-hop headers, status, and body from resp to w.
func streamResponse(w http.ResponseWriter, r *http.Request, resp *http.Response) {
	defer closeLogged(r.Context(), resp.Body)
	pullthrough.CopyHeaders(w.Header(), resp.Header)
	w.Header().Set(pullthrough.CacheHeader, pullthrough.CacheBypass)
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		if _, err := io.Copy(w, resp.Body); err != nil {
			klog.FromContext(r.Context()).Error(err, "streaming response")
		}
	}
}

func closeLogged(ctx context.Context, c io.Closer) {
	if err := c.Close(); err != nil {
		klog.FromContext(ctx).Error(err, "closing body")
	}
}

// computeExpiry parses Cache-Control and Age headers to determine expiry time and immutability.
// Callers must verify RFC 9111 cacheability with pullthrough.Cacheable first.
func (h *Handler) computeExpiry(hdr http.Header) (time.Time, bool) {
	var noCache, immutable, hasTTL, hasSMax bool
	ttl := h.cfg.DefaultTTL
	for _, v := range hdr.Values("Cache-Control") {
		for part := range strings.SplitSeq(v, ",") {
			name, val, hasVal := strings.Cut(strings.TrimSpace(part), "=")
			val = strings.Trim(strings.TrimSpace(val), `"`)
			switch strings.ToLower(strings.TrimSpace(name)) {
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
		return h.now(), false
	}
	if hasTTL {
		if age, ok := parseTTLSeconds(strings.TrimSpace(hdr.Get("Age"))); ok && age > 0 {
			ttl = max(ttl-age, 0)
		}
		immutable = immutable && ttl > 0
	}
	return h.now().Add(ttl), immutable
}

func parseTTLSeconds(s string) (time.Duration, bool) {
	secs, err := strconv.ParseInt(s, 10, 64)
	if err != nil || secs < 0 {
		return 0, false
	}
	return time.Duration(min(secs, maxTTLSeconds)) * time.Second, true
}

// mergeMeta updates base with safe representation and validator headers from hdr.
func mergeMeta(base entryMeta, hdr http.Header, expiresAt time.Time, immutable bool) entryMeta {
	merged := base.Headers.Clone()
	if merged == nil {
		merged = make(http.Header)
	}
	// Persist only safe representation/validator headers in the shared cache.
	for _, k := range []string{"Content-Type", "ETag", "Last-Modified"} {
		if v := hdr.Get(k); v != "" {
			merged.Set(k, v)
		}
	}
	return entryMeta{
		Meta:      pullthrough.Meta{Headers: merged},
		ExpiresAt: expiresAt,
		Immutable: immutable,
	}
}

// canonicalHost lowercases rawHost and strips the scheme's default port.
func canonicalHost(scheme, rawHost string) string {
	h := strings.ToLower(rawHost)
	if host, port, ok := strings.Cut(h, ":"); ok && ((scheme == "https" && port == "443") || (scheme == "http" && port == "80")) {
		return host
	}
	return h
}

// targetURL builds the canonical upstream URL and cache key from a canonical host.
func targetURL(scheme, host, escapedPath, rawQuery string) string {
	if !strings.HasPrefix(escapedPath, "/") {
		escapedPath = "/" + escapedPath
	}
	if rawQuery != "" {
		return scheme + "://" + host + escapedPath + "?" + rawQuery
	}
	return scheme + "://" + host + escapedPath
}

// bodyLimiter wraps an upstream body reader to enforce MaxObjectBytes during Store.Write.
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
		return n, diskcache.ErrTooLarge
	}
	return n, err
}
