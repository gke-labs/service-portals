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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
)

const (
	maxAttempts       = 3
	maxRedirects      = 10
	maxErrorBodyBytes = 64 << 10
	maxManifestBytes  = 16 << 20
	ociAPIVersion     = "registry/2.0"
)

// Config configures the OCI registry pull-through cache handler.
type Config struct {
	AllowedRegistries []string
	CacheDir          string
	TagTTL            time.Duration
	MaxCacheBytes     int64
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	var cacheCfg diskcache.Config
	cacheCfg.InitDefaults()
	c.AllowedRegistries = []string{
		"ghcr.io",
		"registry-1.docker.io",
		"registry.k8s.io",
		"gcr.io",
		"quay.io",
		"*.pkg.dev",
	}
	c.TagTTL = 5 * time.Minute
	c.MaxCacheBytes = cacheCfg.MaxBytes
}

type routeKind int

const (
	routePassThrough routeKind = iota
	routeBlob
	routeDigestManifest
	routeTagManifest
)

type route struct {
	kind routeKind
	name string
	ref  string
}

type manifestMeta struct {
	ContentType string `json:"contentType"`
	Digest      string `json:"digest,omitempty"`
	ETag        string `json:"etag,omitempty"`
}

type cachedManifest struct {
	meta    manifestMeta
	body    []byte
	modTime time.Time
}

type flight struct {
	done    chan struct{}
	status  int
	headers http.Header
	body    []byte
	err     error
}

// Handler is an HTTP pull-through cache for read-only OCI registry traffic.
type Handler struct {
	allowed      []string
	cache        *diskcache.Cache
	tagTTL       time.Duration
	client       *http.Client
	upstreamBase func(host string) string
	now          func() time.Time
	retryDelay   time.Duration
	fetchTimeout time.Duration

	mu       sync.Mutex
	inflight map[string]*flight
}

// NewHandler creates a new OCI registry pull-through cache handler.
// Callers should call cfg.InitDefaults() before overriding fields.
func NewHandler(cfg Config) (*Handler, error) {
	if len(cfg.AllowedRegistries) == 0 {
		return nil, errors.New("at least one allowed registry is required")
	}
	if cfg.TagTTL < 0 {
		return nil, fmt.Errorf("tag TTL must be non-negative, got %v", cfg.TagTTL)
	}
	allowed := make([]string, 0, len(cfg.AllowedRegistries))
	for _, raw := range cfg.AllowedRegistries {
		pat, err := normalizeRegistryPattern(raw)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, pat)
	}
	cache, err := diskcache.New(diskcache.Config{
		Dir:      cfg.CacheDir,
		MaxBytes: cfg.MaxCacheBytes,
	})
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 30 * time.Second

	return &Handler{
		allowed: allowed,
		cache:   cache,
		tagTTL:  cfg.TagTTL,
		client: &http.Client{
			Transport:     transport,
			CheckRedirect: checkRedirect,
		},
		upstreamBase: func(host string) string { return "https://" + host },
		now:          time.Now,
		retryDelay:   200 * time.Millisecond,
		fetchTimeout: 10 * time.Minute,
		inflight:     make(map[string]*flight),
	}, nil
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
		return fmt.Errorf("refusing redirect to unsupported scheme %q", req.URL.Scheme)
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing downgrade redirect from https to %q", req.URL.Scheme)
	}
	// Strip credentials on cross-host redirects (e.g. registry -> signed CDN/GCS/S3/R2 URLs).
	if !strings.EqualFold(req.URL.Host, via[0].URL.Host) || !strings.EqualFold(req.URL.Scheme, via[0].URL.Scheme) {
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		req.Header.Del("Proxy-Authorization")
	}
	return nil
}

func normalizeRegistryPattern(raw string) (string, error) {
	pat := strings.ToLower(strings.TrimSpace(raw))
	if pat == "" {
		return "", errors.New("empty registry pattern in allowlist")
	}
	domain := pat
	if suffix, wildcard := strings.CutPrefix(pat, "*."); wildcard {
		if !strings.Contains(suffix, ".") {
			return "", fmt.Errorf("invalid wildcard registry pattern %q", raw)
		}
		domain = suffix
	}
	if !isValidHostname(domain) {
		return "", fmt.Errorf("invalid registry pattern %q", raw)
	}
	return pat, nil
}

func isValidHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeRequestHost(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	for i := range len(raw) {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return "", false
		}
	}
	host := raw
	if strings.Contains(raw, ":") {
		h, port, err := net.SplitHostPort(raw)
		if err != nil {
			return "", false
		}
		if port != "" && port != "443" {
			return "", false
		}
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if !isValidHostname(host) {
		return "", false
	}
	return host, true
}

func (h *Handler) isAllowedHost(host string) bool {
	for _, pat := range h.allowed {
		if suffix, wildcard := strings.CutPrefix(pat, "*."); wildcard {
			prefix, ok := strings.CutSuffix(host, "."+suffix)
			if ok && prefix != "" && !strings.Contains(prefix, ".") {
				return true
			}
		} else if pat == host {
			return true
		}
	}
	return false
}

func classifyRoute(p, rawQuery string) route {
	if rawQuery != "" || !strings.HasPrefix(p, "/v2/") {
		return route{kind: routePassThrough}
	}
	if idx := strings.LastIndex(p, "/blobs/"); idx > len("/v2/") {
		name := p[len("/v2/"):idx]
		ref := p[idx+len("/blobs/"):]
		if !strings.Contains(ref, "/") && isValidRepoName(name) && isValidDigest(ref) {
			return route{kind: routeBlob, name: name, ref: ref}
		}
		return route{kind: routePassThrough}
	}
	if idx := strings.LastIndex(p, "/manifests/"); idx > len("/v2/") {
		name := p[len("/v2/"):idx]
		ref := p[idx+len("/manifests/"):]
		if !strings.Contains(ref, "/") && isValidRepoName(name) {
			if isValidDigest(ref) {
				return route{kind: routeDigestManifest, name: name, ref: ref}
			}
			if isValidTag(ref) {
				return route{kind: routeTagManifest, name: name, ref: ref}
			}
		}
	}
	return route{kind: routePassThrough}
}

func isValidRepoName(name string) bool {
	if name == "" || len(name) > 255 {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := range len(seg) {
			c := seg[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

func isValidDigest(s string) bool {
	algo, hex, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	var wantLen int
	switch algo {
	case "sha256":
		wantLen = 64
	case "sha512":
		wantLen = 128
	default:
		return false
	}
	if len(hex) != wantLen {
		return false
	}
	for i := range len(hex) {
		c := hex[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidTag(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || (c0 >= '0' && c0 <= '9') || c0 == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, err := fmt.Fprintln(w, "ok")
			logErr("writing healthz response", err)
		}
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "read-only cache: method not allowed", http.StatusMethodNotAllowed)
		return
	}

	host, ok := normalizeRequestHost(r.Host)
	if !ok || !h.isAllowedHost(host) {
		http.Error(w, "upstream registry host not allowed", http.StatusForbidden)
		return
	}

	rt := classifyRoute(r.URL.EscapedPath(), r.URL.RawQuery)
	switch rt.kind {
	case routeBlob:
		h.handleBlob(w, r, host, rt)
	case routeDigestManifest:
		h.handleManifest(w, r, host, rt, false)
	case routeTagManifest:
		h.handleManifest(w, r, host, rt, true)
	default:
		h.proxyDirect(w, r, host, "")
	}
}

func (h *Handler) handleBlob(w http.ResponseWriter, r *http.Request, host string, rt route) {
	cacheKey := "blob:" + host + ":" + rt.ref
	if h.serveCachedBlob(w, r, cacheKey, rt.ref) {
		return
	}
	// On a HEAD cache miss, proxy HEAD upstream instead of downloading a potentially large layer.
	if r.Method == http.MethodHead {
		h.proxyDirect(w, r, host, rt.ref)
		return
	}

	reqHeaders := make(http.Header)
	copySelectedRequestHeaders(reqHeaders, r.Header, "Authorization", "User-Agent")
	target := h.upstreamBase(host) + r.URL.EscapedPath()
	flightKey := flightKeyFor(cacheKey, r.Header.Get("Authorization") != "")

	f, err := h.doFlight(r.Context(), flightKey, func(ctx context.Context) (int, http.Header, []byte, error) {
		return h.fetchAndCacheBlob(ctx, cacheKey, target, reqHeaders)
	})
	if err != nil {
		h.handleFlightError(w, r, host, rt.ref, err)
		return
	}
	if f.status == http.StatusOK {
		if !h.serveCachedBlob(w, r, cacheKey, rt.ref) {
			h.proxyDirect(w, r, host, rt.ref)
		}
		return
	}
	writeBufferedResponse(w, r.Method, f)
}

func (h *Handler) handleManifest(w http.ResponseWriter, r *http.Request, host string, rt route, mutable bool) {
	cacheKey := "manifest:" + host + ":" + rt.name + ":" + rt.ref
	cached, found := h.loadManifest(cacheKey)
	if found && h.isFresh(cached.modTime, mutable) {
		serveManifest(w, r, cached)
		return
	}

	reqHeaders := make(http.Header)
	copySelectedRequestHeaders(reqHeaders, r.Header, "Authorization", "Accept", "User-Agent")
	target := h.upstreamBase(host) + r.URL.EscapedPath()
	flightKey := flightKeyFor(cacheKey, r.Header.Get("Authorization") != "")

	var stale *cachedManifest
	if found && mutable {
		stale = cached
	}
	fallbackDigest := ""
	if !mutable {
		fallbackDigest = rt.ref
	}

	f, err := h.doFlight(r.Context(), flightKey, func(ctx context.Context) (int, http.Header, []byte, error) {
		return h.fetchAndCacheManifest(ctx, cacheKey, target, reqHeaders, mutable, stale, fallbackDigest)
	})
	if err != nil {
		h.handleFlightError(w, r, host, fallbackDigest, err)
		return
	}
	if f.status == http.StatusOK {
		if fresh, ok := h.loadManifest(cacheKey); ok {
			serveManifest(w, r, fresh)
			return
		}
		h.proxyDirect(w, r, host, fallbackDigest)
		return
	}
	writeBufferedResponse(w, r.Method, f)
}

func (h *Handler) isFresh(modTime time.Time, mutable bool) bool {
	return !mutable || (h.tagTTL > 0 && h.now().Sub(modTime) < h.tagTTL)
}

func (h *Handler) serveCachedBlob(w http.ResponseWriter, r *http.Request, cacheKey, digest string) bool {
	f, info, err := h.cache.Open(cacheKey)
	if err != nil {
		return false
	}
	defer func() { logErr("closing cache file", f.Close()) }()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Docker-Distribution-Api-Version", ociAPIVersion)
	w.Header().Set("ETag", `"`+digest+`"`)
	http.ServeContent(w, r, "", info.ModTime(), f)
	return true
}

func (h *Handler) loadManifest(cacheKey string) (*cachedManifest, bool) {
	f, info, err := h.cache.Open(cacheKey)
	if err != nil {
		return nil, false
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxManifestBytes+64<<10))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil {
		logErr("reading cached manifest", errors.Join(readErr, closeErr))
		return nil, false
	}
	headerLine, body, ok := bytes.Cut(data, []byte{0x0a})
	if !ok {
		return nil, false
	}
	var meta manifestMeta
	if err := json.Unmarshal(headerLine, &meta); err != nil {
		return nil, false
	}
	return &cachedManifest{
		meta:    meta,
		body:    body,
		modTime: info.ModTime(),
	}, true
}

func (h *Handler) writeManifest(cacheKey string, meta manifestMeta, body []byte, modTime time.Time) error {
	headerBytes, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	totalSize := int64(len(headerBytes) + 1 + len(body))
	reader := io.MultiReader(
		bytes.NewReader(headerBytes),
		bytes.NewReader([]byte{0x0a}),
		bytes.NewReader(body),
	)
	return h.cache.Write(cacheKey, reader, totalSize, modTime)
}

func serveManifest(w http.ResponseWriter, r *http.Request, m *cachedManifest) {
	ct := m.meta.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	if m.meta.Digest != "" {
		w.Header().Set("Docker-Content-Digest", m.meta.Digest)
	}
	w.Header().Set("Docker-Distribution-Api-Version", ociAPIVersion)
	if m.meta.ETag != "" {
		w.Header().Set("ETag", m.meta.ETag)
	} else if m.meta.Digest != "" {
		w.Header().Set("ETag", `"`+m.meta.Digest+`"`)
	}
	http.ServeContent(w, r, "", m.modTime, bytes.NewReader(m.body))
}

func flightKeyFor(cacheKey string, hasAuth bool) string {
	if hasAuth {
		return cacheKey + "|auth"
	}
	return cacheKey + "|noauth"
}

func (h *Handler) doFlight(ctx context.Context, key string, fn func(context.Context) (int, http.Header, []byte, error)) (*flight, error) {
	h.mu.Lock()
	f, ok := h.inflight[key]
	if !ok {
		f = &flight{done: make(chan struct{})}
		h.inflight[key] = f
		go func() {
			// Detach from leader cancellation so one client disconnect does not abort shared fetches.
			fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), h.fetchTimeout)
			defer cancel()
			f.status, f.headers, f.body, f.err = fn(fetchCtx)
			h.mu.Lock()
			delete(h.inflight, key)
			h.mu.Unlock()
			close(f.done)
		}()
	}
	h.mu.Unlock()
	select {
	case <-f.done:
		return f, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (h *Handler) handleFlightError(w http.ResponseWriter, r *http.Request, host, fallbackDigest string, err error) {
	if errors.Is(err, diskcache.ErrTooLarge) {
		h.proxyDirect(w, r, host, fallbackDigest)
		return
	}
	if !errors.Is(err, context.Canceled) {
		http.Error(w, "upstream fetch failed", http.StatusBadGateway)
	}
}

func (h *Handler) send(ctx context.Context, method, target string, headers http.Header, attempt int) (*http.Response, error) {
	if attempt > 0 && h.retryDelay > 0 {
		t := time.NewTimer(h.retryDelay * time.Duration(attempt))
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	return h.client.Do(req)
}

func (h *Handler) fetchAndCacheBlob(ctx context.Context, cacheKey, target string, headers http.Header) (int, http.Header, []byte, error) {
	if _, err := h.cache.Stat(cacheKey); err == nil {
		return http.StatusOK, nil, nil, nil
	} else {
		logErr("stat blob cache", err)
	}
	var lastErr error
	for attempt := range maxAttempts {
		resp, err := h.send(ctx, http.MethodGet, target, headers, attempt)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return 0, nil, nil, err
			}
			continue
		}
		if resp.StatusCode >= http.StatusInternalServerError && attempt < maxAttempts-1 {
			logErr("closing upstream body", resp.Body.Close())
			lastErr = fmt.Errorf("upstream status %d", resp.StatusCode)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return readBufferedError(resp)
		}
		err = h.cache.Write(cacheKey, resp.Body, resp.ContentLength, h.now())
		logErr("closing upstream body", resp.Body.Close())
		if err == nil {
			return http.StatusOK, nil, nil, nil
		}
		if errors.Is(err, diskcache.ErrTooLarge) {
			return 0, nil, nil, diskcache.ErrTooLarge
		}
		lastErr = err
		if ctx.Err() != nil {
			return 0, nil, nil, err
		}
	}
	return 0, nil, nil, lastErr
}

func (h *Handler) fetchAndCacheManifest(
	ctx context.Context,
	cacheKey, target string,
	headers http.Header,
	mutable bool,
	stale *cachedManifest,
	fallbackDigest string,
) (int, http.Header, []byte, error) {
	if m, ok := h.loadManifest(cacheKey); ok && h.isFresh(m.modTime, mutable) {
		return http.StatusOK, nil, nil, nil
	}

	reqHeaders := headers.Clone()
	if stale != nil {
		etag := stale.meta.ETag
		if etag == "" && stale.meta.Digest != "" {
			etag = `"` + stale.meta.Digest + `"`
		}
		if etag != "" {
			reqHeaders.Set("If-None-Match", etag)
		}
	}

	var lastErr error
	for attempt := range maxAttempts {
		resp, err := h.send(ctx, http.MethodGet, target, reqHeaders, attempt)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return 0, nil, nil, err
			}
			continue
		}
		if resp.StatusCode >= http.StatusInternalServerError && attempt < maxAttempts-1 {
			logErr("closing upstream body", resp.Body.Close())
			lastErr = fmt.Errorf("upstream status %d", resp.StatusCode)
			continue
		}
		if resp.StatusCode == http.StatusNotModified && stale != nil {
			logErr("closing upstream body", resp.Body.Close())
			meta := stale.meta
			if etag := resp.Header.Get("ETag"); etag != "" {
				meta.ETag = etag
			}
			if digest := resp.Header.Get("Docker-Content-Digest"); digest != "" {
				meta.Digest = digest
			}
			if err := h.writeManifest(cacheKey, meta, stale.body, h.now()); err != nil {
				if errors.Is(err, diskcache.ErrTooLarge) {
					return 0, nil, nil, diskcache.ErrTooLarge
				}
				return 0, nil, nil, err
			}
			return http.StatusOK, nil, nil, nil
		}
		if resp.StatusCode != http.StatusOK {
			return readBufferedError(resp)
		}

		if resp.ContentLength > maxManifestBytes {
			logErr("closing upstream body", resp.Body.Close())
			return 0, nil, nil, diskcache.ErrTooLarge
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
		logErr("closing upstream body", resp.Body.Close())
		if readErr != nil {
			lastErr = readErr
			if ctx.Err() != nil {
				return 0, nil, nil, readErr
			}
			continue
		}
		if len(body) > maxManifestBytes {
			return 0, nil, nil, diskcache.ErrTooLarge
		}
		if resp.ContentLength >= 0 && int64(len(body)) != resp.ContentLength {
			lastErr = io.ErrUnexpectedEOF
			continue
		}

		digest := resp.Header.Get("Docker-Content-Digest")
		if digest == "" {
			if fallbackDigest != "" {
				digest = fallbackDigest
			} else {
				digest = fmt.Sprintf("sha256:%x", sha256.Sum256(body))
			}
		}
		meta := manifestMeta{
			ContentType: resp.Header.Get("Content-Type"),
			Digest:      digest,
			ETag:        resp.Header.Get("ETag"),
		}
		err = h.writeManifest(cacheKey, meta, body, h.now())
		if err == nil {
			return http.StatusOK, nil, nil, nil
		}
		if errors.Is(err, diskcache.ErrTooLarge) {
			return 0, nil, nil, diskcache.ErrTooLarge
		}
		lastErr = err
		if ctx.Err() != nil {
			return 0, nil, nil, err
		}
	}
	return 0, nil, nil, lastErr
}

func (h *Handler) proxyDirect(w http.ResponseWriter, r *http.Request, host, fallbackDigest string) {
	reqHeaders := make(http.Header)
	copySelectedRequestHeaders(reqHeaders, r.Header,
		"Authorization",
		"Accept",
		"Range",
		"If-None-Match",
		"If-Modified-Since",
		"User-Agent",
	)
	target := h.upstreamBase(host) + r.URL.RequestURI()

	var resp *http.Response
	var err error
	for attempt := range maxAttempts {
		resp, err = h.send(r.Context(), r.Method, target, reqHeaders, attempt)
		if err != nil {
			if r.Context().Err() != nil {
				return
			}
			continue
		}
		if resp.StatusCode >= http.StatusInternalServerError && attempt < maxAttempts-1 {
			logErr("closing upstream body", resp.Body.Close())
			continue
		}
		break
	}
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer func() { logErr("closing upstream body", resp.Body.Close()) }()
	copyResponseHeaders(w.Header(), resp.Header)
	if fallbackDigest != "" && resp.StatusCode == http.StatusOK && w.Header().Get("Docker-Content-Digest") == "" {
		w.Header().Set("Docker-Content-Digest", fallbackDigest)
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, err := io.Copy(w, resp.Body)
		logErr("streaming response", err)
	}
}

func readBufferedError(resp *http.Response) (int, http.Header, []byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	logErr("closing upstream body", resp.Body.Close())
	if err != nil {
		return 0, nil, nil, err
	}
	hdrs := make(http.Header)
	copyResponseHeaders(hdrs, resp.Header)
	hdrs.Del("Content-Length")
	return resp.StatusCode, hdrs, body, nil
}

func writeBufferedResponse(w http.ResponseWriter, method string, f *flight) {
	copyResponseHeaders(w.Header(), f.headers)
	w.WriteHeader(f.status)
	if method != http.MethodHead {
		_, err := w.Write(f.body)
		logErr("writing response", err)
	}
}

func copySelectedRequestHeaders(dst, src http.Header, names ...string) {
	for _, name := range names {
		for _, v := range src.Values(name) {
			dst.Add(name, v)
		}
	}
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

func copyResponseHeaders(dst, src http.Header) {
	connTokens := make(map[string]struct{})
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := http.CanonicalHeaderKey(strings.TrimSpace(tok)); t != "" {
				connTokens[t] = struct{}{}
			}
		}
	}
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, skip := hopByHopHeaders[ck]; skip {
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
