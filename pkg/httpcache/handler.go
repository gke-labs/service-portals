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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
)

const (
	maxAttempts           = 3
	maxErrorBodyBytes     = 64 << 10
	defaultMaxObjectBytes = 256 << 20 // 256 MiB
	defaultCacheTTL       = 5 * time.Minute
)

var (
	errObjectTooLarge = errors.New("response body exceeds max object size")
	errPassthrough    = errors.New("response must be proxied directly")
)

// Config configures the generic HTTP pull-through cache handler.
type Config struct {
	CacheDir       string
	MaxCacheBytes  int64
	MaxObjectBytes int64
	DefaultTTL     time.Duration
	DefaultScheme  string
	AllowedHosts   []string
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	var cacheCfg diskcache.Config
	cacheCfg.InitDefaults()
	c.MaxCacheBytes = cacheCfg.MaxBytes
	c.MaxObjectBytes = defaultMaxObjectBytes
	c.DefaultTTL = defaultCacheTTL
	c.DefaultScheme = "https"
}

type flight struct {
	done       chan struct{}
	handoff    chan *http.Response
	leaderDone chan struct{}
	status     int
	header     http.Header
	body       []byte
	err        error
}

// Handler is a generic HTTP pull-through cache backed by diskcache.Cache.
type Handler struct {
	allowlist        *hostAllowlist
	cache            *diskcache.Cache
	maxCacheBytes    int64
	maxObjectBytes   int64
	defaultTTL       time.Duration
	client           *http.Client
	noRedirectClient *http.Client
	now              func() time.Time
	retryDelay       time.Duration
	fetchTimeout     time.Duration
	isBlockedIP      func(netip.Addr) bool

	mu       sync.Mutex
	inflight map[string]*flight
}

// NewHandler creates a new HTTP pull-through cache handler.
// Callers should call cfg.InitDefaults() before overriding fields.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.MaxObjectBytes < 0 {
		return nil, fmt.Errorf("max object bytes must be non-negative, got %d", cfg.MaxObjectBytes)
	}
	if cfg.DefaultTTL < 0 {
		return nil, fmt.Errorf("default TTL must be non-negative, got %v", cfg.DefaultTTL)
	}
	allowlist, err := newHostAllowlist(cfg.AllowedHosts, cfg.DefaultScheme)
	if err != nil {
		return nil, err
	}
	cache, err := diskcache.New(diskcache.Config{
		Dir:      cfg.CacheDir,
		MaxBytes: cfg.MaxCacheBytes,
	})
	if err != nil {
		return nil, err
	}

	h := &Handler{
		allowlist:      allowlist,
		cache:          cache,
		maxCacheBytes:  cfg.MaxCacheBytes,
		maxObjectBytes: cfg.MaxObjectBytes,
		defaultTTL:     cfg.DefaultTTL,
		now:            time.Now,
		retryDelay:     200 * time.Millisecond,
		fetchTimeout:   5 * time.Minute,
		isBlockedIP:    isPrivateOrSpecialIP,
		inflight:       make(map[string]*flight),
	}

	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = h.safeDialContext(dialer)

	h.client = &http.Client{
		Transport:     transport,
		CheckRedirect: h.checkRedirect,
	}
	h.noRedirectClient = &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return h, nil
}

func (h *Handler) isFresh(meta cacheMeta) bool {
	if meta.Immutable {
		return true
	}
	return !meta.ExpiresAt.IsZero() && h.now().Before(meta.ExpiresAt)
}

func buildCacheKey(scheme, keyHost, escapedPath, rawQuery string) string {
	if escapedPath == "" {
		escapedPath = "/"
	}
	if rawQuery != "" {
		return scheme + "://" + keyHost + escapedPath + "?" + rawQuery
	}
	return scheme + "://" + keyHost + escapedPath
}

func buildTargetURL(scheme, dialHost, escapedPath, rawQuery string) string {
	if escapedPath == "" {
		escapedPath = "/"
	}
	if rawQuery != "" {
		return scheme + "://" + dialHost + escapedPath + "?" + rawQuery
	}
	return scheme + "://" + dialHost + escapedPath
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		http.Error(w, "CONNECT not allowed", http.StatusMethodNotAllowed)
		return
	}

	scheme, dialHost, keyHost, ok := h.allowlist.match(r.Host)
	if !ok {
		http.Error(w, "host not allowed", http.StatusForbidden)
		return
	}

	escapedPath := r.URL.EscapedPath()
	targetURL := buildTargetURL(scheme, dialHost, escapedPath, r.URL.RawQuery)
	idempotent := r.Method == http.MethodGet || r.Method == http.MethodHead

	// Bypass the shared cache for non-GET/HEAD requests or requests carrying credentials.
	if !idempotent || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		h.proxyDirect(w, r, targetURL, idempotent)
		return
	}

	key := buildCacheKey(scheme, keyHost, escapedPath, r.URL.RawQuery)
	if h.serveCached(w, r, key, false) {
		return
	}

	f, passthroughResp, err := h.doFlight(r.Context(), key, escapedPath, targetURL)
	if passthroughResp != nil {
		writeStreamedResponse(w, r.Method, passthroughResp)
		return
	}
	if err != nil {
		if errors.Is(err, errPassthrough) || errors.Is(err, errObjectTooLarge) || errors.Is(err, diskcache.ErrTooLarge) {
			h.proxyDirect(w, r, targetURL, true)
			return
		}
		if !errors.Is(err, context.Canceled) {
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if f.status == http.StatusOK {
		if !h.serveCached(w, r, key, true) {
			h.proxyDirect(w, r, targetURL, true)
		}
		return
	}
	copySelectedHeaders(w.Header(), f.header)
	w.WriteHeader(f.status)
	if r.Method != http.MethodHead {
		_, err := w.Write(f.body)
		logErr("writing response", err)
	}
}

func (h *Handler) serveCached(w http.ResponseWriter, r *http.Request, key string, ignoreTTL bool) bool {
	f, info, err := h.cache.Open(key)
	if err != nil {
		return false
	}
	defer func() { logErr("closing cache file", f.Close()) }()

	meta, offset, err := readCacheHeader(f, info.Size())
	if err != nil {
		return false
	}
	if !ignoreTTL && !h.isFresh(meta) {
		return false
	}

	if meta.ContentType != "" {
		w.Header().Set("Content-Type", meta.ContentType)
	}
	if meta.ETag != "" {
		w.Header().Set("ETag", meta.ETag)
	}
	if meta.CacheControl != "" {
		w.Header().Set("Cache-Control", meta.CacheControl)
	}
	var modTime time.Time
	if meta.LastModified != "" {
		if parsed, err := http.ParseTime(meta.LastModified); err == nil {
			modTime = parsed
		} else {
			w.Header().Set("Last-Modified", meta.LastModified)
		}
	}

	bodySize := info.Size() - offset
	sr := io.NewSectionReader(f, offset, bodySize)
	http.ServeContent(w, r, "", modTime, sr)
	return true
}

func (h *Handler) readCachedMeta(key string) (cacheMeta, bool) {
	f, info, err := h.cache.Open(key)
	if err != nil {
		return cacheMeta{}, false
	}
	defer func() { logErr("closing cache file", f.Close()) }()
	meta, _, err := readCacheHeader(f, info.Size())
	if err != nil {
		return cacheMeta{}, false
	}
	return meta, true
}

func (h *Handler) doFlight(ctx context.Context, key, reqPath, targetURL string) (*flight, *http.Response, error) {
	h.mu.Lock()
	f, ok := h.inflight[key]
	isLeader := !ok
	if isLeader {
		f = &flight{
			done:       make(chan struct{}),
			handoff:    make(chan *http.Response),
			leaderDone: make(chan struct{}),
		}
		h.inflight[key] = f
		go func() {
			// Detach from leader cancellation so one client disconnect does not abort shared fetches.
			fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), h.fetchTimeout)
			defer cancel()
			f.status, f.header, f.body, f.err = h.fetchAndCache(fetchCtx, key, reqPath, targetURL, f)
			h.mu.Lock()
			delete(h.inflight, key)
			h.mu.Unlock()
			close(f.done)
		}()
	}
	h.mu.Unlock()

	if isLeader {
		defer close(f.leaderDone)
		select {
		case resp := <-f.handoff:
			return f, resp, nil
		case <-f.done:
			return f, nil, f.err
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}

	select {
	case <-f.done:
		return f, nil, f.err
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

func (h *Handler) handoffResponse(f *flight, resp *http.Response) {
	select {
	case f.handoff <- resp:
	case <-f.leaderDone:
		logErr("closing upstream body", resp.Body.Close())
	}
}

func (h *Handler) send(ctx context.Context, client *http.Client, method, target string, body io.Reader, extraHeaders http.Header, attempt int) (*http.Response, error) {
	if attempt > 0 && h.retryDelay > 0 {
		t := time.NewTimer(h.retryDelay * time.Duration(attempt))
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	for k, vv := range extraHeaders {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	return client.Do(req)
}

func (h *Handler) fetchAndCache(ctx context.Context, key, reqPath, targetURL string, f *flight) (int, http.Header, []byte, error) {
	oldMeta, hasOld := h.readCachedMeta(key)
	if hasOld && h.isFresh(oldMeta) {
		return http.StatusOK, nil, nil, nil
	}

	var lastErr error
	allowConditional := hasOld && (oldMeta.ETag != "" || oldMeta.LastModified != "")

	for attempt := range maxAttempts {
		var condHdr http.Header
		if allowConditional {
			condHdr = make(http.Header)
			if oldMeta.ETag != "" {
				condHdr.Set("If-None-Match", oldMeta.ETag)
			}
			if oldMeta.LastModified != "" {
				condHdr.Set("If-Modified-Since", oldMeta.LastModified)
			}
		}

		resp, err := h.send(ctx, h.client, http.MethodGet, targetURL, nil, condHdr, attempt)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil || errors.Is(err, errBlockedAddress) || errors.Is(err, errTooManyRedirects) {
				return 0, nil, nil, err
			}
			continue
		}

		if resp.StatusCode >= http.StatusInternalServerError && attempt < maxAttempts-1 {
			logErr("closing upstream body", resp.Body.Close())
			lastErr = fmt.Errorf("upstream status %d", resp.StatusCode)
			continue
		}

		if resp.StatusCode == http.StatusNotModified && allowConditional {
			logErr("closing upstream body", resp.Body.Close())
			refreshed, err := h.refreshCachedEntry(key, reqPath, oldMeta, resp.Header)
			if err == nil && refreshed {
				return http.StatusOK, nil, nil, nil
			}
			// Cached file was evicted concurrently; re-fetch unconditionally.
			allowConditional = false
			lastErr = err
			continue
		}

		if resp.StatusCode != http.StatusOK {
			body, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
			logErr("closing upstream body", resp.Body.Close())
			if err != nil {
				return 0, nil, nil, err
			}
			return resp.StatusCode, resp.Header.Clone(), body, nil
		}

		meta, cacheable := computeCacheMeta(reqPath, resp.Header, h.now(), h.defaultTTL)
		if !cacheable {
			h.handoffResponse(f, resp)
			return 0, nil, nil, errPassthrough
		}

		hdrBytes, err := encodeCacheHeader(meta)
		if err != nil {
			h.handoffResponse(f, resp)
			return 0, nil, nil, errPassthrough
		}

		// If the declared size already exceeds limits, hand off directly without reading or evicting.
		if (h.maxObjectBytes > 0 && resp.ContentLength > h.maxObjectBytes) ||
			(h.maxCacheBytes > 0 && resp.ContentLength >= 0 && int64(len(hdrBytes))+resp.ContentLength > h.maxCacheBytes) {
			h.handoffResponse(f, resp)
			return 0, nil, nil, errObjectTooLarge
		}

		var bodyReader io.Reader = resp.Body
		if h.maxObjectBytes > 0 {
			bodyReader = &maxSizeReader{r: resp.Body, limit: h.maxObjectBytes}
		}
		expectedTotal := int64(-1)
		if resp.ContentLength >= 0 {
			expectedTotal = int64(len(hdrBytes)) + resp.ContentLength
		}

		err = h.cache.Write(key, io.MultiReader(bytes.NewReader(hdrBytes), bodyReader), expectedTotal, meta.FetchedAt)
		logErr("closing upstream body", resp.Body.Close())
		if err == nil {
			return http.StatusOK, nil, nil, nil
		}
		if errors.Is(err, errObjectTooLarge) || errors.Is(err, diskcache.ErrTooLarge) {
			return 0, nil, nil, err
		}
		lastErr = err
		if ctx.Err() != nil {
			return 0, nil, nil, err
		}
	}
	return 0, nil, nil, lastErr
}

func (h *Handler) refreshCachedEntry(key, reqPath string, oldMeta cacheMeta, respHdr http.Header) (bool, error) {
	oldF, oldInfo, err := h.cache.Open(key)
	if err != nil {
		return false, err
	}
	defer func() { logErr("closing cache file", oldF.Close()) }()

	_, offset, err := readCacheHeader(oldF, oldInfo.Size())
	if err != nil {
		return false, err
	}

	merged := mergeRevalidationHeaders(oldMeta, respHdr)
	newMeta, cacheable := computeCacheMeta(reqPath, merged, h.now(), h.defaultTTL)
	if !cacheable {
		// Upstream changed caching policy on 304; serve the existing body without extending freshness.
		return true, nil
	}

	hdrBytes, err := encodeCacheHeader(newMeta)
	if err != nil {
		return false, err
	}
	bodySize := oldInfo.Size() - offset
	sr := io.NewSectionReader(oldF, offset, bodySize)
	if err := h.cache.Write(key, io.MultiReader(bytes.NewReader(hdrBytes), sr), int64(len(hdrBytes))+bodySize, newMeta.FetchedAt); err != nil {
		return false, err
	}
	return true, nil
}

func (h *Handler) proxyDirect(w http.ResponseWriter, r *http.Request, targetURL string, idempotent bool) {
	client := h.noRedirectClient
	attempts := 1
	body := io.Reader(r.Body)
	if idempotent {
		client = h.client
		attempts = maxAttempts
		body = nil
	}

	fwdHdr := filteredRequestHeaders(r.Header)
	var resp *http.Response
	var err error
	for attempt := range attempts {
		resp, err = h.send(r.Context(), client, r.Method, targetURL, body, fwdHdr, attempt)
		if err != nil {
			if r.Context().Err() != nil {
				return
			}
			if errors.Is(err, errBlockedAddress) || errors.Is(err, errTooManyRedirects) {
				break
			}
			continue
		}
		if resp.StatusCode >= http.StatusInternalServerError && attempt < attempts-1 {
			logErr("closing upstream body", resp.Body.Close())
			continue
		}
		break
	}
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	writeStreamedResponse(w, r.Method, resp)
}

func writeStreamedResponse(w http.ResponseWriter, method string, resp *http.Response) {
	defer func() { logErr("closing upstream body", resp.Body.Close()) }()
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if method != http.MethodHead {
		_, err := io.Copy(w, resp.Body)
		logErr("streaming response", err)
	}
}

func copySelectedHeaders(dst, src http.Header) {
	for _, k := range []string{"Content-Type", "Cache-Control", "ETag", "Last-Modified", "Retry-After"} {
		if vals := src.Values(k); len(vals) > 0 {
			dst[k] = append([]string(nil), vals...)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	skip := hopByHopSet(src)
	for k, vv := range src {
		if skip[strings.ToLower(k)] {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func filteredRequestHeaders(src http.Header) http.Header {
	dst := make(http.Header)
	skip := hopByHopSet(src)
	skip["x-forwarded-for"] = true
	for k, vv := range src {
		if skip[strings.ToLower(k)] {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
	return dst
}

func hopByHopSet(h http.Header) map[string]bool {
	m := map[string]bool{
		"connection":          true,
		"keep-alive":          true,
		"proxy-authenticate":  true,
		"proxy-authorization": true,
		"te":                  true,
		"trailers":            true,
		"transfer-encoding":   true,
		"upgrade":             true,
	}
	for _, c := range h.Values("Connection") {
		for _, field := range strings.Split(c, ",") {
			if name := strings.ToLower(strings.TrimSpace(field)); name != "" {
				m[name] = true
			}
		}
	}
	return m
}

type maxSizeReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func (m *maxSizeReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	m.read += int64(n)
	if m.read > m.limit {
		return n, errObjectTooLarge
	}
	return n, err
}

func logErr(desc string, err error) {
	if err != nil && !os.IsNotExist(err) {
		log.Printf("httpcache: %s: %v", desc, err)
	}
}
