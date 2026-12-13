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

package hfcache

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
	"k8s.io/klog/v2"
)

const (
	defaultRefTTL       = 5 * time.Minute
	defaultFetchTimeout = 10 * time.Minute
)

var (
	errStreamDirect = errors.New("stream response directly")
	commitSHARe     = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// Config configures the Hugging Face Hub pull-through cache handler.
type Config struct {
	AllowedHosts   *pullthrough.Allowlist
	Cache          *diskcache.Cache
	RefTTL         time.Duration
	UpstreamScheme string
	Client         pullthrough.ClientConfig
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	c.RefTTL = defaultRefTTL
	c.UpstreamScheme = "https"
	c.Client.InitDefaults()
}

type resolvePath struct {
	repo, revision, filePath string
	immutable                bool
}

type resolveMeta struct {
	Commit      string `json:"commit,omitempty"`
	ETag        string `json:"etag,omitempty"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type,omitempty"`
}

func (m resolveMeta) blobKey(host string, rp resolvePath) string {
	if m.ETag != "" {
		return "blob\x00etag\x00" + host + "\x00" + m.ETag
	}
	if m.Commit != "" {
		return "blob\x00commit\x00" + host + "\x00" + rp.repo + "\x00" + strings.ToLower(m.Commit) + "\x00" + rp.filePath
	}
	return ""
}

type blobMeta struct {
	ContentType string `json:"content_type,omitempty"`
}

type resolveState struct {
	commit, etag, contentType, downloadURL string
	size                                   int64
}

type resolveResult struct {
	meta        resolveMeta
	downloadURL string
	passthrough bool
	status      int
	header      http.Header
}

type flight[T any] struct {
	done chan struct{}
	val  T
	err  error
}

type flightGroup[T any] struct {
	mu       sync.Mutex
	inflight map[string]*flight[T]
}

// do deduplicates concurrent calls sharing key and detaches execution from leader cancellation.
func (g *flightGroup[T]) do(ctx context.Context, key string, timeout time.Duration, fn func(context.Context) (T, error)) (T, error) {
	g.mu.Lock()
	if g.inflight == nil {
		g.inflight = make(map[string]*flight[T])
	}
	f, ok := g.inflight[key]
	if !ok {
		f = &flight[T]{done: make(chan struct{})}
		g.inflight[key] = f
		go func() {
			defer func() {
				g.mu.Lock()
				delete(g.inflight, key)
				g.mu.Unlock()
				close(f.done)
			}()
			// Detach from leader cancellation so one client disconnect does not abort shared fetches.
			fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
			defer cancel()
			f.val, f.err = fn(fetchCtx)
		}()
	}
	g.mu.Unlock()
	select {
	case <-f.done:
		return f.val, f.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// Handler is a pull-through Hugging Face Hub cache backed by diskcache.
type Handler struct {
	cfg          Config
	client       *http.Client
	noRedirect   *http.Client
	now          func() time.Time
	fetchTimeout time.Duration
	refFlights   flightGroup[resolveResult]
	blobFlights  flightGroup[struct{}]
}

// NewHandler creates a new Hugging Face Hub pull-through cache handler.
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
	if cfg.RefTTL < 0 {
		return nil, fmt.Errorf("ref TTL must be non-negative, got %v", cfg.RefTTL)
	}
	client := pullthrough.NewClient(cfg.Client)
	return &Handler{
		cfg:          cfg,
		client:       client,
		noRedirect:   &http.Client{Transport: client.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:          time.Now,
		fetchTimeout: defaultFetchTimeout,
	}, nil
}

// ServeHTTP handles read-only Hugging Face Hub requests forwarded with their original Host header.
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
	if r.URL.Opaque != "" || !strings.HasPrefix(r.URL.Path, "/") {
		http.Error(w, "invalid request path", http.StatusBadRequest)
		return
	}

	host, escapedPath := normalizeHost(h.cfg.UpstreamScheme, r.Host), r.URL.EscapedPath()
	target := h.cfg.UpstreamScheme + "://" + host + escapedPath
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	// Bypass shared cache for authenticated, query-bearing, or non-/resolve/ requests.
	rp, ok := parseResolvePath(escapedPath)
	if len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Cookie")) > 0 || r.URL.RawQuery != "" || !ok {
		h.proxyDirect(w, r, target)
		return
	}
	h.serveResolve(w, r, host, escapedPath, target, rp)
}

// serveResolve resolves metadata and serves or fills the immutable blob cache for a /resolve/ request.
func (h *Handler) serveResolve(w http.ResponseWriter, r *http.Request, host, escapedPath, target string, rp resolvePath) {
	refKey, ua := "ref\x00"+host+"\x00"+escapedPath, r.Header.Get("User-Agent")
	res, err := h.resolveRef(r.Context(), refKey, host, escapedPath, rp, ua, false)
	if err != nil {
		if r.Context().Err() == nil {
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if res.passthrough {
		if r.Method == http.MethodHead && res.status != 0 {
			copyHeaders(w.Header(), res.header)
			w.WriteHeader(res.status)
			return
		}
		h.proxyDirect(w, r, target)
		return
	}

	blobKey := res.meta.blobKey(host, rp)
	if h.serveBlob(w, r, blobKey, res.meta) {
		return
	}
	if r.Method == http.MethodHead {
		serveHeadMeta(w, res.meta)
		return
	}
	h.populateAndServeBlob(w, r, refKey, host, escapedPath, target, ua, rp, res)
}

// populateAndServeBlob fills the immutable blob cache (re-resolving unpinned cached refs first) and serves the response.
func (h *Handler) populateAndServeBlob(w http.ResponseWriter, r *http.Request, refKey, host, escapedPath, target, ua string, rp resolvePath, res resolveResult) {
	blobKey := res.meta.blobKey(host, rp)
	pinnedURL, isPinned := h.pinnedResolveURL(host, rp, res.meta)
	if !isPinned && res.downloadURL == "" {
		// Cached mutable ref without a commit SHA: re-resolve so a moved ref cannot poison the old ETag blob.
		var err error
		res, err = h.resolveRef(r.Context(), refKey, host, escapedPath, rp, ua, true)
		if err != nil {
			if r.Context().Err() == nil {
				http.Error(w, "upstream fetch failed", http.StatusBadGateway)
			}
			return
		}
		if res.passthrough {
			h.proxyDirect(w, r, target)
			return
		}
		blobKey = res.meta.blobKey(host, rp)
		if h.serveBlob(w, r, blobKey, res.meta) {
			return
		}
		pinnedURL, isPinned = h.pinnedResolveURL(host, rp, res.meta)
	}

	primaryURL := cmp.Or(res.downloadURL, pinnedURL)
	_, err := h.blobFlights.do(r.Context(), blobKey, h.fetchTimeout, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, h.fetchAndCacheBlob(ctx, blobKey, primaryURL, pinnedURL, res.meta.ETag, isPinned, ua)
	})
	if err != nil {
		if errors.Is(err, diskcache.ErrTooLarge) || errors.Is(err, errStreamDirect) {
			h.streamResolveDirect(w, r, pinnedURL, res.meta, isPinned)
			return
		}
		if r.Context().Err() == nil {
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if !h.serveBlob(w, r, blobKey, res.meta) {
		h.streamResolveDirect(w, r, pinnedURL, res.meta, isPinned)
	}
}

// resolveRef returns cached ref metadata when fresh or deduplicates an upstream HEAD resolution.
func (h *Handler) resolveRef(ctx context.Context, refKey, host, escapedPath string, rp resolvePath, ua string, skipCache bool) (resolveResult, error) {
	if !skipCache {
		if meta, ok := h.openFreshRef(ctx, refKey, host, rp); ok {
			return resolveResult{meta: meta}, nil
		}
	}
	flightKey := refKey
	if skipCache {
		flightKey = "revalidate\x00" + refKey
	}
	return h.refFlights.do(ctx, flightKey, h.fetchTimeout, func(fctx context.Context) (resolveResult, error) {
		return h.resolveAndCacheRef(fctx, refKey, host, escapedPath, rp, ua, skipCache)
	})
}

// openFreshRef opens a cached ref entry if it exists, has a valid blob key, and is within RefTTL.
func (h *Handler) openFreshRef(ctx context.Context, refKey, host string, rp resolvePath) (resolveMeta, bool) {
	var meta resolveMeta
	entry, err := h.cfg.Cache.OpenFramed(refKey, &meta)
	if err != nil {
		return resolveMeta{}, false
	}
	loggedClose(ctx, entry, "ref cache entry")
	if meta.blobKey(host, rp) == "" || (!rp.immutable && (h.cfg.RefTTL == 0 || h.now().Sub(entry.ModTime) >= h.cfg.RefTTL)) {
		return resolveMeta{}, false
	}
	return meta, true
}

// resolveAndCacheRef follows upstream HEAD hops to resolve Hub metadata and persist the ref entry.
func (h *Handler) resolveAndCacheRef(ctx context.Context, refKey, host, escapedPath string, rp resolvePath, ua string, skipCache bool) (resolveResult, error) {
	if !skipCache {
		if meta, ok := h.openFreshRef(ctx, refKey, host, rp); ok {
			return resolveResult{meta: meta}, nil
		}
	}
	curURL, maxHops := h.cfg.UpstreamScheme+"://"+host+escapedPath, h.cfg.Client.MaxRedirects
	state := resolveState{size: -1}

	for hop := 0; hop <= maxHops; hop++ {
		nextURL, done, passthrough, err := h.headResolveHop(ctx, curURL, ua, hop, &state)
		if err != nil || passthrough.passthrough {
			return passthrough, err
		}
		if done {
			return h.storeResolveMeta(ctx, refKey, host, rp, state), nil
		}
		if hop == maxHops {
			return resolveResult{}, fmt.Errorf("stopped after %d redirects", maxHops)
		}
		curURL = nextURL
	}
	return resolveResult{}, fmt.Errorf("stopped after %d redirects", maxHops)
}

// headResolveHop executes one no-redirect HEAD hop and extracts Hub metadata headers into state.
func (h *Handler) headResolveHop(ctx context.Context, curURL, ua string, hop int, state *resolveState) (string, bool, resolveResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, curURL, nil)
	if err != nil {
		return "", false, resolveResult{}, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := h.noRedirect.Do(req)
	if err != nil {
		return "", false, resolveResult{}, err
	}
	loggedClose(ctx, resp.Body, "upstream head body")

	if isNonCacheable(resp.Header) {
		return "", false, passthroughResult(hop, resp), nil
	}
	if v := strings.TrimSpace(resp.Header.Get("X-Repo-Commit")); v != "" {
		state.commit = v
	}
	if v := normalizeStrongETag(resp.Header.Get("X-Linked-ETag")); v != "" {
		state.etag = v
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(resp.Header.Get("X-Linked-Size")), 10, 64); err == nil && n >= 0 {
		state.size = n
	}

	switch resp.StatusCode {
	case http.StatusOK:
		if state.etag == "" {
			state.etag = normalizeStrongETag(resp.Header.Get("ETag"))
		}
		if state.size < 0 && resp.ContentLength >= 0 {
			state.size = resp.ContentLength
		}
		state.contentType, state.downloadURL = resp.Header.Get("Content-Type"), curURL
		return "", true, resolveResult{}, nil
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		loc := resp.Header.Get("Location")
		if loc == "" {
			return "", false, passthroughResult(hop, resp), nil
		}
		parsed, err := req.URL.Parse(loc)
		if err != nil || (strings.ToLower(parsed.Scheme) != "http" && strings.ToLower(parsed.Scheme) != "https") {
			return "", false, resolveResult{}, fmt.Errorf("disallowed redirect %q", loc)
		}
		// Hub LFS/Xet redirects supply X-Linked-ETag and X-Linked-Size directly; avoid hitting CDN on HEAD.
		if state.etag != "" && state.size >= 0 {
			state.contentType, state.downloadURL = "", parsed.String()
			return "", true, resolveResult{}, nil
		}
		return parsed.String(), false, resolveResult{}, nil
	default:
		return "", false, passthroughResult(hop, resp), nil
	}
}

// storeResolveMeta persists resolved Hub metadata when cacheable and returns the resolve result.
func (h *Handler) storeResolveMeta(ctx context.Context, refKey, host string, rp resolvePath, state resolveState) resolveResult {
	commit := state.commit
	if commit == "" && rp.immutable {
		commit = strings.ToLower(rp.revision)
	}
	meta := resolveMeta{Commit: commit, ETag: state.etag, Size: state.size, ContentType: state.contentType}
	if meta.blobKey(host, rp) == "" {
		return resolveResult{passthrough: true}
	}
	if rp.immutable || h.cfg.RefTTL > 0 {
		if err := h.cfg.Cache.WriteFramed(refKey, meta, nil, 0, h.now()); err != nil && !errors.Is(err, diskcache.ErrTooLarge) {
			klog.FromContext(ctx).Error(err, "writing ref cache entry")
		}
	}
	return resolveResult{meta: meta, downloadURL: state.downloadURL}
}

// pinnedResolveURL returns the commit-pinned Hub URL when a valid commit SHA is known.
func (h *Handler) pinnedResolveURL(host string, rp resolvePath, meta resolveMeta) (string, bool) {
	if commitSHARe.MatchString(meta.Commit) {
		return h.cfg.UpstreamScheme + "://" + host + "/" + rp.repo + "/resolve/" + strings.ToLower(meta.Commit) + "/" + rp.filePath, true
	}
	u := h.cfg.UpstreamScheme + "://" + host + "/" + rp.repo + "/resolve/" + rp.revision + "/" + rp.filePath
	return u, rp.immutable
}

// fetchAndCacheBlob downloads a blob into diskcache, retrying once via fallbackURL if primaryURL returns non-200.
func (h *Handler) fetchAndCacheBlob(ctx context.Context, blobKey, primaryURL, fallbackURL, expectedETag string, isPinned bool, ua string) error {
	if _, err := h.cfg.Cache.Stat(blobKey); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		klog.FromContext(ctx).Error(err, "stating blob cache entry")
	}

	usedURL := primaryURL
	resp, err := h.doBlobGet(ctx, usedURL, ua)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK && fallbackURL != "" && fallbackURL != usedURL {
		loggedClose(ctx, resp.Body, "upstream body")
		usedURL = fallbackURL
		resp, err = h.doBlobGet(ctx, usedURL, ua)
		if err != nil {
			return err
		}
	}
	defer loggedClose(ctx, resp.Body, "upstream body")

	if resp.StatusCode != http.StatusOK || isNonCacheable(resp.Header) {
		return errStreamDirect
	}
	if !isPinned && expectedETag != "" && usedURL == fallbackURL {
		if normalizeStrongETag(resp.Header.Get("ETag")) != expectedETag {
			return errStreamDirect
		}
	}
	return h.cfg.Cache.WriteFramed(blobKey, blobMeta{ContentType: resp.Header.Get("Content-Type")}, resp.Body, resp.ContentLength, h.now())
}

// doBlobGet sends a redirect-following GET request for blob population.
func (h *Handler) doBlobGet(ctx context.Context, target, ua string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	return h.client.Do(req)
}

// serveBlob serves a cached blob with Hub metadata and Range support, reporting whether it hit cache.
func (h *Handler) serveBlob(w http.ResponseWriter, r *http.Request, blobKey string, meta resolveMeta) bool {
	var bMeta blobMeta
	entry, err := h.cfg.Cache.OpenFramed(blobKey, &bMeta)
	if err != nil {
		return false
	}
	defer loggedClose(r.Context(), entry, "blob cache entry")

	setResolveHeaders(w.Header(), meta, cmp.Or(meta.ContentType, bMeta.ContentType))
	http.ServeContent(w, r, "", time.Time{}, entry.Body)
	return true
}

func serveHeadMeta(w http.ResponseWriter, meta resolveMeta) {
	setResolveHeaders(w.Header(), meta, meta.ContentType)
	w.Header().Set("Accept-Ranges", "bytes")
	if meta.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	}
	w.WriteHeader(http.StatusOK)
}

func setResolveHeaders(hdr http.Header, meta resolveMeta, contentType string) {
	if meta.Commit != "" {
		hdr.Set("X-Repo-Commit", meta.Commit)
	}
	if meta.ETag != "" {
		hdr.Set("ETag", meta.ETag)
	}
	hdr.Set("Content-Type", cmp.Or(contentType, "application/octet-stream"))
}

// streamResolveDirect follows upstream redirects internally and streams a /resolve/ response without caching.
func (h *Handler) streamResolveDirect(w http.ResponseWriter, r *http.Request, target string, meta resolveMeta, isPinned bool) {
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, nil)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	for _, k := range []string{"User-Agent", "Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
		for _, v := range r.Header.Values(k) {
			req.Header.Add(k, v)
		}
	}
	resp, err := h.client.Do(req)
	if err != nil {
		if r.Context().Err() == nil {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		}
		return
	}
	defer loggedClose(r.Context(), resp.Body, "upstream body")

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
		for _, k := range []string{"Accept-Ranges", "Cache-Control", "Content-Encoding", "Content-Length", "Content-Range"} {
			for _, v := range resp.Header.Values(k) {
				w.Header().Add(k, v)
			}
		}
		if !isPinned {
			if gotETag := normalizeStrongETag(resp.Header.Get("ETag")); gotETag != "" && gotETag != meta.ETag {
				meta.ETag = gotETag
			}
		}
		setResolveHeaders(w.Header(), meta, cmp.Or(meta.ContentType, resp.Header.Get("Content-Type")))
	} else {
		copyHeaders(w.Header(), resp.Header)
	}
	writeResponse(w, r, resp)
}

// proxyDirect forwards a request directly to upstream without following redirects or touching the cache.
func (h *Handler) proxyDirect(w http.ResponseWriter, r *http.Request, target string) {
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, nil)
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}
	copyHeaders(req.Header, r.Header)
	resp, err := h.noRedirect.Do(req)
	if err != nil {
		if r.Context().Err() == nil {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		}
		return
	}
	defer loggedClose(r.Context(), resp.Body, "upstream body")
	copyHeaders(w.Header(), resp.Header)
	writeResponse(w, r, resp)
}

func writeResponse(w http.ResponseWriter, r *http.Request, resp *http.Response) {
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		if _, err := io.Copy(w, resp.Body); err != nil {
			klog.FromContext(r.Context()).Error(err, "streaming response")
		}
	}
}

func passthroughResult(hop int, resp *http.Response) resolveResult {
	res := resolveResult{passthrough: true}
	if hop == 0 {
		res.status, res.header = resp.StatusCode, resp.Header.Clone()
	}
	return res
}

// parseResolvePath classifies Hub /<repo>/resolve/<revision>/<path> URLs across models, datasets, and spaces.
func parseResolvePath(escapedPath string) (resolvePath, bool) {
	if !strings.HasPrefix(escapedPath, "/") {
		return resolvePath{}, false
	}
	segs := strings.Split(escapedPath[1:], "/")
	if len(segs) < 4 || segs[0] == "api" {
		return resolvePath{}, false
	}
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return resolvePath{}, false
		}
		if u, err := url.PathUnescape(s); err != nil || u == "." || u == ".." {
			return resolvePath{}, false
		}
	}
	idx := 0
	if segs[0] == "datasets" || segs[0] == "spaces" {
		idx = 1
	}
	if idx >= len(segs) || segs[idx] == "resolve" {
		return resolvePath{}, false
	}
	resolveIdx := -1
	if idx+3 < len(segs) && segs[idx+1] == "resolve" {
		resolveIdx = idx + 1
	} else if idx+4 < len(segs) && segs[idx+2] == "resolve" {
		resolveIdx = idx + 2
	}
	if resolveIdx < 0 {
		return resolvePath{}, false
	}
	rev := segs[resolveIdx+1]
	return resolvePath{
		repo:      strings.Join(segs[:resolveIdx], "/"),
		revision:  rev,
		filePath:  strings.Join(segs[resolveIdx+2:], "/"),
		immutable: commitSHARe.MatchString(rev),
	}, true
}

// normalizeStrongETag returns a quoted strong ETag, or empty for missing or weak ETags.
func normalizeStrongETag(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "W/") || strings.HasPrefix(s, "w/") {
		return ""
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		if len(s) <= 2 {
			return ""
		}
		return s
	}
	return `"` + s + `"`
}

// isNonCacheable reports whether headers forbid shared caching (Vary: *, Cache-Control: no-store or private).
func isNonCacheable(hdr http.Header) bool {
	for _, v := range hdr.Values("Vary") {
		if strings.Contains(v, "*") {
			return true
		}
	}
	for _, v := range hdr.Values("Cache-Control") {
		for _, part := range strings.Split(v, ",") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			if lc := strings.ToLower(strings.TrimSpace(name)); lc == "no-store" || lc == "private" {
				return true
			}
		}
	}
	return false
}

func normalizeHost(scheme, rawHost string) string {
	h := strings.ToLower(rawHost)
	if host, port, ok := strings.Cut(h, ":"); ok && ((scheme == "https" && port == "443") || (scheme == "http" && port == "80")) {
		return host
	}
	return h
}

// copyHeaders copies non-hop-by-hop headers from src to dst.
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

// loggedClose closes c and logs any error rather than returning it.
func loggedClose(ctx context.Context, c io.Closer, desc string) {
	if err := c.Close(); err != nil {
		klog.FromContext(ctx).Error(err, "closing "+desc)
	}
}
