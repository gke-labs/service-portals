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
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
	"k8s.io/klog/v2"
)

// Config configures the Hugging Face Hub pull-through cache handler.
type Config struct {
	AllowedHosts   *pullthrough.Allowlist
	Store          pullthrough.Store
	RefTTL         time.Duration
	UpstreamScheme string
	Client         pullthrough.ClientConfig
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	c.RefTTL = 5 * time.Minute
	c.UpstreamScheme = "https"
	c.Client.InitDefaults()
}

type refMeta struct {
	Commit      string `json:"commit,omitempty"`
	ETag        string `json:"etag,omitempty"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type,omitempty"`
}

// Handler is a read-only Hugging Face Hub pull-through cache handler.
type Handler struct {
	cfg        Config
	client     *http.Client
	refFlights pullthrough.Singleflight[refMeta]
	now        func() time.Time
}

// NewHandler creates a new Hugging Face Hub pull-through cache handler.
// Callers should call cfg.InitDefaults() before overriding fields.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Store == nil || cfg.AllowedHosts == nil {
		return nil, errors.New("store and allowed hosts allowlist are required")
	}
	cfg.UpstreamScheme = strings.ToLower(cfg.UpstreamScheme)
	if cfg.UpstreamScheme != "http" && cfg.UpstreamScheme != "https" {
		return nil, fmt.Errorf("invalid upstream scheme %q", cfg.UpstreamScheme)
	}
	if cfg.RefTTL < 0 {
		return nil, fmt.Errorf("ref TTL must be non-negative, got %v", cfg.RefTTL)
	}
	return &Handler{cfg: cfg, client: pullthrough.NewClient(cfg.Client), now: time.Now}, nil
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
	host := strings.ToLower(r.Host)
	if name, port, ok := strings.Cut(host, ":"); ok && ((h.cfg.UpstreamScheme == "https" && port == "443") || (h.cfg.UpstreamScheme == "http" && port == "80")) {
		host = name
	}
	target := h.cfg.UpstreamScheme + "://" + host + r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	rev, ok := parseResolve(r.URL.EscapedPath())
	if r.Method != http.MethodHead || pullthrough.HasAuth(r) || r.URL.RawQuery != "" || !ok {
		pullthrough.ProxyDirect(w, r, h.client, target, false)
		return
	}
	ref, err := h.resolveRef(r, target, rev)
	if err != nil {
		if r.Context().Err() == nil {
			klog.FromContext(r.Context()).Error(err, "resolving ref metadata")
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if ref.Commit == "" || ref.Size < 0 {
		pullthrough.ProxyDirect(w, r, h.client, target, false)
		return
	}
	hdr := http.Header{
		"X-Repo-Commit": {ref.Commit},
		"Content-Type":  {cmp.Or(ref.ContentType, "application/octet-stream")},
	}
	if ref.ETag != "" {
		hdr.Set("ETag", ref.ETag)
	}
	pullthrough.ServeEntry(w, r, pullthrough.Meta{Headers: hdr}, pullthrough.Entry{Size: ref.Size})
}

func (h *Handler) resolveRef(r *http.Request, target, rev string) (refMeta, error) {
	refKey := "ref\x00" + target
	immutable := isCommitSHA(rev)
	if ref, ok := h.cachedRef(r.Context(), refKey, immutable); ok {
		return ref, nil
	}
	ua := r.Header.Get("User-Agent")
	return h.refFlights.Do(r.Context(), refKey, func(ctx context.Context) (refMeta, error) {
		if ref, ok := h.cachedRef(ctx, refKey, immutable); ok {
			return ref, nil
		}
		return h.fetchRef(ctx, refKey, target, rev, ua, immutable)
	})
}

func (h *Handler) cachedRef(ctx context.Context, refKey string, immutable bool) (refMeta, bool) {
	var ref refMeta
	entry, err := h.cfg.Store.Stat(ctx, refKey, &ref)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && ctx.Err() == nil {
			klog.FromContext(ctx).Error(err, "reading cached ref metadata")
		}
		return refMeta{}, false
	}
	fresh := immutable || (h.cfg.RefTTL > 0 && h.now().Sub(entry.ModTime) < h.cfg.RefTTL)
	return ref, fresh && isCommitSHA(ref.Commit)
}

func (h *Handler) fetchRef(ctx context.Context, refKey, target, rev, ua string, immutable bool) (refMeta, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return refMeta{}, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	headClient := *h.client
	headClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := headClient.Do(req)
	if err != nil {
		return refMeta{}, err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			klog.FromContext(ctx).Error(err, "closing ref metadata response")
		}
	}()
	if (resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusTemporaryRedirect) ||
		!pullthrough.Cacheable(&http.Response{StatusCode: http.StatusOK, Header: resp.Header}) {
		return refMeta{}, nil
	}
	commit := strings.ToLower(cmp.Or(strings.TrimSpace(resp.Header.Get("X-Repo-Commit")), rev))
	if !isCommitSHA(commit) {
		return refMeta{}, nil
	}
	ref := refMeta{Commit: commit, ETag: strongETag(resp.Header.Get("X-Linked-ETag")), Size: -1}
	if n, err := strconv.ParseInt(strings.TrimSpace(resp.Header.Get("X-Linked-Size")), 10, 64); err == nil && n >= 0 {
		ref.Size = n
	}
	if resp.StatusCode == http.StatusOK {
		ref.ETag = cmp.Or(ref.ETag, strongETag(resp.Header.Get("ETag")))
		if ref.Size < 0 {
			ref.Size = resp.ContentLength
		}
		ref.ContentType = resp.Header.Get("Content-Type")
	} else if ref.ETag == "" && ref.Size < 0 {
		return refMeta{}, nil
	}
	if immutable || h.cfg.RefTTL > 0 {
		if err := h.cfg.Store.Write(ctx, refKey, ref, nil, 0, h.now()); err != nil && !errors.Is(err, diskcache.ErrTooLarge) && ctx.Err() == nil {
			klog.FromContext(ctx).Error(err, "writing cached ref metadata")
		}
	}
	return ref, nil
}

func parseResolve(escapedPath string) (string, bool) {
	p := strings.TrimPrefix(escapedPath, "/")
	if strings.HasPrefix(p, "api/") {
		return "", false
	}
	if rest, ok := strings.CutPrefix(p, "datasets/"); ok {
		p = rest
	} else if rest, ok := strings.CutPrefix(p, "spaces/"); ok {
		p = rest
	}
	segs := strings.Split(p, "/")
	i := 1
	if len(segs) >= 5 && segs[1] != "resolve" && segs[2] == "resolve" {
		i = 2
	} else if len(segs) < 4 || segs[1] != "resolve" {
		return "", false
	}
	for j, s := range segs {
		u, err := url.PathUnescape(s)
		if err != nil || u == "" || (j != i+1 && strings.Contains(u, "/")) || (j < i && u == "resolve") {
			return "", false
		}
		for sub := range strings.SplitSeq(u, "/") {
			if sub == "" || sub == "." || sub == ".." {
				return "", false
			}
		}
	}
	return segs[i+1], true
}

func isCommitSHA(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 40 && err == nil
}

func strongETag(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "W/") || strings.HasPrefix(s, "w/") {
		return ""
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if s == "" || strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r == '"' || r == 0x7f }) >= 0 {
		return ""
	}
	return `"` + s + `"`
}
