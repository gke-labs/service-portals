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
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/gke-labs/service-portals/pkg/pullthrough"
)

// aptArchiveHosts are the official Debian and Ubuntu archive hosts whose
// /pool/... package files and /dists/.../by-hash/... indices are immutable
// even though mirrors typically omit Cache-Control: immutable.
var aptArchiveHosts = []string{
	"deb.debian.org",
	"security.debian.org",
	"archive.ubuntu.com",
	"security.ubuntu.com",
}

// Rule describes host/path overrides on top of standard RFC 9111 caching.
// The zero value preserves standard RFC 9111 behavior unchanged.
type Rule struct {
	// Immutable stores cacheable responses without expiry regardless of upstream
	// max-age or DefaultTTL.
	Immutable bool
	// ignorePrivate permits caching responses carrying Cache-Control: private
	// (such as signed CDN SAS redirects for public GitHub release assets) while
	// still honoring non-200 status codes, Vary: *, Cache-Control: no-store,
	// and Set-Cookie.
	ignorePrivate bool
	// RequireOffHost, when non-empty, requires the final response URL host to
	// differ from this host (e.g. redirect-only download endpoints must land
	// off-host rather than caching an HTML or error page from the API host).
	RequireOffHost string
	// CacheKey optionally overrides the canonical cache key for this request
	// so aliased download URLs share a single cached entry.
	CacheKey string
	// Deny rejects the request with 403 Forbidden before cache lookup or proxy.
	Deny bool
	// hasMaxStale reports whether maxStaleIfError overrides Config.MaxStaleIfError.
	hasMaxStale     bool
	maxStaleIfError time.Duration
}

// cacheable reports whether resp may be stored in the shared cache under r.
func (r Rule) cacheable(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	// Never cache session/cookie-setting responses under immutable or
	// ignorePrivate rules (e.g. login/SSO interstitials).
	if (r.Immutable || r.ignorePrivate) && len(resp.Header.Values("Set-Cookie")) > 0 {
		return false
	}
	if r.RequireOffHost != "" {
		if resp.Request == nil || resp.Request.URL == nil || strings.EqualFold(resp.Request.URL.Hostname(), r.RequireOffHost) {
			return false
		}
	}
	if !r.ignorePrivate {
		return pullthrough.Cacheable(resp)
	}
	if resp.StatusCode != http.StatusOK {
		return false
	}
	// Strip only "private" so pullthrough.Cacheable still enforces Vary: * and
	// Cache-Control: no-store.
	hdr := make(http.Header, 2)
	if vary := resp.Header.Values("Vary"); len(vary) > 0 {
		hdr["Vary"] = vary
	}
	for _, v := range resp.Header.Values("Cache-Control") {
		for part := range strings.SplitSeq(v, ",") {
			name, _, _ := strings.Cut(part, "=")
			if !strings.EqualFold(strings.TrimSpace(name), "private") {
				hdr.Add("Cache-Control", part)
			}
		}
	}
	return pullthrough.Cacheable(&http.Response{StatusCode: resp.StatusCode, Header: hdr})
}

// ruleMatcher adapts a path-matching function to http.Handler so http.ServeMux
// can perform host/path dispatch via Handler(req) without emitting synthetic
// 301 redirects for non-canonical or traversal paths.
type ruleMatcher func(escapedPath string) Rule

func (ruleMatcher) ServeHTTP(http.ResponseWriter, *http.Request) {}

type staleMatcher time.Duration

func (staleMatcher) ServeHTTP(http.ResponseWriter, *http.Request) {}

// newStaleMux compiles caller-configured per-path stale-if-error bounds into a
// ServeMux separate from newRuleMux so overrides cannot shadow built-in rules.
func newStaleMux(pathMaxStale map[string]time.Duration) (*http.ServeMux, error) {
	if len(pathMaxStale) == 0 {
		return nil, nil
	}
	mux := http.NewServeMux()
	for pattern, d := range pathMaxStale {
		if d < 0 {
			return nil, fmt.Errorf("max stale-if-error for pattern %q (%v) must be non-negative", pattern, d)
		}
		if err := registerStaleRule(mux, pattern, d); err != nil {
			return nil, err
		}
	}
	return mux, nil
}

func registerStaleRule(mux *http.ServeMux, pattern string, d time.Duration) (err error) {
	if pattern == "" || strings.ContainsAny(pattern, " \t") {
		return fmt.Errorf("invalid max stale-if-error pattern %q", pattern)
	}
	if i := strings.IndexByte(pattern, '/'); i > 0 {
		pattern = strings.ToLower(pattern[:i]) + pattern[i:]
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("invalid max stale-if-error pattern %q: %v", pattern, r)
		}
	}()
	mux.Handle(pattern, staleMatcher(d))
	return nil
}

func applyStaleRule(mux *http.ServeMux, host, reqPath string, rule *Rule) {
	if mux == nil || host == "" || !strings.HasPrefix(reqPath, "/") {
		return
	}
	p := path.Clean(reqPath)
	if strings.HasSuffix(reqPath, "/") && p != "/" {
		p += "/"
	}
	h, _ := mux.Handler(&http.Request{Method: http.MethodGet, Host: host, URL: &url.URL{Path: p}})
	if d, ok := h.(staleMatcher); ok {
		rule.hasMaxStale = true
		rule.maxStaleIfError = time.Duration(d)
	}
}

// newRuleMux builds the host/path dispatch mux for built-in immutable rules.
func newRuleMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("github.com/{org}/{repo}/releases/download/{tag}/{asset}", ruleMatcher(githubReleaseRule))
	for _, host := range aptArchiveHosts {
		mux.Handle(host+"/", ruleMatcher(aptCacheRule))
	}
	return mux
}

// matchRule returns the Rule for a canonical host (lowercase, default port
// stripped), escaped path, and raw query. Non-default ports, query strings, and
// non-canonical or traversal paths always fall back to standard RFC 9111 caching.
func matchRule(mux *http.ServeMux, host, escapedPath, rawQuery string) Rule {
	if rawQuery != "" || host == "" || strings.Contains(host, ":") || !strings.HasPrefix(escapedPath, "/") {
		return Rule{}
	}
	// Pass escapedPath as URL.Path so percent-encoded slashes in a GitHub tag
	// (e.g. pkg%2Fv1.0) stay within the single {tag} wildcard segment.
	h, _ := mux.Handler(&http.Request{Method: http.MethodGet, Host: host, URL: &url.URL{Path: escapedPath}})
	if m, ok := h.(ruleMatcher); ok {
		return m(escapedPath)
	}
	return Rule{}
}

// githubReleaseRule validates canonical github.com/{org}/{repo}/releases/download/{tag}/{asset}
// paths and enables immutable caching that ignores ephemeral CDN SAS Cache-Control directives
// once redirected off github.com to an asset host.
func githubReleaseRule(escapedPath string) Rule {
	segs := strings.Split(escapedPath[1:], "/")
	if len(segs) != 6 || segs[2] != "releases" || segs[3] != "download" {
		return Rule{}
	}
	for i, seg := range segs {
		if i != 2 && i != 3 && !isValidSegment(seg, i == 4) {
			return Rule{}
		}
	}
	return Rule{Immutable: true, ignorePrivate: true, RequireOffHost: "github.com"}
}

// aptCacheRule marks Debian/Ubuntu /pool/... package files (.deb, .ddeb, .udeb,
// .dsc, .tar.*) and /dists/.../by-hash/<algo>/<hash> content-addressed index
// files as immutable, leaving mutable index paths (InRelease, Release,
// Packages.*) on standard TTL + revalidation.
func aptCacheRule(escapedPath string) Rule {
	segs := strings.Split(escapedPath[1:], "/")
	for _, seg := range segs {
		if !isValidSegment(seg, false) {
			return Rule{}
		}
	}
	if poolIdx := slices.Index(segs, "pool"); poolIdx >= 0 && poolIdx < len(segs)-1 && !slices.Contains(segs[:poolIdx], "dists") {
		return Rule{Immutable: isImmutableAPTFile(segs[len(segs)-1])}
	}
	distsIdx, byHashIdx := slices.Index(segs, "dists"), slices.Index(segs, "by-hash")
	if distsIdx >= 0 && byHashIdx > distsIdx+1 && len(segs) == byHashIdx+3 {
		return Rule{Immutable: true}
	}
	return Rule{}
}

func isImmutableAPTFile(name string) bool {
	for _, ext := range []string{".deb", ".ddeb", ".udeb", ".dsc"} {
		if strings.HasSuffix(name, ext) && len(name) > len(ext) {
			return true
		}
	}
	i := strings.LastIndex(name, ".tar.")
	return i > 0 && i+len(".tar.") < len(name) && !strings.HasSuffix(name, ".")
}

// isValidSegment rejects empty, malformed, NUL/backslash-containing, and "."/".."
// segments (including percent-encoded forms). Encoded slashes are allowed only
// when allowSlash is true (e.g. Git tags containing "/").
func isValidSegment(seg string, allowSlash bool) bool {
	unescaped, err := url.PathUnescape(seg)
	if seg == "" || err != nil || unescaped == "" || (!allowSlash && strings.Contains(unescaped, "/")) {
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
