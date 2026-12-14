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
	"net/http"
	"net/url"
	"slices"
	"strings"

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

// cacheRule describes path-matched overrides on top of standard RFC 9111 caching.
// The zero value preserves standard RFC 9111 behavior unchanged.
type cacheRule struct {
	// immutable stores cacheable responses without expiry regardless of upstream
	// max-age or DefaultTTL.
	immutable bool
	// ignorePrivate permits caching responses carrying Cache-Control: private
	// (such as signed CDN SAS redirects for public GitHub release assets) while
	// still honoring non-200 status codes, Vary: *, Cache-Control: no-store,
	// and Set-Cookie.
	ignorePrivate bool
	// requireOffHost, when non-empty, requires the final response URL host to
	// differ from this host (e.g. GitHub release downloads must redirect off
	// github.com to an asset host rather than serving a github.com HTML page).
	requireOffHost string
}

// cacheable reports whether resp may be stored in the shared cache under r.
func (r cacheRule) cacheable(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	// Never cache session/cookie-setting responses under immutable or
	// ignorePrivate rules (e.g. login/SSO interstitials).
	if (r.immutable || r.ignorePrivate) && len(resp.Header.Values("Set-Cookie")) > 0 {
		return false
	}
	if r.requireOffHost != "" {
		if resp.Request == nil || resp.Request.URL == nil || strings.EqualFold(resp.Request.URL.Hostname(), r.requireOffHost) {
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
type ruleMatcher func(escapedPath string) cacheRule

func (ruleMatcher) ServeHTTP(http.ResponseWriter, *http.Request) {}

// newRuleMux builds the host/path dispatch mux for built-in immutable rules.
func newRuleMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("github.com/{org}/{repo}/releases/download/{tag}/{asset}", ruleMatcher(githubReleaseRule))
	for _, host := range aptArchiveHosts {
		mux.Handle(host+"/", ruleMatcher(aptCacheRule))
	}
	return mux
}

// matchRule returns the cacheRule for a canonical host (lowercase, default port
// stripped), escaped path, and raw query. Non-default ports, query strings, and
// non-canonical or traversal paths always fall back to standard RFC 9111 caching.
func matchRule(mux *http.ServeMux, host, escapedPath, rawQuery string) cacheRule {
	if rawQuery != "" || host == "" || strings.Contains(host, ":") || !strings.HasPrefix(escapedPath, "/") {
		return cacheRule{}
	}
	// Pass escapedPath as URL.Path so percent-encoded slashes in a GitHub tag
	// (e.g. pkg%2Fv1.0) stay within the single {tag} wildcard segment.
	h, _ := mux.Handler(&http.Request{Method: http.MethodGet, Host: host, URL: &url.URL{Path: escapedPath}})
	if m, ok := h.(ruleMatcher); ok {
		return m(escapedPath)
	}
	return cacheRule{}
}

// githubReleaseRule validates canonical github.com/{org}/{repo}/releases/download/{tag}/{asset}
// paths and enables immutable caching that ignores ephemeral CDN SAS Cache-Control directives
// once redirected off github.com to an asset host.
func githubReleaseRule(escapedPath string) cacheRule {
	segs := strings.Split(escapedPath[1:], "/")
	if len(segs) != 6 || segs[2] != "releases" || segs[3] != "download" {
		return cacheRule{}
	}
	for i, seg := range segs {
		if i != 2 && i != 3 && !isValidSegment(seg, i == 4) {
			return cacheRule{}
		}
	}
	return cacheRule{immutable: true, ignorePrivate: true, requireOffHost: "github.com"}
}

// aptCacheRule marks Debian/Ubuntu /pool/... package files (.deb, .ddeb, .udeb,
// .dsc, .tar.*) and /dists/.../by-hash/<algo>/<hash> content-addressed index
// files as immutable, leaving mutable index paths (InRelease, Release,
// Packages.*) on standard TTL + revalidation.
func aptCacheRule(escapedPath string) cacheRule {
	segs := strings.Split(escapedPath[1:], "/")
	for _, seg := range segs {
		if !isValidSegment(seg, false) {
			return cacheRule{}
		}
	}
	if poolIdx := slices.Index(segs, "pool"); poolIdx >= 0 && poolIdx < len(segs)-1 && !slices.Contains(segs[:poolIdx], "dists") {
		return cacheRule{immutable: isImmutableAPTFile(segs[len(segs)-1])}
	}
	distsIdx, byHashIdx := slices.Index(segs, "dists"), slices.Index(segs, "by-hash")
	if distsIdx >= 0 && byHashIdx > distsIdx+1 && len(segs) == byHashIdx+3 {
		return cacheRule{immutable: true}
	}
	return cacheRule{}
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
