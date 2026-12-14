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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
)

func TestMatchRule(t *testing.T) {
	mux := newRuleMux()
	aptImmutable := cacheRule{immutable: true}
	ghImmutable := cacheRule{immutable: true, ignorePrivate: true, requireOffHost: "github.com"}
	standard := cacheRule{}

	cases := []struct {
		host  string
		path  string
		query string
		want  cacheRule
	}{
		// APT immutable /pool/... packages and /dists/.../by-hash/... indices.
		{"deb.debian.org", "/debian/pool/main/c/curl/curl_8.5.0-2_amd64.deb", "", aptImmutable},
		{"security.debian.org", "/debian-security/pool/updates/main/o/openssl/libssl3_3.0.11_amd64.deb", "", aptImmutable},
		{"archive.ubuntu.com", "/ubuntu/pool/main/c/curl/curl-dbgsym_8.5.0-2_amd64.ddeb", "", aptImmutable},
		{"archive.ubuntu.com", "/ubuntu/pool/main/d/debian-installer/anna_1.93_amd64.udeb", "", aptImmutable},
		{"security.ubuntu.com", "/ubuntu/pool/main/c/curl/curl_8.5.0.dsc", "", aptImmutable},
		{"deb.debian.org", "/debian/pool/main/c/curl/curl_8.5.0.orig.tar.xz", "", aptImmutable},
		{"archive.ubuntu.com", "/pool/main/c/curl/curl_8.5.0-1.debian.tar.gz", "", aptImmutable},
		{"deb.debian.org", "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/0123456789abcdef", "", aptImmutable},
		{"security.ubuntu.com", "/dists/noble-security/main/i18n/by-hash/SHA512/deadbeef", "", aptImmutable},

		// APT mutable index files and non-matching / non-canonical paths keep standard RFC 9111.
		{"deb.debian.org", "/debian/dists/bookworm/InRelease", "", standard},
		{"deb.debian.org", "/debian/dists/bookworm/Release", "", standard},
		{"deb.debian.org", "/debian/dists/bookworm/main/binary-amd64/Packages.xz", "", standard},
		{"deb.debian.org", "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/", "", standard},
		{"deb.debian.org", "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256", "", standard},
		{"deb.debian.org", "/debian/pool/main/c/curl/README", "", standard},
		{"deb.debian.org", "/debian/pool/main/c/curl/.deb", "", standard},
		{"deb.debian.org", "/debian/pool/main/c/curl/foo.tar.", "", standard},
		{"deb.debian.org", "/debian/pool/main/c/curl/curl_8.5.0_amd64.deb", "v=1", standard},
		{"deb.debian.org", "/debian//pool/main/c/curl/curl_8.5.0_amd64.deb", "", standard},
		{"deb.debian.org", "/debian/pool/main/../curl_8.5.0_amd64.deb", "", standard},
		{"deb.debian.org", "/debian/pool/main/%2e%2e/curl_8.5.0_amd64.deb", "", standard},
		{"deb.debian.org:8080", "/debian/pool/main/c/curl/curl_8.5.0_amd64.deb", "", standard},

		// GitHub release downloads.
		{"github.com", "/cli/cli/releases/download/v2.60.0/gh_2.60.0_linux_amd64.tar.gz", "", ghImmutable},
		{"github.com", "/org/repo/releases/download/pkg%2Fv1.0.0/tool%20linux.zip", "", ghImmutable},

		// Non-release, floating latest, and non-canonical GitHub paths keep standard RFC 9111.
		{"github.com", "/cli/cli/releases/latest/download/gh_linux_amd64.tar.gz", "", standard},
		{"github.com", "/cli/cli/releases/tag/v2.60.0", "", standard},
		{"github.com", "/cli/cli/archive/refs/heads/main.tar.gz", "", standard},
		{"github.com", "/cli/cli/releases/download/v2.60.0/", "", standard},
		{"github.com", "/cli/cli/releases/download/v2.60.0/a/b", "", standard},
		{"github.com", "/cli/cli/releases/download/v2.60.0/gh.tar.gz", "token=1", standard},
		{"github.com", "/cli/cli/releases/download/v2.60.0/a%2Fb", "", standard},
		{"github.com", "/cli/cli/releases/download/..%2Fv1/gh.tar.gz", "", standard},
		{"github.com", "/cli/cli/releases/download/v2.60.0/%2e%2e", "", standard},
		{"github.com:8443", "/cli/cli/releases/download/v2.60.0/gh.tar.gz", "", standard},

		// Other hosts keep standard RFC 9111 even on matching paths.
		{"origin.example.com", "/debian/pool/main/c/curl/curl_8.5.0_amd64.deb", "", standard},
		{"evil.github.com", "/cli/cli/releases/download/v2.60.0/gh.tar.gz", "", standard},
	}

	for _, tc := range cases {
		if got := matchRule(mux, tc.host, tc.path, tc.query); got != tc.want {
			t.Errorf("matchRule(%q, %q, %q) = %+v, want %+v", tc.host, tc.path, tc.query, got, tc.want)
		}
	}
}

func TestAPTImmutableAndMutableIndexRules(t *testing.T) {
	var hits atomic.Int32
	var indexVersion atomic.Int32
	indexVersion.Store(1)

	aptSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		switch r.URL.Path {
		case "/debian/pool/main/c/curl/curl_8.5.0-2_amd64.deb":
			// Mirror omits Cache-Control: immutable (short max-age only).
			w.Header().Set("Content-Type", "application/vnd.debian.binary-package")
			w.Header().Set("Cache-Control", "max-age=60")
			_, _ = fmt.Fprintf(w, "deb-bytes-%d", n)
		case "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/abcdef0123":
			// Mirror omits Cache-Control entirely.
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = fmt.Fprintf(w, "by-hash-bytes-%d", n)
		case "/debian/dists/bookworm/InRelease":
			etag := fmt.Sprintf(`"idx-v%d"`, indexVersion.Load())
			w.Header().Set("ETag", etag)
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "inrelease-v%d", indexVersion.Load())
		case "/debian/pool/main/c/curl/missing_1.0_amd64.deb":
			http.Error(w, "not found", http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer aptSrv.Close()

	aptHosts, err := pullthrough.ParseAllowlist([]string{"deb.debian.org"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	env := newTestEnv(t, map[string]string{
		"deb.debian.org:80": aptSrv.Listener.Addr().String(),
	}, func(cfg *Config, _ *diskcache.Config) {
		cfg.AllowedHosts = aptHosts
		cfg.PlainHTTPHosts = aptHosts
		cfg.DefaultTTL = 10 * time.Second
	})

	// Immutable .deb and by-hash files stay cached indefinitely past max-age and DefaultTTL.
	for _, path := range []string{
		"/debian/pool/main/c/curl/curl_8.5.0-2_amd64.deb",
		"/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/abcdef0123",
	} {
		before := hits.Load()
		code, _, body1 := doProxyReq(t, env.proxy.URL, http.MethodGet, "deb.debian.org", path, nil)
		if code != http.StatusOK || hits.Load()-before != 1 {
			t.Fatalf("miss GET %s = (%d, hits=%d)", path, code, hits.Load()-before)
		}
		*env.now = env.now.Add(30 * 24 * time.Hour)
		code, _, body2 := doProxyReq(t, env.proxy.URL, http.MethodGet, "DEB.DEBIAN.ORG:80", path, nil)
		if code != http.StatusOK || body2 != body1 || hits.Load()-before != 1 {
			t.Fatalf("immutable GET %s = (%d, %q vs %q, hits=%d)", path, code, body2, body1, hits.Load()-before)
		}
		code, hdr, headBody := doProxyReq(t, env.proxy.URL, http.MethodHead, "deb.debian.org", path, nil)
		if code != http.StatusOK || headBody != "" || hdr.Get("Content-Length") != fmt.Sprint(len(body1)) || hits.Load()-before != 1 {
			t.Fatalf("immutable HEAD %s = (%d, cl=%q, hits=%d)", path, code, hdr.Get("Content-Length"), hits.Load()-before)
		}
	}

	// Mutable InRelease index expires after DefaultTTL and revalidates via 304 / 200.
	before := hits.Load()
	code, _, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "deb.debian.org", "/debian/dists/bookworm/InRelease", nil)
	if code != http.StatusOK || body != "inrelease-v1" || hits.Load()-before != 1 {
		t.Fatalf("InRelease initial = (%d, %q, hits=%d)", code, body, hits.Load()-before)
	}
	*env.now = env.now.Add(15 * time.Second)
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "deb.debian.org", "/debian/dists/bookworm/InRelease", nil)
	if code != http.StatusOK || body != "inrelease-v1" || hits.Load()-before != 2 {
		t.Fatalf("InRelease 304 revalidate = (%d, %q, hits=%d)", code, body, hits.Load()-before)
	}
	indexVersion.Store(2)
	*env.now = env.now.Add(15 * time.Second)
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "deb.debian.org", "/debian/dists/bookworm/InRelease", nil)
	if code != http.StatusOK || body != "inrelease-v2" || hits.Load()-before != 3 {
		t.Fatalf("InRelease 200 refresh = (%d, %q, hits=%d)", code, body, hits.Load()-before)
	}

	// Non-200 on an immutable APT path is not cached.
	before = hits.Load()
	c1, _, _ := doProxyReq(t, env.proxy.URL, http.MethodGet, "deb.debian.org", "/debian/pool/main/c/curl/missing_1.0_amd64.deb", nil)
	c2, _, _ := doProxyReq(t, env.proxy.URL, http.MethodGet, "deb.debian.org", "/debian/pool/main/c/curl/missing_1.0_amd64.deb", nil)
	if c1 != http.StatusNotFound || c2 != http.StatusNotFound || hits.Load()-before != 2 {
		t.Fatalf("404 .deb = (%d, %d, hits=%d), want (404, 404, 2)", c1, c2, hits.Load()-before)
	}
}

func TestGitHubReleaseDownloadRule(t *testing.T) {
	var ghHits, cdnHits atomic.Int32
	var lastCDNAuth atomic.Value

	cdnSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := cdnHits.Add(1)
		lastCDNAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/gzip")
		switch r.URL.Path {
		case "/assets/no-store":
			w.Header().Set("Cache-Control", "private, no-store")
			_, _ = fmt.Fprintf(w, "nostore-%d", n)
		case "/assets/set-cookie":
			w.Header().Set("Cache-Control", "private, max-age=60")
			w.Header().Set("Set-Cookie", "cdn_sess=1; Path=/")
			_, _ = fmt.Fprintf(w, "cookie-asset-%d", n)
		case "/assets/private-repo":
			w.Header().Set("Cache-Control", "private, max-age=300")
			_, _ = io.WriteString(w, "secret-private-asset")
		default:
			// Simulate signed Azure Blob SAS response with private + short max-age.
			w.Header().Set("Cache-Control", "private, max-age=60")
			w.Header().Set("ETag", `"blob-etag"`)
			_, _ = fmt.Fprintf(w, "public-release-asset-%d", n)
		}
	}))
	defer cdnSrv.Close()

	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := ghHits.Add(1)
		switch r.URL.Path {
		case "/org/repo/releases/download/v1.0.0/tool.tar.gz":
			loc := fmt.Sprintf("https://objects.githubusercontent.com/assets/tool?sig=sas-%d", n)
			http.Redirect(w, r, loc, http.StatusFound)
		case "/org/repo/releases/download/v1.0.0/nostore.tar.gz":
			http.Redirect(w, r, "https://release-assets.githubusercontent.com/assets/no-store?sig=1", http.StatusFound)
		case "/org/repo/releases/download/v1.0.0/cookie.tar.gz":
			http.Redirect(w, r, "https://objects.githubusercontent.com/assets/set-cookie?sig=1", http.StatusFound)
		case "/org/sso/releases/download/v1.0.0/sso.tar.gz":
			http.Redirect(w, r, "https://github.com/login?return_to=%2Forg%2Fsso", http.StatusFound)
		case "/login":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Cache-Control", "max-age=0, private, must-revalidate")
			w.Header().Set("Set-Cookie", "_gh_sess=abc; HttpOnly")
			_, _ = fmt.Fprintf(w, "<html>login-%d</html>", n)
		case "/org/repo/releases/download/v1.0.0/samehost.tar.gz":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Cache-Control", "private, max-age=60")
			_, _ = fmt.Fprintf(w, "<html>interstitial-%d</html>", n)
		case "/org/private/releases/download/v1.0.0/secret.tar.gz":
			if r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == "" {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, "https://objects.githubusercontent.com/assets/private-repo?sig=priv", http.StatusFound)
		case "/org/repo/releases/latest/download/tool.tar.gz":
			// Floating latest URL stays on standard RFC 9111 (private CDN response is not cached).
			http.Redirect(w, r, fmt.Sprintf("https://objects.githubusercontent.com/assets/latest?sig=%d", n), http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	allow, err := pullthrough.ParseAllowlist([]string{"github.com"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	env := newTestEnv(t, map[string]string{
		"github.com:443":                           ghSrv.Listener.Addr().String(),
		"objects.githubusercontent.com:443":        cdnSrv.Listener.Addr().String(),
		"release-assets.githubusercontent.com:443": cdnSrv.Listener.Addr().String(),
	}, func(cfg *Config, _ *diskcache.Config) {
		cfg.AllowedHosts = allow
		cfg.DefaultTTL = 10 * time.Second
	})

	// 1. Public release asset follows 302 redirect, ignores CDN private/max-age, and caches immutably under canonical github.com key.
	releasePath := "/org/repo/releases/download/v1.0.0/tool.tar.gz"
	code, hdr, body := doProxyReq(t, env.proxy.URL, http.MethodGet, "github.com", releasePath, nil)
	if code != http.StatusOK || body != "public-release-asset-1" || hdr.Get("Content-Type") != "application/gzip" {
		t.Fatalf("release miss = (%d, %q, ct=%q)", code, body, hdr.Get("Content-Type"))
	}
	if ghHits.Load() != 1 || cdnHits.Load() != 1 {
		t.Fatalf("hits = (gh=%d, cdn=%d), want (1, 1)", ghHits.Load(), cdnHits.Load())
	}

	// Well past CDN max-age=60 and DefaultTTL, GET and HEAD still hit cache with zero upstream calls.
	*env.now = env.now.Add(30 * 24 * time.Hour)
	code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "GITHUB.COM:443", releasePath, nil)
	if code != http.StatusOK || body != "public-release-asset-1" || ghHits.Load() != 1 || cdnHits.Load() != 1 {
		t.Fatalf("cached release GET = (%d, %q, gh=%d, cdn=%d)", code, body, ghHits.Load(), cdnHits.Load())
	}
	code, hdr, headBody := doProxyReq(t, env.proxy.URL, http.MethodHead, "github.com", releasePath, nil)
	if code != http.StatusOK || headBody != "" || hdr.Get("Content-Length") != fmt.Sprint(len("public-release-asset-1")) || ghHits.Load() != 1 || cdnHits.Load() != 1 {
		t.Fatalf("cached release HEAD = (%d, cl=%q, gh=%d, cdn=%d)", code, hdr.Get("Content-Length"), ghHits.Load(), cdnHits.Load())
	}

	// 2. Private repo release with Authorization/Cookie bypasses cache, strips auth across redirect, and never leaks to unauthenticated callers.
	privatePath := "/org/private/releases/download/v1.0.0/secret.tar.gz"
	for _, hdrs := range []map[string]string{
		{"Authorization": "Bearer ghp_secret"},
		{"Cookie": "user_session=xyz"},
	} {
		code, _, body = doProxyReq(t, env.proxy.URL, http.MethodGet, "github.com", privatePath, hdrs)
		if code != http.StatusOK || body != "secret-private-asset" {
			t.Fatalf("auth private release = (%d, %q)", code, body)
		}
		if got := lastCDNAuth.Load().(string); got != "" {
			t.Fatalf("Authorization leaked to CDN: %q", got)
		}
	}
	code, _, _ = doProxyReq(t, env.proxy.URL, http.MethodGet, "github.com", privatePath, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unauthenticated private release = %d, want 404", code)
	}

	// 3. Cache-Control: no-store, Set-Cookie, and responses that stay on github.com
	// (e.g. login/SSO redirects or interstitials) are never cached.
	for _, uncachedPath := range []string{
		"/org/repo/releases/download/v1.0.0/nostore.tar.gz",
		"/org/repo/releases/download/v1.0.0/cookie.tar.gz",
		"/org/sso/releases/download/v1.0.0/sso.tar.gz",
		"/org/repo/releases/download/v1.0.0/samehost.tar.gz",
	} {
		beforeGH := ghHits.Load()
		c1, _, b1 := doProxyReq(t, env.proxy.URL, http.MethodGet, "github.com", uncachedPath, nil)
		c2, _, b2 := doProxyReq(t, env.proxy.URL, http.MethodGet, "github.com", uncachedPath, nil)
		if c1 != http.StatusOK || c2 != http.StatusOK || b1 == b2 || ghHits.Load()-beforeGH < 2 {
			t.Fatalf("%s = (%d/%q, %d/%q, gh=%d), want uncached", uncachedPath, c1, b1, c2, b2, ghHits.Load()-beforeGH)
		}
	}

	// 4. Floating /releases/latest/download/... stays on standard RFC 9111 (private response not cached).
	beforeGH := ghHits.Load()
	_, _, b1 := doProxyReq(t, env.proxy.URL, http.MethodGet, "github.com", "/org/repo/releases/latest/download/tool.tar.gz", nil)
	_, _, b2 := doProxyReq(t, env.proxy.URL, http.MethodGet, "github.com", "/org/repo/releases/latest/download/tool.tar.gz", nil)
	if b1 == b2 || ghHits.Load()-beforeGH != 2 {
		t.Fatalf("latest release = (%q, %q, gh=%d), want uncached private", b1, b2, ghHits.Load()-beforeGH)
	}

	// Only the single public release asset should be stored on disk.
	entries, err := os.ReadDir(env.cacheDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("cache dir entries = %d, want 1", len(entries))
	}
}
