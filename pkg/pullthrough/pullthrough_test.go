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

package pullthrough

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestParseAllowlistErrors(t *testing.T) {
	badInputs := [][]string{
		{""},
		{"   "},
		{"deb.debian.org,"},
		{",deb.debian.org"},
		{"deb.debian.org, ,ghcr.io"},
		{"*"},
		{"*."},
		{".pkg.dev"},
		{"*.*.pkg.dev"},
		{"a*.pkg.dev"},
		{"foo.*.pkg.dev"},
		{"127.0.0.1"},
		{"::1"},
		{"*.127.0.0.1"},
		{"deb.debian.org:443"},
		{"https://deb.debian.org"},
		{"deb.debian.org/path"},
		{"user@deb.debian.org"},
		{"-bad.example.com"},
		{"bad-.example.com"},
		{"bad..example.com"},
		{"deb.debian.org."},
		{strings.Repeat("a", 64) + ".com"},
	}
	for _, in := range badInputs {
		if _, err := ParseAllowlist(in); err == nil {
			t.Errorf("ParseAllowlist(%q) succeeded, want error", in)
		}
	}
}

func TestAllowlistFailClosed(t *testing.T) {
	empty, err := ParseAllowlist(nil)
	if err != nil {
		t.Fatalf("ParseAllowlist(nil): %v", err)
	}
	for _, a := range []*Allowlist{nil, {}, empty} {
		if a.Allowed("deb.debian.org") {
			t.Errorf("empty/nil Allowlist allowed deb.debian.org, want false")
		}
	}
}

func TestAllowlistMatching(t *testing.T) {
	a, err := ParseAllowlist([]string{"Deb.Debian.Org, ghcr.io", "*.PKG.DEV", "*.pkg.dev"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}

	allowed := []string{
		"deb.debian.org",
		"DEB.DEBIAN.ORG",
		"deb.debian.org:443",
		"deb.debian.org:80",
		"ghcr.io",
		"GHCR.IO:443",
		"us-docker.pkg.dev",
		"US-DOCKER.PKG.DEV:443",
		"a.b.pkg.dev",
	}
	for _, h := range allowed {
		if !a.Allowed(h) {
			t.Errorf("Allowed(%q) = false, want true", h)
		}
	}

	denied := []string{
		"",
		" ",
		"deb.debian.org ",
		" deb.debian.org",
		"deb.debian.org:443 ",
		"deb.debian.org:",
		"deb.debian.org:0",
		"deb.debian.org:65536",
		"deb.debian.org:abc",
		"deb.debian.org:+443",
		"deb.debian.org:443:443",
		"[deb.debian.org]:443",
		"user@deb.debian.org",
		"user:pass@deb.debian.org",
		"deb.debian.org/path",
		"deb.debian.org?q=1",
		"deb.debian.org#frag",
		"deb.debian.org.",
		"sub.deb.debian.org",
		"127.0.0.1",
		"127.0.0.1:443",
		"::1",
		"[::1]",
		"[::1]:443",
		"pkg.dev",
		"evilpkg.dev",
		".pkg.dev",
		"other.example.com",
	}
	for _, h := range denied {
		if a.Allowed(h) {
			t.Errorf("Allowed(%q) = true, want false", h)
		}
	}
}

func TestAllowlistReadOnlyMiddleware(t *testing.T) {
	allowed, err := ParseAllowlist([]string{"allowed.example.com"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	empty, err := ParseAllowlist(nil)
	if err != nil {
		t.Fatalf("ParseAllowlist(nil): %v", err)
	}

	calls := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	})

	// Nil and empty allowlists are fail-closed on GET and still enforce 405 on writes.
	for _, a := range []*Allowlist{nil, {}, empty} {
		rec := httptest.NewRecorder()
		a.ReadOnlyMiddleware(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://allowed.example.com/", nil))
		if rec.Code != http.StatusForbidden || calls != 0 {
			t.Fatalf("empty/nil GET: code=%d calls=%d, want 403/0", rec.Code, calls)
		}
		rec = httptest.NewRecorder()
		a.ReadOnlyMiddleware(next).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://allowed.example.com/", nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" || calls != 0 {
			t.Fatalf("empty/nil POST: code=%d allow=%q calls=%d", rec.Code, rec.Header().Get("Allow"), calls)
		}
	}

	h := allowed.ReadOnlyMiddleware(next)
	// Non-GET/HEAD rejected with 405 and Allow header.
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "http://allowed.example.com/", nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" || calls != 0 {
			t.Fatalf("%s: code=%d allow=%q calls=%d", m, rec.Code, rec.Header().Get("Allow"), calls)
		}
	}

	// Disallowed host rejected with 403.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://evil.example.com/", nil))
	if rec.Code != http.StatusForbidden || calls != 0 {
		t.Fatalf("disallowed host: code=%d calls=%d", rec.Code, calls)
	}

	// Allowed host with GET and HEAD passes through.
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "http://allowed.example.com/ok", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s allowed host: code=%d, want 200", m, rec.Code)
		}
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

func TestClientConfigDefaults(t *testing.T) {
	var cfg ClientConfig
	cfg.InitDefaults()
	if cfg.DialTimeout <= 0 || cfg.TLSHandshakeTimeout <= 0 || cfg.ResponseHeaderTimeout <= 0 {
		t.Fatalf("InitDefaults left non-positive timeouts: %+v", cfg)
	}
	if cfg.MaxRedirects != 10 {
		t.Fatalf("MaxRedirects = %d, want 10", cfg.MaxRedirects)
	}
	if cfg.AllowPrivateIPs {
		t.Fatal("AllowPrivateIPs = true, want false")
	}
}

func TestSSRFBlockedAddresses(t *testing.T) {
	var cfg ClientConfig
	cfg.InitDefaults()
	client := NewClient(cfg)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	blockedURLs := []string{
		srv.URL, // 127.0.0.1:<port>
		"http://127.0.0.1:80/",
		"http://[::1]:80/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/",
		"http://[::ffff:127.0.0.1]:80/",
		"http://[::ffff:169.254.169.254]:80/",
	}
	for _, rawURL := range blockedURLs {
		resp, err := client.Get(rawURL)
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("GET %s succeeded, want SSRF block error", rawURL)
			continue
		}
		if !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("GET %s error = %v, want 'not allowed'", rawURL, err)
		}
	}

	// AllowPrivateIPs: true permits connecting to loopback test server.
	cfg.AllowPrivateIPs = true
	allowClient := NewClient(cfg)
	resp, err := allowClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET %s with AllowPrivateIPs=true failed: %v", srv.URL, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("GET %s = %d %q, want 200 ok", srv.URL, resp.StatusCode, body)
	}
}

func TestIsBlockedIPAndDNSResolution(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"fe80::1",
		"fe80::1%eth0",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"fc00::1",
		"fd12:3456::1",
		"224.0.0.1",
		"ff02::1",
		"0.0.0.0",
		"0.1.2.3",
		"::",
		"100.64.0.1",
		"255.255.255.255",
	}
	for _, s := range blocked {
		if !isBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("isBlockedIP(%s) = false, want true", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		if isBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("isBlockedIP(%s) = true, want false", s)
		}
	}

	// Verify DNS resolution blocks when any resolved IP is private/mapped.
	dialFn := safeDialContext(&net.Dialer{}, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("93.184.216.34"),
			netip.MustParseAddr("::ffff:127.0.0.1"),
		}, nil
	})
	conn, err := dialFn(t.Context(), "tcp", "rebind.example.com:443")
	if err == nil {
		_ = conn.Close()
		t.Fatal("safeDialContext allowed mixed public+loopback DNS result, want error")
	}
	if !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("safeDialContext error = %v, want 'not allowed'", err)
	}
}

func TestRedirectsHeaderStrippingAndLimits(t *testing.T) {
	var targetHeaders http.Header
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHeaders = r.Header.Clone()
		_, _ = w.Write([]byte("target"))
	}))
	defer target.Close()

	var sameHeaders http.Header
	var origin *httptest.Server
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross":
			http.Redirect(w, r, target.URL+"/blob", http.StatusFound)
		case "/same":
			http.Redirect(w, r, origin.URL+"/final", http.StatusFound)
		case "/final":
			sameHeaders = r.Header.Clone()
			_, _ = w.Write([]byte("same"))
		case "/loop":
			http.Redirect(w, r, origin.URL+"/loop", http.StatusFound)
		case "/bad-scheme":
			w.Header().Set("Location", "file:///etc/passwd")
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer origin.Close()

	var cfg ClientConfig
	cfg.InitDefaults()
	cfg.AllowPrivateIPs = true
	cfg.MaxRedirects = 2
	client := NewClient(cfg)

	sendWithCreds := func(rawURL string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer secret-token")
		req.Header.Set("Proxy-Authorization", "Basic cHJveHk=")
		req.Header.Set("Cookie", "session=abc")
		req.Header.Set("X-Keep", "yes")
		return client.Do(req)
	}

	t.Run("cross-host strips sensitive headers", func(t *testing.T) {
		targetHeaders = nil
		resp, err := sendWithCreds(origin.URL + "/cross")
		if err != nil {
			t.Fatalf("cross-host GET: %v", err)
		}
		_ = resp.Body.Close()
		for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
			if got := targetHeaders.Get(h); got != "" {
				t.Errorf("cross-host redirect preserved %s=%q, want stripped", h, got)
			}
		}
		if got := targetHeaders.Get("X-Keep"); got != "yes" {
			t.Errorf("X-Keep = %q, want yes", got)
		}
	})

	t.Run("same-host preserves sensitive headers", func(t *testing.T) {
		sameHeaders = nil
		resp, err := sendWithCreds(origin.URL + "/same")
		if err != nil {
			t.Fatalf("same-host GET: %v", err)
		}
		_ = resp.Body.Close()
		if got := sameHeaders.Get("Authorization"); got != "Bearer secret-token" {
			t.Errorf("Authorization = %q, want preserved", got)
		}
		if got := sameHeaders.Get("Proxy-Authorization"); got != "Basic cHJveHk=" {
			t.Errorf("Proxy-Authorization = %q, want preserved", got)
		}
		if got := sameHeaders.Get("Cookie"); got != "session=abc" {
			t.Errorf("Cookie = %q, want preserved", got)
		}
	})

	t.Run("exceeding MaxRedirects fails", func(t *testing.T) {
		resp, err := sendWithCreds(origin.URL + "/loop")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("redirect loop succeeded, want error")
		}
		if !strings.Contains(err.Error(), "stopped after 2 redirects") {
			t.Errorf("redirect loop error = %v, want 'stopped after 2 redirects'", err)
		}
	})

	t.Run("disallowed redirect scheme fails", func(t *testing.T) {
		resp, err := sendWithCreds(origin.URL + "/bad-scheme")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("file:// redirect succeeded, want error")
		}
		if !strings.Contains(err.Error(), "disallowed scheme") {
			t.Errorf("file:// redirect error = %v, want 'disallowed scheme'", err)
		}
	})

	t.Run("subdomain, downgrade, and bounce redirects strip credentials", func(t *testing.T) {
		fn := checkRedirect(5)
		mustURL := func(s string) *url.URL {
			u, err := url.Parse(s)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", s, err)
			}
			return u
		}
		cases := []struct {
			name string
			via  []string
			to   string
		}{
			{"subdomain", []string{"https://example.com/a"}, "https://sub.example.com/b"},
			{"https downgrade", []string{"https://example.com/a"}, "http://example.com/b"},
			{"bounce via other host", []string{"https://a.example.com/1", "https://b.example.com/2"}, "https://a.example.com/3"},
		}
		for _, tc := range cases {
			req := &http.Request{
				URL: mustURL(tc.to),
				Header: http.Header{
					"Authorization":       {"Bearer secret"},
					"Proxy-Authorization": {"Basic x"},
					"Cookie":              {"s=1"},
				},
			}
			var via []*http.Request
			for _, u := range tc.via {
				via = append(via, &http.Request{URL: mustURL(u)})
			}
			if err := fn(req, via); err != nil {
				t.Fatalf("%s: CheckRedirect returned %v", tc.name, err)
			}
			for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
				if got := req.Header.Get(h); got != "" {
					t.Errorf("%s: header %s = %q, want stripped", tc.name, h, got)
				}
			}
		}
	})

	t.Run("MaxRedirects zero blocks first redirect", func(t *testing.T) {
		var zeroCfg ClientConfig
		zeroCfg.InitDefaults()
		zeroCfg.AllowPrivateIPs = true
		zeroCfg.MaxRedirects = 0
		resp, err := NewClient(zeroCfg).Get(origin.URL + "/same")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("GET with MaxRedirects=0 followed redirect, want error")
		}
	})
}
