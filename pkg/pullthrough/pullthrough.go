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
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

var blockedV4Prefixes = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),     // "this" network (RFC 1122)
	netip.MustParsePrefix("100.64.0.0/10"), // shared address space / CGNAT (RFC 6598)
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved and limited broadcast
}

// Allowlist matches upstream hostnames against exact hosts and *.suffix patterns.
// An empty or nil Allowlist is fail-closed and denies all hosts.
type Allowlist struct {
	exact    map[string]struct{}
	suffixes []string // leading-dot lowercase suffixes, e.g. ".pkg.dev"
}

// ParseAllowlist parses slice or comma-separated entries of exact hostnames
// (e.g. "deb.debian.org") and wildcard suffixes (canonical syntax "*.pkg.dev").
// An empty slice produces a fail-closed Allowlist; empty or malformed entries
// and bare "*" are rejected.
func ParseAllowlist(entries []string) (*Allowlist, error) {
	a := &Allowlist{exact: make(map[string]struct{})}
	for _, entry := range entries {
		for _, raw := range strings.Split(entry, ",") {
			token := strings.TrimSpace(raw)
			if token == "" {
				return nil, errors.New("empty allowlist entry")
			}
			if suffix, ok := strings.CutPrefix(token, "*."); ok {
				norm, ok := normalizeHostname(suffix)
				if !ok {
					return nil, fmt.Errorf("invalid allowlist wildcard %q", token)
				}
				if dotSuffix := "." + norm; !slices.Contains(a.suffixes, dotSuffix) {
					a.suffixes = append(a.suffixes, dotSuffix)
				}
				continue
			}
			norm, ok := normalizeHostname(token)
			if !ok {
				return nil, fmt.Errorf("invalid allowlist host %q", token)
			}
			a.exact[norm] = struct{}{}
		}
	}
	return a, nil
}

// Allowed reports whether host matches an allowlist entry after case-insensitive
// normalization and stripping an optional valid :port. Empty hosts, IP literals,
// userinfo, paths, and leading or trailing whitespace are rejected.
func (a *Allowlist) Allowed(host string) bool {
	if a == nil || (len(a.exact) == 0 && len(a.suffixes) == 0) {
		return false
	}
	h, ok := parseCandidateHost(host)
	if !ok {
		return false
	}
	if _, ok := a.exact[h]; ok {
		return true
	}
	for _, s := range a.suffixes {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return false
}

// ReadOnlyMiddleware enforces read-only HTTP methods (GET and HEAD, returning
// 405 with an Allow header) and this fail-closed host allowlist (returning 403)
// before delegating to next.
func (a *Allowlist) ReadOnlyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !a.Allowed(r.Host) {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func parseCandidateHost(raw string) (string, bool) {
	if raw == "" || strings.HasPrefix(raw, "[") {
		return "", false
	}
	host := raw
	if strings.Contains(raw, ":") {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", false
		}
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return "", false
		}
		host = h
	}
	return normalizeHostname(host)
}

// normalizeHostname validates an ASCII DNS hostname (rejecting IP literals,
// all-numeric TLDs, wildcards, ports, paths, userinfo, and whitespace) and
// returns its lowercase form.
func normalizeHostname(s string) (string, bool) {
	if len(s) == 0 || len(s) > 253 {
		return "", false
	}
	labels := strings.Split(s, ".")
	for i, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", false
		}
		hasLetter := false
		for j := range len(lbl) {
			c := lbl[j]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				hasLetter = true
			} else if (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
		if i == len(labels)-1 && !hasLetter {
			return "", false
		}
	}
	return strings.ToLower(s), true
}

// ClientConfig configures the SSRF-safe HTTP client returned by NewClient.
type ClientConfig struct {
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	MaxRedirects          int
	AllowPrivateIPs       bool
}

// InitDefaults sets default configuration values.
func (c *ClientConfig) InitDefaults() {
	c.DialTimeout = 10 * time.Second
	c.TLSHandshakeTimeout = 10 * time.Second
	c.ResponseHeaderTimeout = 30 * time.Second
	c.MaxRedirects = 10
	c.AllowPrivateIPs = false
}

// NewClient creates an HTTP client that blocks connections to private, loopback,
// link-local, multicast, and unspecified IPs (unless cfg.AllowPrivateIPs is true)
// and strips sensitive headers across cross-host redirects.
// Callers should call cfg.InitDefaults() before overriding fields.
func NewClient(cfg ClientConfig) *http.Client {
	dialer := &net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second}
	dialCtx := dialer.DialContext
	if !cfg.AllowPrivateIPs {
		dialCtx = safeDialContext(dialer, net.DefaultResolver.LookupNetIP)
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:           dialCtx,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
			ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
			ExpectContinueTimeout: time.Second,
		},
		CheckRedirect: checkRedirect(cfg.MaxRedirects),
	}
}

func safeDialContext(dialer *net.Dialer, lookup func(context.Context, string, string) ([]netip.Addr, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			ips = []netip.Addr{ip}
		} else {
			lookupNet := "ip"
			if strings.HasSuffix(network, "4") {
				lookupNet = "ip4"
			} else if strings.HasSuffix(network, "6") {
				lookupNet = "ip6"
			}
			if ips, err = lookup(ctx, lookupNet, host); err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("dialing %s: no addresses resolved", host)
			}
		}
		for _, ip := range ips {
			if isBlockedIP(ip) {
				return nil, fmt.Errorf("dialing %s: address %s is not allowed", host, ip)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return nil, lastErr
			}
		}
		return nil, lastErr
	}
}

func isBlockedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedV4Prefixes {
		if addr.Is4() && p.Contains(addr) {
			return true
		}
	}
	return false
}

func checkRedirect(maxRedirects int) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if req.URL == nil {
			return errors.New("redirect missing URL")
		}
		if scheme := strings.ToLower(req.URL.Scheme); scheme != "http" && scheme != "https" {
			return fmt.Errorf("redirect to disallowed scheme %q", req.URL.Scheme)
		}
		if len(via) > maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		for _, prev := range via {
			if !sameRedirectOrigin(prev.URL, req.URL) {
				req.Header.Del("Authorization")
				req.Header.Del("Proxy-Authorization")
				req.Header.Del("Cookie")
				break
			}
		}
		return nil
	}
}

func sameRedirectOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	sa, sb := strings.ToLower(a.Scheme), strings.ToLower(b.Scheme)
	if sa != sb || !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	portOf := func(u *url.URL, scheme string) string {
		if p := u.Port(); p != "" {
			return p
		}
		if scheme == "https" {
			return "443"
		}
		return "80"
	}
	return portOf(a, sa) == portOf(b, sb)
}
