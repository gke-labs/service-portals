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
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

const maxRedirects = 10

var (
	errBlockedAddress   = errors.New("upstream address blocked")
	errTooManyRedirects = errors.New("stopped after too many redirects")

	cgnatPrefix   = netip.MustParsePrefix("100.64.0.0/10")
	thisNetPrefix = netip.MustParsePrefix("0.0.0.0/8")
	ipv4Broadcast = netip.MustParseAddr("255.255.255.255")
)

type hostRule struct {
	scheme   string
	host     string
	port     string
	wildcard bool
}

type hostAllowlist struct {
	exact     map[string][]hostRule
	wildcards []hostRule
}

func newHostAllowlist(entries []string, defaultScheme string) (*hostAllowlist, error) {
	if defaultScheme != "http" && defaultScheme != "https" {
		return nil, fmt.Errorf("invalid default scheme %q (must be http or https)", defaultScheme)
	}
	if len(entries) == 0 {
		return nil, errors.New("at least one allowed host is required")
	}
	a := &hostAllowlist{
		exact: make(map[string][]hostRule),
	}
	for _, raw := range entries {
		rule, err := parseAllowedHost(raw, defaultScheme)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed host %q: %w", raw, err)
		}
		if rule.wildcard {
			a.wildcards = append(a.wildcards, rule)
		} else {
			a.exact[rule.host] = append(a.exact[rule.host], rule)
		}
	}
	return a, nil
}

func parseAllowedHost(raw, defaultScheme string) (hostRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return hostRule{}, errors.New("empty entry")
	}
	scheme := defaultScheme
	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme = strings.ToLower(s[:idx])
		if scheme != "http" && scheme != "https" {
			return hostRule{}, fmt.Errorf("unsupported scheme %q", scheme)
		}
		s = s[idx+3:]
	}
	if s == "" || hasForbiddenHostChars(s) {
		return hostRule{}, errors.New("must be [scheme://]host[:port]")
	}
	wildcard := false
	if strings.HasPrefix(s, "*.") {
		wildcard = true
		s = s[2:]
	}
	if strings.Contains(s, "*") {
		return hostRule{}, errors.New("wildcard is only permitted as a leading '*.' prefix")
	}
	host, port, err := parseHostPort(s)
	if err != nil {
		return hostRule{}, err
	}
	if wildcard && net.ParseIP(host) != nil {
		return hostRule{}, errors.New("wildcard cannot match an IP literal")
	}
	return hostRule{
		scheme:   scheme,
		host:     host,
		port:     port,
		wildcard: wildcard,
	}, nil
}

func hasForbiddenHostChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '?' || c == '#' || c == '@' || c == '\\' {
			return true
		}
	}
	return false
}

func parseHostPort(raw string) (string, string, error) {
	if raw == "" || hasForbiddenHostChars(raw) {
		return "", "", errors.New("invalid host")
	}
	var host, port string
	if h, p, err := net.SplitHostPort(raw); err == nil {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", "", fmt.Errorf("invalid port %q", p)
		}
		host, port = h, strconv.FormatUint(n, 10)
	} else {
		host = raw
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
		if strings.Contains(host, ":") && net.ParseIP(host) == nil {
			return "", "", errors.New("invalid host or port")
		}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return "", "", errors.New("empty or malformed hostname")
	}
	return host, port, nil
}

func ruleMatchesPort(r hostRule, port string) bool {
	if r.port != "" {
		return port == r.port
	}
	return port == "" || port == "80" || port == "443"
}

func (a *hostAllowlist) match(rawHost string) (scheme, dialHost, keyHost string, ok bool) {
	host, port, err := parseHostPort(strings.TrimSpace(rawHost))
	if err != nil {
		return "", "", "", false
	}

	var matched *hostRule
	for i := range a.exact[host] {
		r := &a.exact[host][i]
		if ruleMatchesPort(*r, port) {
			matched = r
			break
		}
	}
	if matched == nil {
		for i := range a.wildcards {
			r := &a.wildcards[i]
			if strings.HasSuffix(host, "."+r.host) && ruleMatchesPort(*r, port) {
				if matched == nil || len(r.host) > len(matched.host) {
					matched = r
				}
			}
		}
	}
	if matched == nil {
		return "", "", "", false
	}

	if matched.port != "" {
		dialHost = net.JoinHostPort(host, matched.port)
	} else if net.ParseIP(host) != nil && strings.Contains(host, ":") {
		dialHost = "[" + host + "]"
	} else {
		dialHost = host
	}
	return matched.scheme, dialHost, dialHost, true
}

func isPrivateOrSpecialIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	return cgnatPrefix.Contains(addr) || thisNetPrefix.Contains(addr) || addr == ipv4Broadcast
}

func parseIPLiteral(host string) (netip.Addr, bool) {
	raw := net.ParseIP(host)
	if raw == nil {
		return netip.Addr{}, false
	}
	return netip.AddrFromSlice(raw)
}

func (h *Handler) safeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if h.isBlockedIP == nil {
			return dialer.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip, ok := parseIPLiteral(host); ok {
			if h.isBlockedIP(ip) {
				return nil, fmt.Errorf("%w: %s", errBlockedAddress, ip)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		// Reject the host if any resolved address is non-public, and dial the validated
		// IP directly so DNS rebinding cannot redirect the connection after validation.
		addrs := make([]netip.Addr, 0, len(ips))
		for _, ipAddr := range ips {
			ip, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok || h.isBlockedIP(ip) {
				return nil, fmt.Errorf("%w: %s resolved to %s", errBlockedAddress, host, ipAddr.IP)
			}
			addrs = append(addrs, ip.Unmap())
		}
		var firstErr error
		for _, ip := range addrs {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		return nil, firstErr
	}
}

func (h *Handler) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errTooManyRedirects
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return fmt.Errorf("%w: unsupported redirect scheme %q", errBlockedAddress, req.URL.Scheme)
	}
	host := req.URL.Hostname()
	if host == "" {
		return fmt.Errorf("%w: empty redirect host", errBlockedAddress)
	}
	if h.isBlockedIP != nil {
		if ip, ok := parseIPLiteral(host); ok && h.isBlockedIP(ip) {
			return fmt.Errorf("%w: redirect to %s", errBlockedAddress, ip)
		}
	}
	return nil
}
