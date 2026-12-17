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

package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"golang.org/x/net/http/httpguts"
)

type HTTPProxy struct {
	TargetURL  *url.URL
	AuthToken  string
	AuthHeader string

	signer *CertSigner

	Transport http.RoundTripper
}

func NewHTTPProxy(targetURL *url.URL, authToken, authHeader string, caCertPath, caKeyPath string) (*HTTPProxy, error) {
	p := &HTTPProxy{
		TargetURL:  targetURL,
		AuthToken:  authToken,
		AuthHeader: authHeader,
		Transport:  http.DefaultTransport,
	}

	if os.Getenv("OTEL_INSTRUMENTATION_ENABLED") == "true" {
		p.Transport = NewOTelTransport(p.Transport)
	}

	if caCertPath != "" && caKeyPath != "" {
		signer, err := NewCertSigner(caCertPath, caKeyPath)
		if err != nil {
			return nil, err
		}
		p.signer = signer
	}

	return p, nil
}

// HostWithoutPort returns host with any trailing :port stripped.
// If host does not contain a port or cannot be split, host is returned unchanged.
func HostWithoutPort(host string) string {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	return h
}

func (p *HTTPProxy) GetCertificate(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if p.signer == nil {
		return nil, errors.New("no CA configured to sign certificate")
	}
	return p.signer.GetCertificate(info)
}

func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		// Reject CONNECT / explicit HTTP_PROXY mode with 405 Method Not Allowed.
		// Workloads are intercepted transparently at the packet level (via NRI or sidecar
		// iptables redirection) rather than speaking to an explicit proxy. Rejecting CONNECT
		// prevents an egress hole where a client connects to the proxy and tunnels arbitrary
		// inner Host requests through the proxy's unfiltered egress.
		http.Error(w, "CONNECT not allowed", http.StatusMethodNotAllowed)
		return
	}

	p.proxyRequest(w, r)
}

func (p *HTTPProxy) proxyRequest(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.URL.Scheme = p.TargetURL.Scheme
	outReq.URL.Host = p.TargetURL.Host
	outReq.Host = p.TargetURL.Host

	if p.AuthToken != "" {
		if p.AuthHeader == "Authorization" {
			outReq.Header.Set(p.AuthHeader, "Bearer "+p.AuthToken)
		} else {
			outReq.Header.Set(p.AuthHeader, p.AuthToken)
		}
	}

	Forward(w, outReq, p.Transport)
}

// Forward sends req via transport and writes the upstream response to w.
// It removes RFC 7230 hop-by-hop headers from both the request and response,
// strips X-Forwarded-For from requests and internal X-Service-Portal-*
// headers and trailers from responses (returning the stripped portal headers
// under canonical header keys), copies trailers, streams the body, and tunnels
// HTTP 101 Switching Protocols upgrades for allowlisted protocols (WebSocket
// and SPDY/3.1).
func Forward(w http.ResponseWriter, req *http.Request, transport http.RoundTripper) http.Header {
	if transport == nil {
		transport = http.DefaultTransport
	}

	reqUpType := upgradeType(req.Header)
	if !isASCIIPrint(reqUpType) {
		log.Printf("Proxy error: invalid upgrade protocol %q", reqUpType)
		w.WriteHeader(http.StatusBadRequest)
		return nil
	}
	if reqUpType != "" && !isAllowedUpgradeProtocol(reqUpType) {
		log.Printf("Proxy error: upgrade protocol %q not allowed", reqUpType)
		http.Error(w, "upgrade protocol not allowed", http.StatusForbidden)
		return nil
	}

	// Remove hop-by-hop headers in request
	removeHopByHopHeaders(req.Header)
	req.Header.Del("X-Forwarded-For")

	if reqUpType != "" {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", reqUpType)
		// Go's http.Transport only forces HTTP/1.1 for Upgrade: websocket, so
		// non-WebSocket upgrades (e.g. SPDY/3.1) would otherwise negotiate HTTP/2
		// and silently drop Connection/Upgrade headers.
		var cleanup func()
		transport, cleanup = upgradeRoundTripper(transport)
		if cleanup != nil {
			defer cleanup()
		}
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		log.Printf("Proxy error: %v", err)
		w.WriteHeader(http.StatusBadGateway)
		return nil
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		return handleUpgradeResponse(w, req, resp, reqUpType)
	}

	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("Error closing response body: %v", err)
		}
	}()

	// Remove hop-by-hop headers and internal portal headers in response
	removeHopByHopHeaders(resp.Header)
	stripped := stripPortalHeaders(resp.Header, nil)

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}

	// Announce non-portal trailers without deleting portal keys from resp.Trailer
	// before copying the body, so Go's HTTP client still reads and populates trailers.
	if len(resp.Trailer) > 0 {
		var trailerKeys []string
		for k := range resp.Trailer {
			if isPortalHeader(k) {
				continue
			}
			trailerKeys = append(trailerKeys, k)
		}
		if len(trailerKeys) > 0 {
			w.Header().Set("Trailer", strings.Join(trailerKeys, ","))
		}
	}

	w.WriteHeader(resp.StatusCode)

	// Copy body and flush continuously
	flusher, isFlusher := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				log.Printf("Error writing response body: %v", wErr)
				return stripped
			}
			if isFlusher {
				flusher.Flush()
			}
		}
		if err != nil {
			if err != io.EOF {
				log.Printf("Error reading response body: %v", err)
			}
			break
		}
	}

	// Drop internal portal trailers and copy remaining trailers after body
	stripped = stripPortalHeaders(resp.Trailer, stripped)
	for k, vv := range resp.Trailer {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}

	log.Printf("Proxied %s %s -> %s", req.Method, req.URL, resp.Status)
	return stripped
}

var errUpgradeCopyDone = errors.New("hijacked connection copy complete")

// allowedUpgradeProtocols lists the HTTP 101 Switching Protocols upgrade tokens
// that Forward is permitted to raw-tunnel (matched case-insensitively).
//
// Only protocols whose upgraded stream stays permanently bound to the single
// handshake URL/subresource and carries no new HTTP requests, Host/:authority
// headers, or URLs are safe to raw-tunnel past EgressHandler:
//   - "websocket" (RFC 6455): message framing bound to the handshake URL.
//   - "SPDY/3.1": Kubernetes exec/attach/port-forward subresource stream
//     multiplexer bound to the single handshake subresource.
//
// All other Upgrade protocols are rejected fail-closed with 403 Forbidden:
//   - "h2c" (RFC 7540) lets clients send new HTTP/2 requests with arbitrary
//     :authority headers and URLs inside the raw tunnel, bypassing EgressHandler
//     hostname allowlists for co-hosted virtual hosts on the same upstream IP:port.
//   - "TLS/*" (RFC 2817) negotiates an opaque TLS session inside the tunnel
//     where clients can send requests for arbitrary hosts without proxy inspection.
//   - Arbitrary unknown protocols cannot be proven free of host/request switching.
//
// If h2c (or another HTTP-multiplexing protocol) is ever needed in the future,
// terminate HTTP/2 in Go's http.Server via Protocols.SetUnencryptedHTTP2(true)
// so EgressHandler.ServeHTTP still evaluates every inner request, rather than
// raw-tunneling a 101 Switching Protocols upgrade.
var allowedUpgradeProtocols = []string{
	"websocket",
	"SPDY/3.1",
}

func isAllowedUpgradeProtocol(proto string) bool {
	for _, allowed := range allowedUpgradeProtocols {
		if strings.EqualFold(proto, allowed) {
			return true
		}
	}
	return false
}

func upgradeType(h http.Header) string {
	if !httpguts.HeaderValuesContainsToken(h["Connection"], "Upgrade") {
		return ""
	}
	return h.Get("Upgrade")
}

func isASCIIPrint(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

func upgradeRoundTripper(transport http.RoundTripper) (http.RoundTripper, func()) {
	for {
		if transport == nil {
			transport = http.DefaultTransport
		}
		switch t := transport.(type) {
		case *CachingTransport:
			transport = t.Transport
		case *otelTransport:
			transport = t.base
		case *http.Transport:
			h1 := t.Clone()
			var p http.Protocols
			p.SetHTTP1(true)
			h1.Protocols = &p
			if h1.TLSClientConfig != nil {
				h1.TLSClientConfig.NextProtos = nil
			}
			h1.DisableKeepAlives = true
			return h1, h1.CloseIdleConnections
		default:
			return transport, nil
		}
	}
}

func handleUpgradeResponse(w http.ResponseWriter, req *http.Request, resp *http.Response, reqUpType string) http.Header {
	resUpType := upgradeType(resp.Header)
	if reqUpType == "" || !isASCIIPrint(resUpType) || !strings.EqualFold(reqUpType, resUpType) {
		closeUpgradeConn("upgrade response body", resp.Body)
		log.Printf("Proxy error: backend switched to protocol %q when %q was requested", resUpType, reqUpType)
		w.WriteHeader(http.StatusBadGateway)
		return nil
	}
	backConn, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		closeUpgradeConn("upgrade response body", resp.Body)
		log.Printf("Proxy error: 101 switching protocols response with non-writable body")
		w.WriteHeader(http.StatusBadGateway)
		return nil
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		closeUpgradeConn("upgrade backend connection", backConn)
		log.Printf("Proxy error: hijack failed on protocol switch: %v", err)
		w.WriteHeader(http.StatusBadGateway)
		return nil
	}

	closeConns := sync.OnceFunc(func() {
		closeUpgradeConn("upgrade backend connection", backConn)
		closeUpgradeConn("upgrade client connection", conn)
	})
	stopCancel := context.AfterFunc(req.Context(), closeConns)
	defer func() {
		stopCancel()
		closeConns()
	}()

	stripped := stripPortalHeaders(resp.Header, nil)
	for k, vv := range resp.Header {
		w.Header()[k] = append(w.Header()[k], vv...)
	}
	resp.Header = w.Header()
	resp.Body = nil
	if err := resp.Write(brw); err != nil {
		log.Printf("Proxy error: writing upgrade response: %v", err)
		return stripped
	}
	if err := brw.Flush(); err != nil {
		log.Printf("Proxy error: flushing upgrade response: %v", err)
		return stripped
	}

	var userReader io.Reader = conn
	if n := brw.Reader.Buffered(); n > 0 {
		userReader = io.MultiReader(io.LimitReader(brw.Reader, int64(n)), conn)
	}
	errc := make(chan error, 2)
	go copyUpgrade(backConn, userReader, errc)
	go copyUpgrade(conn, backConn, errc)
	if err := <-errc; err == nil {
		<-errc
	}
	log.Printf("Proxied upgrade %s %s (%s) -> %s", req.Method, req.URL, reqUpType, resp.Status)
	return stripped
}

const portalHeaderPrefix = "X-Service-Portal-"

func isPortalHeader(name string) bool {
	return len(name) >= len(portalHeaderPrefix) && strings.EqualFold(name[:len(portalHeaderPrefix)], portalHeaderPrefix)
}

func stripPortalHeaders(h, dst http.Header) http.Header {
	for k, vv := range h {
		if isPortalHeader(k) {
			delete(h, k)
			if len(vv) > 0 {
				if dst == nil {
					dst = make(http.Header)
				}
				ck := http.CanonicalHeaderKey(k)
				dst[ck] = append(dst[ck], vv...)
			}
		}
	}
	return dst
}

func closeUpgradeConn(label string, c io.Closer) {
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("Error closing %s: %v", label, err)
	}
}

func copyUpgrade(dst io.Writer, src io.Reader, errc chan<- error) {
	if _, err := io.Copy(dst, src); err != nil {
		errc <- err
		return
	}
	if wc, ok := dst.(interface{ CloseWrite() error }); ok {
		errc <- wc.CloseWrite()
		return
	}
	errc <- errUpgradeCopyDone
}

func removeHopByHopHeaders(h http.Header) {
	// RFC 7230, section 6.1: Connection-specific header fields
	for _, c := range h["Connection"] {
		for _, f := range splitAndTrim(c) {
			h.Del(f)
		}
	}
	for _, f := range hopByHopHeaders {
		h.Del(f)
	}
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te", // canonicalized version of "TE"
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func splitAndTrim(s string) []string {
	parts := strings.Split(s, ",")
	var res []string
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			res = append(res, trimmed)
		}
	}
	return res
}
