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
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/cache"
)

func TestRejectConnect(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "test-backend")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("backend ok"))
	}))
	defer backend.Close()

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("Failed to parse backend URL: %v", err)
	}

	p, err := NewHTTPProxy(backendURL, "test-token", "Authorization", "", "")
	if err != nil {
		t.Fatalf("Failed to create proxy: %v", err)
	}

	proxyServer := httptest.NewServer(p)
	defer proxyServer.Close()

	t.Run("CONNECT returns 405", func(t *testing.T) {
		conn, err := net.Dial("tcp", proxyServer.Listener.Addr().String())
		if err != nil {
			t.Fatalf("Failed to dial proxy: %v", err)
		}
		defer conn.Close()

		req := "CONNECT backend:443 HTTP/1.1\r\nHost: backend:443\r\n\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatalf("Failed to write CONNECT: %v", err)
		}

		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("Failed to read response: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("Expected status %d, got %d", http.StatusMethodNotAllowed, resp.StatusCode)
		}
	})

	t.Run("Ordinary request on same proxy succeeds", func(t *testing.T) {
		client := proxyServer.Client()
		resp, err := client.Get(proxyServer.URL + "/ordinary")
		if err != nil {
			t.Fatalf("Failed to make GET request: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected status 200, got %d", resp.StatusCode)
		}
		if resp.Header.Get("X-Backend") != "test-backend" {
			t.Errorf("Expected X-Backend header 'test-backend', got %q", resp.Header.Get("X-Backend"))
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("Failed to read body: %v", err)
		}
		if string(body) != "backend ok" {
			t.Errorf("Expected body 'backend ok', got %q", string(body))
		}
	})
}

func TestAbsoluteFormRequestRewrittenToTarget(t *testing.T) {
	var receivedHost string
	var receivedAuth string
	var receivedPath string

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHost = r.Host
		receivedAuth = r.Header.Get("Authorization")
		receivedPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("backend response"))
	}))
	defer backend.Close()

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("Failed to parse backend URL: %v", err)
	}

	p, err := NewHTTPProxy(backendURL, "test-secret-token", "Authorization", "", "")
	if err != nil {
		t.Fatalf("Failed to create proxy: %v", err)
	}

	proxyServer := httptest.NewServer(p)
	defer proxyServer.Close()

	// Send an absolute-form HTTP request for a foreign host (as sent by explicit proxy clients):
	// GET http://evil.example/foreign-path HTTP/1.1
	// Host: evil.example
	conn, err := net.Dial("tcp", proxyServer.Listener.Addr().String())
	if err != nil {
		t.Fatalf("Failed to dial proxy: %v", err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Logf("Failed to close connection: %v", err)
		}
	}()

	req := "GET http://evil.example/foreign-path HTTP/1.1\r\nHost: evil.example\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("Failed to write request: %v", err)
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("Failed to read response: %v", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Logf("Failed to close response body: %v", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Failed to read body: %v", err)
	}
	if string(body) != "backend response" {
		t.Errorf("Expected body 'backend response', got %q", string(body))
	}

	if receivedHost != backendURL.Host {
		t.Errorf("Backend expected Host %q, got %q", backendURL.Host, receivedHost)
	}
	if receivedAuth != "Bearer test-secret-token" {
		t.Errorf("Backend expected Authorization 'Bearer test-secret-token', got %q", receivedAuth)
	}
	if receivedPath != "/foreign-path" {
		t.Errorf("Backend expected Path '/foreign-path', got %q", receivedPath)
	}
}

func TestHostWithoutPort(t *testing.T) {
	tests := []struct {
		name string
		host string
		want string
	}{
		{
			name: "host with port",
			host: "example.com:8080",
			want: "example.com",
		},
		{
			name: "host without port",
			host: "example.com",
			want: "example.com",
		},
		{
			name: "ipv4 with port",
			host: "127.0.0.1:443",
			want: "127.0.0.1",
		},
		{
			name: "ipv4 without port",
			host: "127.0.0.1",
			want: "127.0.0.1",
		},
		{
			name: "ipv6 with port",
			host: "[::1]:8443",
			want: "::1",
		},
		{
			name: "ipv6 without port",
			host: "::1",
			want: "::1",
		},
		{
			name: "empty string",
			host: "",
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := HostWithoutPort(tc.host)
			if got != tc.want {
				t.Errorf("HostWithoutPort(%q) = %q, want %q", tc.host, got, tc.want)
			}
		})
	}
}

func TestForwardUpgradeCancelDuringHalfClose(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\nhello\n")
		_ = brw.Flush()
	}))
	defer backend.Close()
	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	reqCtx, cancelReq := context.WithCancel(t.Context())
	defer cancelReq()
	forwardDone := make(chan struct{})

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(forwardDone)
		outReq := r.Clone(reqCtx)
		outReq.RequestURI = ""
		outReq.URL.Scheme = backendURL.Scheme
		outReq.URL.Host = backendURL.Host
		outReq.Host = backendURL.Host
		Forward(w, outReq, backend.Client().Transport)
	}))
	defer proxySrv.Close()

	conn, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	rawReq := "POST /exec HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n"
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write request: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}

	// Read until EOF so we know backend closed and proxy half-closed conn via CloseWrite.
	data, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(data) != "hello\n" {
		t.Fatalf("body = %q, want %q", string(data), "hello\n")
	}

	// Client keeps its write half open; canceling reqCtx must unblock Forward.
	cancelReq()
	select {
	case <-forwardDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Forward hung after request context cancellation during half-close")
	}
}

func TestForwardUpgradeUnwrapsWrappedTransports(t *testing.T) {
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ping" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("pong"))
			return
		}
		upgrade := r.Header.Get("Upgrade")
		if !strings.EqualFold(r.Header.Get("Connection"), "Upgrade") || upgrade == "" {
			http.Error(w, "Upgrade request required", http.StatusBadRequest)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", upgrade)
		_ = brw.Flush()
		line, err := brw.ReadString('\n')
		if err != nil {
			return
		}
		_, _ = brw.WriteString("echo:" + line)
		_ = brw.Flush()
	}))
	backend.EnableHTTP2 = true
	backend.StartTLS()
	defer backend.Close()
	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	baseTransport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}},
		ForceAttemptHTTP2: true,
	}
	wrapped := NewCachingTransport(cache.NewInMemoryCache(0), NewOTelTransport(baseTransport), time.Minute)
	p := &HTTPProxy{TargetURL: backendURL, Transport: wrapped}
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	// Warm HTTP/2 connection first.
	resp, err := proxySrv.Client().Get(proxySrv.URL + "/ping")
	if err != nil {
		t.Fatalf("GET /ping: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ping status = %d, want 200", resp.StatusCode)
	}

	conn, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	rawReq := "POST /exec HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n"
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write request: %v", err)
	}
	br := bufio.NewReader(conn)
	upResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	if upResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", upResp.StatusCode)
	}
	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	got, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if got != "echo:ping\n" {
		t.Fatalf("got %q, want %q", got, "echo:ping\n")
	}
}

func TestForwardUpgradeAllowlist(t *testing.T) {
	var upstreamHits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		upgrade := r.Header.Get("Upgrade")
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", upgrade)
		_ = brw.Flush()
	}))
	defer backend.Close()
	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	p := &HTTPProxy{TargetURL: backendURL, Transport: backend.Client().Transport}
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	tests := []struct {
		name       string
		upgrade    string
		wantStatus int
		wantHits   int32
	}{
		{name: "websocket", upgrade: "websocket", wantStatus: http.StatusSwitchingProtocols, wantHits: 1},
		{name: "WebSocket mixed case", upgrade: "WebSocket", wantStatus: http.StatusSwitchingProtocols, wantHits: 1},
		{name: "SPDY/3.1", upgrade: "SPDY/3.1", wantStatus: http.StatusSwitchingProtocols, wantHits: 1},
		{name: "spdy/3.1 lowercase", upgrade: "spdy/3.1", wantStatus: http.StatusSwitchingProtocols, wantHits: 1},
		{name: "h2c rejected", upgrade: "h2c", wantStatus: http.StatusForbidden, wantHits: 0},
		{name: "TLS/1.2 rejected", upgrade: "TLS/1.2", wantStatus: http.StatusForbidden, wantHits: 0},
		{name: "unknown token rejected", upgrade: "custom/1.0", wantStatus: http.StatusForbidden, wantHits: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstreamHits.Store(0)
			conn, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
			if err != nil {
				t.Fatalf("net.Dial: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			rawReq := fmt.Sprintf("GET /stream HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", tc.upgrade)
			if _, err := io.WriteString(conn, rawReq); err != nil {
				t.Fatalf("write request: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatalf("ReadResponse: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if got := upstreamHits.Load(); got != tc.wantHits {
				t.Errorf("upstream hits = %d, want %d", got, tc.wantHits)
			}
		})
	}

	t.Run("non-printable ASCII rejected with 400", func(t *testing.T) {
		upstreamHits.Store(0)
		req := httptest.NewRequest(http.MethodGet, backend.URL+"/stream", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket\x7f")
		rec := httptest.NewRecorder()
		Forward(rec, req, backend.Client().Transport)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
		if got := upstreamHits.Load(); got != 0 {
			t.Errorf("upstream hits = %d, want 0", got)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func assertNoPortalHeaders(t *testing.T, label string, h http.Header) {
	t.Helper()
	for k, v := range h {
		if isPortalHeader(k) {
			t.Errorf("%s leaked internal header %q = %v", label, k, v)
		}
	}
}

func TestForwardStripsPortalHeaders(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/normal":
			w.Header().Add("X-Service-Portal-Cache", "hit-l1")
			w.Header().Add("X-Service-Portal-Cache", "extra")
			w.Header().Set("X-SERVICE-PORTAL-META", "internal")
			w.Header().Set("X-Service-Portal", "no-dash")
			w.Header().Set("X-Ordinary", "keep-me")
			_, _ = w.Write([]byte("ok"))
		case "/trailers-mixed":
			w.Header().Add("Trailer", "X-Service-Portal-Cache, x-service-portal-extra, X-Normal-Trailer")
			_, _ = w.Write([]byte("streamed"))
			w.Header().Set("X-Service-Portal-Cache", "miss")
			w.Header().Set("x-service-portal-extra", "secret")
			w.Header().Set("X-Normal-Trailer", "keep-trailer")
		case "/trailers-only-portal":
			w.Header().Add("Trailer", "X-Service-Portal-Cache")
			_, _ = w.Write([]byte("only-portal"))
			w.Header().Set("X-Service-Portal-Cache", "hit")
		case "/upgrade":
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
				"X-Service-Portal-Cache: bypass\r\nx-service-portal-meta: secret\r\nX-Ordinary: keep-upgrade\r\n\r\nhello\n")
			_ = brw.Flush()
		}
	}))
	defer backend.Close()
	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	proxySrv := httptest.NewServer(&HTTPProxy{TargetURL: backendURL, Transport: backend.Client().Transport})
	defer proxySrv.Close()

	t.Run("standard response headers", func(t *testing.T) {
		resp, err := proxySrv.Client().Get(proxySrv.URL + "/normal")
		if err != nil {
			t.Fatalf("GET /normal: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "ok" {
			t.Fatalf("got status %d body %q, want 200 ok", resp.StatusCode, string(body))
		}
		assertNoPortalHeaders(t, "response header", resp.Header)
		if got := resp.Header.Get("X-Ordinary"); got != "keep-me" {
			t.Errorf("X-Ordinary = %q, want keep-me", got)
		}
		if got := resp.Header.Get("X-Service-Portal"); got != "no-dash" {
			t.Errorf("X-Service-Portal = %q, want no-dash", got)
		}
	})

	t.Run("non-canonical header and trailer keys", func(t *testing.T) {
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"x-service-portal-lower": {"secret"}, "X-Ordinary": {"keep"}},
				Body:       io.NopCloser(strings.NewReader("body")),
				Trailer:    http.Header{"x-service-portal-trailer": {"secret-t"}, "X-Normal-Trailer": {"keep-t"}},
			}, nil
		})
		rec := httptest.NewRecorder()
		Forward(rec, httptest.NewRequest(http.MethodGet, "http://example.com/", nil), rt)
		res := rec.Result()
		defer res.Body.Close()
		assertNoPortalHeaders(t, "response header", res.Header)
		assertNoPortalHeaders(t, "response trailer", res.Trailer)
		if got := res.Header.Get("X-Ordinary"); got != "keep" {
			t.Errorf("X-Ordinary = %q, want keep", got)
		}
		if got := res.Header.Get("Trailer"); got != "X-Normal-Trailer" {
			t.Errorf("Trailer = %q, want X-Normal-Trailer", got)
		}
		if got := res.Trailer.Get("X-Normal-Trailer"); got != "keep-t" {
			t.Errorf("X-Normal-Trailer = %q, want keep-t", got)
		}
	})

	t.Run("trailers with ordinary and portal keys", func(t *testing.T) {
		resp, err := proxySrv.Client().Get(proxySrv.URL + "/trailers-mixed")
		if err != nil {
			t.Fatalf("GET /trailers-mixed: %v", err)
		}
		defer resp.Body.Close()
		// Before reading body, resp.Trailer holds the keys announced in the Trailer header.
		assertNoPortalHeaders(t, "announced trailer", resp.Trailer)
		if _, ok := resp.Trailer["X-Normal-Trailer"]; !ok {
			t.Errorf("expected X-Normal-Trailer in announced trailers, got %v", resp.Trailer)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != "streamed" {
			t.Fatalf("body = %q (err=%v), want streamed", string(body), err)
		}
		assertNoPortalHeaders(t, "response trailer", resp.Trailer)
		if got := resp.Trailer.Get("X-Normal-Trailer"); got != "keep-trailer" {
			t.Errorf("X-Normal-Trailer = %q, want keep-trailer", got)
		}
	})

	t.Run("trailers with only portal keys", func(t *testing.T) {
		client := proxySrv.Client()
		for i := range 2 {
			resp, err := client.Get(proxySrv.URL + "/trailers-only-portal")
			if err != nil {
				t.Fatalf("req %d: %v", i, err)
			}
			if len(resp.Trailer) != 0 || resp.Header.Get("Trailer") != "" {
				t.Errorf("req %d: unexpected trailers=%v Trailer=%q", i, resp.Trailer, resp.Header.Get("Trailer"))
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || string(body) != "only-portal" {
				t.Fatalf("req %d: body = %q (err=%v), want only-portal", i, string(body), err)
			}
			assertNoPortalHeaders(t, "response trailer", resp.Trailer)
		}
	})

	t.Run("101 upgrade response", func(t *testing.T) {
		conn, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("net.Dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		if _, err := io.WriteString(conn, "GET /upgrade HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			t.Fatalf("write request: %v", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status = %d, want 101", resp.StatusCode)
		}
		assertNoPortalHeaders(t, "upgrade response header", resp.Header)
		if got := resp.Header.Get("X-Ordinary"); got != "keep-upgrade" {
			t.Errorf("X-Ordinary = %q, want keep-upgrade", got)
		}
		if line, err := br.ReadString('\n'); err != nil || line != "hello\n" {
			t.Errorf("stream data = %q (err=%v), want hello\\n", line, err)
		}
	})
}
