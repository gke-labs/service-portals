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

package portals

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gke-labs/service-portals/pkg/dns"
	portalsv1 "github.com/gke-labs/service-portals/pkg/portals/v1"
	"github.com/gke-labs/service-portals/pkg/proxy"
	"golang.org/x/net/dns/dnsmessage"
	"k8s.io/klog/v2"
	"k8s.io/klog/v2/textlogger"
)

func newTestEnv(t *testing.T) (*PodMap, *portalsv1.BindingStore) {
	t.Helper()
	pm := NewPodMap()
	store, err := portalsv1.NewBindingStore("")
	if err != nil {
		t.Fatalf("failed to create BindingStore: %v", err)
	}
	return pm, store
}

// dialRoutingTransport creates an http.Transport that routes requests destined for targetAddr
// to the upstream listener address over TCP.
func dialRoutingTransport(upstreamAddr string, tlsConfig *tls.Config) http.RoundTripper {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstreamAddr)
		},
		TLSClientConfig: tlsConfig,
	}
	return tr
}

func TestEgressHandler_MatchingRequestReplacesPlaceholder(t *testing.T) {
	var upstreamCalled atomic.Int32
	var receivedAuth string
	var receivedHost string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Add(1)
		receivedAuth = r.Header.Get("Authorization")
		receivedHost = r.Host
		w.Header().Set("X-Upstream-Resp", "ok")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("hello from upstream"))
	}))
	defer upstream.Close()

	pm, store := newTestEnv(t)
	podIP := "10.244.1.5"
	podUID := "pod-test-uid"

	pm.AddOrUpdatePod(&PodInfo{
		UID:       podUID,
		Namespace: "default",
		Name:      "test-pod",
		IPs:       []string{podIP},
	})

	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Http: &portalsv1.HttpRule{
						Hostnames: []string{"api.example.com"},
						Ports: &portalsv1.Ports{
							Numbers: []int32{80},
						},
						Effects: &portalsv1.HttpRuleEffects{
							ReplaceHeaders: []*portalsv1.CredentialHeader{
								{
									Header:        "Authorization",
									Prefix:        "Bearer ",
									CredentialUri: "secret://github-token",
								},
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	_, err = store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{
		PodUid: podUID,
		Secrets: map[string]*portalsv1.Secret{
			"github-token": {Value: []byte("ghp_realSecretToken123")},
		},
	})
	if err != nil {
		t.Fatalf("InjectSecrets failed: %v", err)
	}

	transport := dialRoutingTransport(upstream.Listener.Addr().String(), nil)
	handler := NewEgressHandler(pm, store, transport, nil)

	req := httptest.NewRequest("GET", "http://api.example.com/v1/user", nil)
	req.RemoteAddr = podIP + ":45678"
	req.Header.Set("Authorization", "placeholder-token")
	req.Header.Set("Connection", "close")

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if upstreamCalled.Load() != 1 {
		t.Fatalf("expected upstream to be called once, got %d", upstreamCalled.Load())
	}
	if receivedAuth != "Bearer ghp_realSecretToken123" {
		t.Errorf("expected Authorization 'Bearer ghp_realSecretToken123', got %q", receivedAuth)
	}
	if receivedHost != "api.example.com" {
		t.Errorf("expected Host 'api.example.com', got %q", receivedHost)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello from upstream" {
		t.Errorf("expected body 'hello from upstream', got %q", string(body))
	}
	if resp.Header.Get("X-Upstream-Resp") != "ok" {
		t.Errorf("expected X-Upstream-Resp 'ok', got %q", resp.Header.Get("X-Upstream-Resp"))
	}
}

func TestEgressHandler_RequestWithoutPlaceholderForwardedWithoutOne(t *testing.T) {
	var upstreamCalled atomic.Int32
	var receivedAuth string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Add(1)
		receivedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	pm, store := newTestEnv(t)
	podIP := "10.244.1.5"
	podUID := "pod-test-uid"

	pm.AddOrUpdatePod(&PodInfo{
		UID: podUID,
		IPs: []string{podIP},
	})

	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Http: &portalsv1.HttpRule{
						Hostnames: []string{"api.example.com"},
						Ports:     &portalsv1.Ports{Numbers: []int32{80}},
						Effects: &portalsv1.HttpRuleEffects{
							ReplaceHeaders: []*portalsv1.CredentialHeader{
								{
									Header:        "Authorization",
									Prefix:        "Bearer ",
									CredentialUri: "secret://my-token",
								},
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	_, err = store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{
		PodUid: podUID,
		Secrets: map[string]*portalsv1.Secret{
			"my-token": {Value: []byte("super-secret")},
		},
	})
	if err != nil {
		t.Fatalf("InjectSecrets failed: %v", err)
	}

	transport := dialRoutingTransport(upstream.Listener.Addr().String(), nil)
	handler := NewEgressHandler(pm, store, transport, nil)

	req := httptest.NewRequest("GET", "http://api.example.com/public", nil)
	req.RemoteAddr = podIP + ":54321"
	// Request carries no Authorization header

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if upstreamCalled.Load() != 1 {
		t.Fatalf("expected upstream to be called once, got %d", upstreamCalled.Load())
	}
	if receivedAuth != "" {
		t.Errorf("expected no Authorization header forwarded, got %q", receivedAuth)
	}
}

func TestEgressHandler_RefusalsReachNothingUpstream(t *testing.T) {
	var upstreamCalled atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	transport := dialRoutingTransport(upstream.Listener.Addr().String(), nil)

	t.Run("unknown source address", func(t *testing.T) {
		upstreamCalled.Store(0)
		pm, store := newTestEnv(t)
		handler := NewEgressHandler(pm, store, transport, nil)

		req := httptest.NewRequest("GET", "http://api.example.com/test", nil)
		req.RemoteAddr = "192.168.1.99:50000" // Not in PodMap

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		resp := w.Result()
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("expected 403 Forbidden, got %d", resp.StatusCode)
		}
		if upstreamCalled.Load() != 0 {
			t.Errorf("expected 0 calls reaching upstream, got %d", upstreamCalled.Load())
		}
	})

	t.Run("unbound pod", func(t *testing.T) {
		upstreamCalled.Store(0)
		pm, store := newTestEnv(t)
		podIP := "10.0.0.10"
		podUID := "pod-unbound"
		pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})
		// Pod registered in PodMap but never bound in store

		handler := NewEgressHandler(pm, store, transport, nil)

		ctx, cancel := context.WithCancel(t.Context())
		req := httptest.NewRequest("GET", "http://api.example.com/test", nil).WithContext(ctx)
		req.RemoteAddr = podIP + ":50000"

		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			handler.ServeHTTP(w, req)
			close(done)
		}()

		// Handler must hold the request without returning an immediate 403 response
		select {
		case <-done:
			t.Fatal("expected ServeHTTP to hold request for unbound pod, but it returned immediately")
		case <-time.After(50 * time.Millisecond):
		}

		// When client times out / cancels connection, handler exits cleanly
		cancel()
		<-done

		if w.Body.Len() != 0 {
			t.Errorf("expected 0 response bytes, got %d (body: %s)", w.Body.Len(), w.Body.String())
		}
		if upstreamCalled.Load() != 0 {
			t.Errorf("expected 0 calls reaching upstream, got %d", upstreamCalled.Load())
		}
	})

	t.Run("non-matching host", func(t *testing.T) {
		upstreamCalled.Store(0)
		pm, store := newTestEnv(t)
		podIP := "10.0.0.11"
		podUID := "pod-bound"
		pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})

		_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
			PodUid: podUID,
			Policy: &portalsv1.EgressPolicy{
				Rules: []*portalsv1.EgressRule{
					{
						Http: &portalsv1.HttpRule{
							Hostnames: []string{"allowed.example.com"},
							Ports:     &portalsv1.Ports{Numbers: []int32{80}},
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("Bind failed: %v", err)
		}

		handler := NewEgressHandler(pm, store, transport, nil)

		req := httptest.NewRequest("GET", "http://denied.example.com/test", nil)
		req.RemoteAddr = podIP + ":50000"

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		resp := w.Result()
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("expected 403 Forbidden, got %d", resp.StatusCode)
		}
		if upstreamCalled.Load() != 0 {
			t.Errorf("expected 0 calls reaching upstream, got %d", upstreamCalled.Load())
		}
	})

	t.Run("non-matching port", func(t *testing.T) {
		upstreamCalled.Store(0)
		pm, store := newTestEnv(t)
		podIP := "10.0.0.12"
		podUID := "pod-bound-port"
		pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})

		_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
			PodUid: podUID,
			Policy: &portalsv1.EgressPolicy{
				Rules: []*portalsv1.EgressRule{
					{
						Http: &portalsv1.HttpRule{
							Hostnames: []string{"api.example.com"},
							Ports:     &portalsv1.Ports{Numbers: []int32{80}},
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("Bind failed: %v", err)
		}

		handler := NewEgressHandler(pm, store, transport, nil)

		req := httptest.NewRequest("GET", "http://api.example.com:8080/test", nil)
		req.RemoteAddr = podIP + ":50000"

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		resp := w.Result()
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("expected 403 Forbidden, got %d", resp.StatusCode)
		}
		if upstreamCalled.Load() != 0 {
			t.Errorf("expected 0 calls reaching upstream, got %d", upstreamCalled.Load())
		}
	})

	t.Run("wrong protocol", func(t *testing.T) {
		upstreamCalled.Store(0)
		pm, store := newTestEnv(t)
		podIP := "10.0.0.13"
		podUID := "pod-https-only"
		pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})

		// Rule allows HTTPS only
		_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
			PodUid: podUID,
			Policy: &portalsv1.EgressPolicy{
				Rules: []*portalsv1.EgressRule{
					{
						Https: &portalsv1.HttpsRule{
							Hostnames: []string{"api.example.com"},
							Ports:     &portalsv1.Ports{Numbers: []int32{443}},
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("Bind failed: %v", err)
		}

		handler := NewEgressHandler(pm, store, transport, nil)

		// Request is cleartext HTTP
		req := httptest.NewRequest("GET", "http://api.example.com/test", nil)
		req.RemoteAddr = podIP + ":50000"

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		resp := w.Result()
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("expected 403 Forbidden, got %d", resp.StatusCode)
		}
		if upstreamCalled.Load() != 0 {
			t.Errorf("expected 0 calls reaching upstream, got %d", upstreamCalled.Load())
		}
	})

	t.Run("missing secret", func(t *testing.T) {
		upstreamCalled.Store(0)
		pm, store := newTestEnv(t)
		podIP := "10.0.0.14"
		podUID := "pod-missing-secret"
		pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})

		_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
			PodUid: podUID,
			Policy: &portalsv1.EgressPolicy{
				Rules: []*portalsv1.EgressRule{
					{
						Http: &portalsv1.HttpRule{
							Hostnames: []string{"api.example.com"},
							Ports:     &portalsv1.Ports{Numbers: []int32{80}},
							Effects: &portalsv1.HttpRuleEffects{
								ReplaceHeaders: []*portalsv1.CredentialHeader{
									{
										Header:        "Authorization",
										CredentialUri: "secret://unregistered-secret",
									},
								},
							},
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("Bind failed: %v", err)
		}
		// No secret injected!

		handler := NewEgressHandler(pm, store, transport, nil)

		req := httptest.NewRequest("GET", "http://api.example.com/test", nil)
		req.RemoteAddr = podIP + ":50000"
		req.Header.Set("Authorization", "placeholder")

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		resp := w.Result()
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("expected 403 Forbidden, got %d", resp.StatusCode)
		}
		if upstreamCalled.Load() != 0 {
			t.Errorf("expected 0 calls reaching upstream, got %d", upstreamCalled.Load())
		}
	})

	t.Run("reject CONNECT", func(t *testing.T) {
		upstreamCalled.Store(0)
		pm, store := newTestEnv(t)
		handler := NewEgressHandler(pm, store, transport, nil)

		req := httptest.NewRequest(http.MethodConnect, "http://api.example.com:443", nil)
		req.RemoteAddr = "10.0.0.1:12345"

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		resp := w.Result()
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("expected 405 Method Not Allowed, got %d", resp.StatusCode)
		}
		if upstreamCalled.Load() != 0 {
			t.Errorf("expected 0 calls reaching upstream, got %d", upstreamCalled.Load())
		}
	})
}

func TestEgressHandler_SecretsIsolatedBetweenPods(t *testing.T) {
	var receivedAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	pm, store := newTestEnv(t)
	transport := dialRoutingTransport(upstream.Listener.Addr().String(), nil)
	handler := NewEgressHandler(pm, store, transport, nil)

	podAIP := "10.1.0.1"
	podAUID := "pod-a"
	podBIP := "10.1.0.2"
	podBUID := "pod-b"

	pm.AddOrUpdatePod(&PodInfo{UID: podAUID, IPs: []string{podAIP}})
	pm.AddOrUpdatePod(&PodInfo{UID: podBUID, IPs: []string{podBIP}})

	policy := &portalsv1.EgressPolicy{
		Rules: []*portalsv1.EgressRule{
			{
				Http: &portalsv1.HttpRule{
					Hostnames: []string{"api.example.com"},
					Ports:     &portalsv1.Ports{Numbers: []int32{80}},
					Effects: &portalsv1.HttpRuleEffects{
						ReplaceHeaders: []*portalsv1.CredentialHeader{
							{
								Header:        "Authorization",
								Prefix:        "Bearer ",
								CredentialUri: "secret://api-key",
							},
						},
					},
				},
			},
		},
	}

	if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: podAUID, Policy: policy}); err != nil {
		t.Fatalf("Bind pod A failed: %v", err)
	}
	if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: podBUID, Policy: policy}); err != nil {
		t.Fatalf("Bind pod B failed: %v", err)
	}

	if _, err := store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{
		PodUid:  podAUID,
		Secrets: map[string]*portalsv1.Secret{"api-key": {Value: []byte("secret-token-A")}},
	}); err != nil {
		t.Fatalf("InjectSecrets pod A failed: %v", err)
	}
	if _, err := store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{
		PodUid:  podBUID,
		Secrets: map[string]*portalsv1.Secret{"api-key": {Value: []byte("secret-token-B")}},
	}); err != nil {
		t.Fatalf("InjectSecrets pod B failed: %v", err)
	}

	// Pod A request
	reqA := httptest.NewRequest("GET", "http://api.example.com/data", nil)
	reqA.RemoteAddr = podAIP + ":12345"
	reqA.Header.Set("Authorization", "placeholder")

	wA := httptest.NewRecorder()
	handler.ServeHTTP(wA, reqA)
	if wA.Result().StatusCode != http.StatusOK {
		t.Fatalf("pod A request failed with status %d", wA.Result().StatusCode)
	}
	if receivedAuth != "Bearer secret-token-A" {
		t.Errorf("expected pod A to get 'Bearer secret-token-A', got %q", receivedAuth)
	}

	// Pod B request
	reqB := httptest.NewRequest("GET", "http://api.example.com/data", nil)
	reqB.RemoteAddr = podBIP + ":54321"
	reqB.Header.Set("Authorization", "placeholder")

	wB := httptest.NewRecorder()
	handler.ServeHTTP(wB, reqB)
	if wB.Result().StatusCode != http.StatusOK {
		t.Fatalf("pod B request failed with status %d", wB.Result().StatusCode)
	}
	if receivedAuth != "Bearer secret-token-B" {
		t.Errorf("expected pod B to get 'Bearer secret-token-B', got %q", receivedAuth)
	}

	// If pod A's secret is removed via empty inject, pod A must not receive pod B's secret
	if _, err := store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{
		PodUid:  podAUID,
		Secrets: map[string]*portalsv1.Secret{},
	}); err != nil {
		t.Fatalf("InjectSecrets pod A empty failed: %v", err)
	}

	wA2 := httptest.NewRecorder()
	reqA2 := httptest.NewRequest("GET", "http://api.example.com/data", nil)
	reqA2.RemoteAddr = podAIP + ":12345"
	reqA2.Header.Set("Authorization", "placeholder")

	handler.ServeHTTP(wA2, reqA2)
	if wA2.Result().StatusCode != http.StatusForbidden {
		t.Errorf("expected pod A with cleared secrets to be 403 Forbidden, got %d", wA2.Result().StatusCode)
	}
}

func TestEgressHandler_HTTPSMatchingRequest(t *testing.T) {
	var receivedAuth string
	var upstreamCalled atomic.Int32

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Add(1)
		receivedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("tls ok"))
	}))
	defer upstream.Close()

	pm, store := newTestEnv(t)
	podIP := "10.244.2.10"
	podUID := "pod-https-uid"

	pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})

	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Https: &portalsv1.HttpsRule{
						Hostnames: []string{"api.secure.com"},
						Ports:     &portalsv1.Ports{Numbers: []int32{443}},
						Effects: &portalsv1.HttpRuleEffects{
							ReplaceHeaders: []*portalsv1.CredentialHeader{
								{
									Header:        "Authorization",
									Prefix:        "Bearer ",
									CredentialUri: "secret://tls-token",
								},
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	_, err = store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{
		PodUid: podUID,
		Secrets: map[string]*portalsv1.Secret{
			"tls-token": {Value: []byte("secureTokenSecret")},
		},
	})
	if err != nil {
		t.Fatalf("InjectSecrets failed: %v", err)
	}

	tlsConfig := upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsConfig.InsecureSkipVerify = true
	transport := dialRoutingTransport(upstream.Listener.Addr().String(), tlsConfig)

	handler := NewEgressHandler(pm, store, transport, nil)

	req := httptest.NewRequest("GET", "https://api.secure.com/secure/endpoint", nil)
	req.RemoteAddr = podIP + ":41234"
	req.Header.Set("Authorization", "placeholder")

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if upstreamCalled.Load() != 1 {
		t.Fatalf("expected upstream to be called once, got %d", upstreamCalled.Load())
	}
	if receivedAuth != "Bearer secureTokenSecret" {
		t.Errorf("expected 'Bearer secureTokenSecret', got %q", receivedAuth)
	}
}

func TestEgressHandler_DefaultTransportDirectAddress(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("direct ok"))
	}))
	defer upstream.Close()

	_, portStr, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort failed: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	pm, store := newTestEnv(t)
	podIP := "10.244.3.1"
	podUID := "pod-direct"

	pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})

	_, err = store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Http: &portalsv1.HttpRule{
						Hostnames: []string{"localhost"},
						Ports:     &portalsv1.Ports{Numbers: []int32{int32(port)}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	// NewEgressHandler with nil transport defaults to http.DefaultTransport
	handler := NewEgressHandler(pm, store, nil, nil)

	req := httptest.NewRequest("GET", "http://localhost:"+portStr+"/direct", nil)
	req.RemoteAddr = podIP + ":34567"

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "direct ok" {
		t.Errorf("expected body 'direct ok', got %q", string(body))
	}
}

func TestEgressHandler_ClearTextRequestWithHTTPSAbsoluteFormTargetMatchedAsHTTP(t *testing.T) {
	var upstreamCalled atomic.Int32
	var receivedHost string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Add(1)
		receivedHost = r.Host
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("cleartext ok"))
	}))
	defer upstream.Close()

	pm, store := newTestEnv(t)
	podIP := "10.244.4.1"
	podUID := "pod-cleartext"
	pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})

	// Policy has an HTTP rule for api.example.com on port 80.
	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Http: &portalsv1.HttpRule{
						Hostnames: []string{"api.example.com"},
						Ports:     &portalsv1.Ports{Numbers: []int32{80}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	transport := dialRoutingTransport(upstream.Listener.Addr().String(), nil)
	handler := NewEgressHandler(pm, store, transport, nil)

	// Send a clear-text request (r.TLS == nil) where the client specifies an absolute-form https:// URI.
	// httptest.NewRequest sets req.TLS when the URL starts with https://, so clear req.TLS to represent
	// a request received on the clear-text HTTP listener.
	// Because the connection is cleartext, the protocol must be evaluated strictly as http, matching
	// the HTTP rule rather than allowing the client to select the https protocol.
	req := httptest.NewRequest("GET", "https://api.example.com/endpoint", nil)
	req.TLS = nil
	req.RemoteAddr = podIP + ":45000"

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if upstreamCalled.Load() != 1 {
		t.Fatalf("expected upstream to be called once, got %d", upstreamCalled.Load())
	}
	if receivedHost != "api.example.com" {
		t.Errorf("expected Host 'api.example.com', got %q", receivedHost)
	}

	// Verify that if the policy only allows HTTPS, the cleartext request with https:// URI is denied.
	_, err = store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Https: &portalsv1.HttpsRule{
						Hostnames: []string{"api.example.com"},
						Ports:     &portalsv1.Ports{Numbers: []int32{443}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind HTTPS-only policy failed: %v", err)
	}

	upstreamCalled.Store(0)
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "https://api.example.com/endpoint", nil)
	req2.TLS = nil
	req2.RemoteAddr = podIP + ":45000"

	handler.ServeHTTP(w2, req2)
	resp2 := w2.Result()
	defer resp2.Body.Close()

	if resp2.StatusCode != http.StatusForbidden {
		t.Errorf("expected status 403 Forbidden when cleartext request hits HTTPS-only policy, got %d", resp2.StatusCode)
	}
	if upstreamCalled.Load() != 0 {
		t.Errorf("expected 0 calls reaching upstream for forbidden cleartext request, got %d", upstreamCalled.Load())
	}
}

func TestRequestTarget(t *testing.T) {
	tests := []struct {
		name        string
		host        string
		tls         bool
		wantHost    string
		wantPort    int32
		wantErrText string
	}{
		{
			name:        "empty host",
			host:        "",
			wantErrText: "missing host",
		},
		{
			name:     "cleartext default port 80",
			host:     "api.example.com",
			tls:      false,
			wantHost: "api.example.com",
			wantPort: 80,
		},
		{
			name:     "tls default port 443",
			host:     "api.example.com",
			tls:      true,
			wantHost: "api.example.com",
			wantPort: 443,
		},
		{
			name:     "explicit port overrides default",
			host:     "api.example.com:8080",
			tls:      false,
			wantHost: "api.example.com",
			wantPort: 8080,
		},
		{
			name:     "trailing dot is stripped and normalized to lower",
			host:     "API.EXAMPLE.COM.",
			tls:      false,
			wantHost: "api.example.com",
			wantPort: 80,
		},
		{
			name:        "invalid port string",
			host:        "api.example.com:notaport",
			wantErrText: "invalid port",
		},
		{
			name:        "port zero",
			host:        "api.example.com:0",
			wantErrText: "invalid port",
		},
		{
			name:     "ipv6 literal without port",
			host:     "[::1]",
			tls:      false,
			wantHost: "::1",
			wantPort: 80,
		},
		{
			name:     "ipv6 literal with port",
			host:     "[::1]:8443",
			tls:      false,
			wantHost: "::1",
			wantPort: 8443,
		},
		{
			name:        "invalid host multiple colons without brackets",
			host:        "foo:bar:baz",
			wantErrText: "invalid host",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://placeholder/", nil)
			req.Host = tt.host
			if tt.tls {
				req.TLS = &tls.ConnectionState{}
			} else {
				req.TLS = nil
			}

			gotHost, gotPort, err := requestTarget(req)
			if tt.wantErrText != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErrText)
				}
				if !strings.Contains(err.Error(), tt.wantErrText) {
					t.Errorf("expected error containing %q, got %v", tt.wantErrText, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotHost != tt.wantHost {
				t.Errorf("host = %q, want %q", gotHost, tt.wantHost)
			}
			if gotPort != tt.wantPort {
				t.Errorf("port = %d, want %d", gotPort, tt.wantPort)
			}
		})
	}
}

type mockConn struct {
	net.Conn
	remoteAddr net.Addr
}

func (c *mockConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *mockConn) Read(b []byte) (n int, err error) {
	if c.Conn != nil {
		return c.Conn.Read(b)
	}
	return 0, io.EOF
}

func TestEgressHandler_GetCertificate(t *testing.T) {
	caCertPath, caKeyPath := createTestCA(t)
	signer, err := proxy.NewCertSigner(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("failed to create CertSigner: %v", err)
	}

	caCertPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		t.Fatalf("failed to read ca.crt: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCertPEM)

	pm, store := newTestEnv(t)
	podIP := "10.244.1.5"
	podUID := "pod-bound-tls"

	pm.AddOrUpdatePod(&PodInfo{
		UID:       podUID,
		Namespace: "default",
		Name:      "tls-pod",
		IPs:       []string{podIP},
	})

	_, err = store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Https: &portalsv1.HttpsRule{
						Hostnames: []string{"api.example.com", "*.sub.example.com"},
						Ports: &portalsv1.Ports{
							Numbers: []int32{443},
						},
					},
				},
				{
					Http: &portalsv1.HttpRule{
						Hostnames: []string{"cleartext.example.com"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	// Register an unbound pod in PodMap (not bound in store)
	unboundIP := "10.244.1.20"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       "pod-unbound",
		Namespace: "default",
		Name:      "unbound-pod",
		IPs:       []string{unboundIP},
	})

	handler := NewEgressHandler(pm, store, nil, signer)

	clientHello := func(sni, remoteAddr string) *tls.ClientHelloInfo {
		var conn net.Conn
		if remoteAddr != "" {
			conn = &mockConn{remoteAddr: parseRemoteAddr(remoteAddr)}
		}
		return &tls.ClientHelloInfo{
			ServerName: sni,
			Conn:       conn,
		}
	}

	t.Run("bound pod gets certificate that chains to test CA and is valid for name", func(t *testing.T) {
		cert, err := handler.GetCertificate(clientHello("api.example.com", podIP+":12345"))
		if err != nil {
			t.Fatalf("expected certificate, got error: %v", err)
		}
		if cert == nil || len(cert.Certificate) == 0 {
			t.Fatal("expected non-empty certificate")
		}

		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatalf("failed to parse leaf certificate: %v", err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:   caPool,
			DNSName: "api.example.com",
		}); err != nil {
			t.Errorf("certificate failed verification against CA: %v", err)
		}
	})

	t.Run("unknown source address gets no certificate", func(t *testing.T) {
		_, err := handler.GetCertificate(clientHello("api.example.com", "10.99.99.99:12345"))
		if err == nil {
			t.Fatal("expected error for unknown source address, got nil")
		}
		if !strings.Contains(err.Error(), "unknown caller") {
			t.Errorf("expected error to mention unknown caller, got: %v", err)
		}
	})

	t.Run("unbound pod gets no certificate", func(t *testing.T) {
		_, err := handler.GetCertificate(clientHello("api.example.com", unboundIP+":12345"))
		if err == nil {
			t.Fatal("expected error for unbound pod, got nil")
		}
		if !strings.Contains(err.Error(), "unbound pod") {
			t.Errorf("expected error to mention unbound pod, got: %v", err)
		}
	})

	t.Run("unbound pod holds TLS connection without immediate error", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		info := &tls.ClientHelloInfo{
			ServerName: "api.example.com",
			Conn:       &mockConn{Conn: serverConn, remoteAddr: parseRemoteAddr(unboundIP + ":12345")},
		}

		done := make(chan struct{})
		go func() {
			_, _ = handler.GetCertificate(info)
			close(done)
		}()

		select {
		case <-done:
			t.Fatal("expected GetCertificate to hold connection for unbound pod, but returned immediately")
		case <-time.After(50 * time.Millisecond):
		}

		// Client closes connection; GetCertificate unblocks cleanly
		_ = clientConn.Close()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatal("expected GetCertificate to return after client closed connection")
		}
	})

	t.Run("unbound pod with empty server name holds TLS connection", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		info := &tls.ClientHelloInfo{
			ServerName: "",
			Conn:       &mockConn{Conn: serverConn, remoteAddr: parseRemoteAddr(unboundIP + ":12345")},
		}

		done := make(chan struct{})
		go func() {
			_, _ = handler.GetCertificate(info)
			close(done)
		}()

		select {
		case <-done:
			t.Fatal("expected GetCertificate to hold connection for unbound pod with empty SNI, but returned immediately")
		case <-time.After(50 * time.Millisecond):
		}

		// Client closes connection; GetCertificate unblocks cleanly
		_ = clientConn.Close()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatal("expected GetCertificate to return after client closed connection")
		}
	})

	t.Run("empty server name gets no certificate", func(t *testing.T) {
		_, err := handler.GetCertificate(clientHello("", podIP+":12345"))
		if err == nil {
			t.Fatal("expected error for empty server name, got nil")
		}
		if !strings.Contains(err.Error(), "missing server name") {
			t.Errorf("expected error to mention missing server name, got: %v", err)
		}
	})

	t.Run("repeated handshakes for same name do not sign again", func(t *testing.T) {
		cert1, err := handler.GetCertificate(clientHello("api.example.com", podIP+":12345"))
		if err != nil {
			t.Fatalf("first GetCertificate failed: %v", err)
		}

		// Subsequent handshake for the same host (including case and trailing dot variations)
		cert2, err := handler.GetCertificate(clientHello("API.EXAMPLE.COM.", podIP+":54321"))
		if err != nil {
			t.Fatalf("second GetCertificate failed: %v", err)
		}

		if cert1 != cert2 {
			t.Error("expected cert1 and cert2 to be the exact same cached certificate pointer")
		}
	})

	t.Run("bound on certificates for names outside the policy holds", func(t *testing.T) {
		// Host that only has an HTTP rule, no HTTPS rule
		_, err := handler.GetCertificate(clientHello("cleartext.example.com", podIP+":12345"))
		if err == nil {
			t.Error("expected error for cleartext-only host on TLS handshake, got nil")
		}

		// Arbitrary host not in policy
		_, err = handler.GetCertificate(clientHello("unmatched.example.com", podIP+":12345"))
		if err == nil {
			t.Error("expected error for unmatched host, got nil")
		}

		// Another arbitrary foreign host
		_, err = handler.GetCertificate(clientHello("evil.attacker.com", podIP+":12345"))
		if err == nil {
			t.Error("expected error for attacker host, got nil")
		}
	})

	t.Run("nil signer returns error", func(t *testing.T) {
		noSignerHandler := NewEgressHandler(pm, store, nil, nil)
		_, err := noSignerHandler.GetCertificate(clientHello("api.example.com", podIP+":12345"))
		if err == nil {
			t.Fatal("expected error when signer is nil, got nil")
		}
	})
}

func TestEgressHandler_TLSHandshakeEndToEnd(t *testing.T) {
	caCertPath, caKeyPath := createTestCA(t)
	signer, err := proxy.NewCertSigner(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("failed to create CertSigner: %v", err)
	}

	caCertPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		t.Fatalf("failed to read ca.crt: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCertPEM)

	pm, store := newTestEnv(t)

	// In this test, client dials the TLS server from 127.0.0.1.
	// Bind 127.0.0.1 as the pod IP so caller resolution succeeds.
	podIP := "127.0.0.1"
	podUID := "pod-local-tls"

	pm.AddOrUpdatePod(&PodInfo{
		UID:       podUID,
		Namespace: "test",
		Name:      "test-sandbox",
		IPs:       []string{podIP},
	})

	_, err = store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Https: &portalsv1.HttpsRule{
						Hostnames: []string{"allowed.example.com"},
						Ports: &portalsv1.Ports{
							Numbers: []int32{443},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	handler := NewEgressHandler(pm, store, nil, signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer listener.Close()

	tlsListener := tls.NewListener(listener, &tls.Config{
		GetCertificate: handler.GetCertificate,
	})
	defer tlsListener.Close()

	go func() {
		for {
			conn, err := tlsListener.Accept()
			if err != nil {
				return
			}
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()

	t.Run("allowed host completes TLS handshake and verifies against CA", func(t *testing.T) {
		conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
			RootCAs:    caPool,
			ServerName: "allowed.example.com",
		})
		if err != nil {
			t.Fatalf("TLS handshake failed: %v", err)
		}
		defer conn.Close()

		state := conn.ConnectionState()
		if len(state.PeerCertificates) == 0 {
			t.Fatal("expected peer certificates")
		}
		if state.PeerCertificates[0].Subject.CommonName != "allowed.example.com" {
			t.Errorf("expected CommonName allowed.example.com, got %q", state.PeerCertificates[0].Subject.CommonName)
		}
	})

	t.Run("disallowed host handshake fails", func(t *testing.T) {
		conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
			RootCAs:    caPool,
			ServerName: "disallowed.example.com",
		})
		if err == nil {
			conn.Close()
			t.Fatal("expected TLS handshake to fail for disallowed host, but it succeeded")
		}
	})
}

func sendDNSQueryFromPacketConn(t *testing.T, conn net.PacketConn, serverAddr, qname string, qtype dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	serverUDP, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		t.Fatalf("failed to resolve server UDP addr %s: %v", serverAddr, err)
	}

	req := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               4321,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  dnsmessage.MustNewName(qname),
				Type:  qtype,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	packed, err := req.Pack()
	if err != nil {
		t.Fatalf("failed to pack query: %v", err)
	}
	if _, err := conn.WriteTo(packed, serverUDP); err != nil {
		t.Fatalf("failed to send query: %v", err)
	}

	buf := make([]byte, 4096)
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("failed to read DNS response: %v", err)
	}

	var resp dnsmessage.Message
	if err := resp.Unpack(buf[:n]); err != nil {
		t.Fatalf("failed to unpack DNS response: %v", err)
	}
	return resp
}

func sendDNSQueryFromPacketConnExpectTimeout(t *testing.T, conn net.PacketConn, serverAddr, qname string, qtype dnsmessage.Type, timeout time.Duration) {
	t.Helper()
	serverUDP, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		t.Fatalf("failed to resolve server UDP addr %s: %v", serverAddr, err)
	}

	req := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               4321,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  dnsmessage.MustNewName(qname),
				Type:  qtype,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	packed, err := req.Pack()
	if err != nil {
		t.Fatalf("failed to pack query: %v", err)
	}
	if _, err := conn.WriteTo(packed, serverUDP); err != nil {
		t.Fatalf("failed to send query: %v", err)
	}

	buf := make([]byte, 4096)
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}
	n, _, err := conn.ReadFrom(buf)
	if err == nil {
		t.Fatalf("expected query to be dropped (timeout), but got response (%d bytes)", n)
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("expected timeout error, got: %v", err)
	}
}

func TestEgressHandler_DNSServer_BoundedAnswers(t *testing.T) {
	pm, store := newTestEnv(t)

	podAIP := "127.0.0.10"
	podAUID := "pod-dns-a"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       podAUID,
		Namespace: "default",
		Name:      "pod-dns-a",
		IPs:       []string{podAIP},
	})

	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podAUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Http: &portalsv1.HttpRule{
						Hostnames: []string{"http-exact.example.com"},
						Ports: &portalsv1.Ports{
							Numbers: []int32{80},
						},
					},
				},
				{
					Http: &portalsv1.HttpRule{
						Hostnames: []string{"*.http-wild.example.com"},
						Ports: &portalsv1.Ports{
							Numbers: []int32{8080},
						},
					},
				},
				{
					Https: &portalsv1.HttpsRule{
						Hostnames: []string{"https-exact.example.com"},
						Ports: &portalsv1.Ports{
							Numbers: []int32{443},
						},
					},
				},
				{
					Https: &portalsv1.HttpsRule{
						Hostnames: []string{"*.https-wild.example.com"},
						Ports: &portalsv1.Ports{
							Numbers: []int32{8443},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind pod A failed: %v", err)
	}

	podBIP := "127.0.0.20"
	podBUID := "pod-dns-b"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       podBUID,
		Namespace: "default",
		Name:      "pod-dns-b",
		IPs:       []string{podBIP},
	})

	_, err = store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podBUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Http: &portalsv1.HttpRule{
						Hostnames: []string{"pod-b-only.example.com"},
						Ports: &portalsv1.Ports{
							Numbers: []int32{80},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind pod B failed: %v", err)
	}

	podCIP := "127.0.0.30"
	podCUID := "pod-dns-c"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       podCUID,
		Namespace: "default",
		Name:      "pod-dns-c",
		IPs:       []string{podCIP},
	})

	handler := NewEgressHandler(pm, store, nil, nil)

	proxyIPv4 := net.ParseIP("127.0.0.2")
	proxyIPv6 := net.ParseIP("::1")
	var dnsCfg dns.Config
	dnsCfg.InitDefaults()
	dnsCfg.BindAddr = "127.0.0.1:0"
	dnsCfg.ProxyIPv4 = proxyIPv4
	dnsCfg.ProxyIPv6 = proxyIPv6
	dnsCfg.Evaluator = handler
	dnsCfg.DefaultAction = "Deny"
	srv, err := dns.NewServer(dnsCfg)
	if err != nil {
		t.Fatalf("failed to create DNS server: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	if err := srv.Start(ctx); err != nil {
		t.Fatalf("failed to start DNS server: %v", err)
	}
	defer func() { _ = srv.Shutdown(t.Context()) }()

	dnsAddr := srv.UDPAddr().String()

	connA, err := net.ListenPacket("udp", net.JoinHostPort(podAIP, "0"))
	if err != nil {
		t.Fatalf("failed to listen UDP for pod A (%s): %v", podAIP, err)
	}
	defer connA.Close()

	connB, err := net.ListenPacket("udp", net.JoinHostPort(podBIP, "0"))
	if err != nil {
		t.Fatalf("failed to listen UDP for pod B (%s): %v", podBIP, err)
	}
	defer connB.Close()

	connC, err := net.ListenPacket("udp", net.JoinHostPort(podCIP, "0"))
	if err != nil {
		t.Fatalf("failed to listen UDP for pod C (%s): %v", podCIP, err)
	}
	defer connC.Close()

	unknownIP := "127.0.0.40"
	connUnknown, err := net.ListenPacket("udp", net.JoinHostPort(unknownIP, "0"))
	if err != nil {
		t.Fatalf("failed to listen UDP for unknown caller (%s): %v", unknownIP, err)
	}
	defer connUnknown.Close()

	expectedA := [4]byte{127, 0, 0, 2}
	expectedAAAA := [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}

	assertAnswerA := func(t *testing.T, resp dnsmessage.Message) {
		t.Helper()
		if resp.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("expected RCodeSuccess, got %v", resp.RCode)
		}
		if len(resp.Answers) != 1 {
			t.Fatalf("expected 1 answer, got %d", len(resp.Answers))
		}
		aRecord, ok := resp.Answers[0].Body.(*dnsmessage.AResource)
		if !ok {
			t.Fatalf("expected *dnsmessage.AResource, got %T", resp.Answers[0].Body)
		}
		if aRecord.A != expectedA {
			t.Errorf("expected IP %v, got %v", expectedA, aRecord.A)
		}
	}

	assertAnswerAAAA := func(t *testing.T, resp dnsmessage.Message) {
		t.Helper()
		if resp.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("expected RCodeSuccess, got %v", resp.RCode)
		}
		if len(resp.Answers) != 1 {
			t.Fatalf("expected 1 answer, got %d", len(resp.Answers))
		}
		aaaaRecord, ok := resp.Answers[0].Body.(*dnsmessage.AAAAResource)
		if !ok {
			t.Fatalf("expected *dnsmessage.AAAAResource, got %T", resp.Answers[0].Body)
		}
		if aaaaRecord.AAAA != expectedAAAA {
			t.Errorf("expected IPv6 %v, got %v", expectedAAAA, aaaaRecord.AAAA)
		}
	}

	assertNXDOMAIN := func(t *testing.T, resp dnsmessage.Message) {
		t.Helper()
		if resp.RCode != dnsmessage.RCodeNameError {
			t.Fatalf("expected NXDOMAIN (RCodeNameError), got %v", resp.RCode)
		}
		if len(resp.Answers) != 0 {
			t.Fatalf("expected 0 answers on NXDOMAIN, got %d", len(resp.Answers))
		}
	}

	// 1. Pod A queries: exact http rule answered with proxy address
	t.Run("pod A http exact A", func(t *testing.T) {
		resp := sendDNSQueryFromPacketConn(t, connA, dnsAddr, "http-exact.example.com.", dnsmessage.TypeA)
		assertAnswerA(t, resp)
	})
	t.Run("pod A http exact AAAA", func(t *testing.T) {
		resp := sendDNSQueryFromPacketConn(t, connA, dnsAddr, "http-exact.example.com.", dnsmessage.TypeAAAA)
		assertAnswerAAAA(t, resp)
	})

	// 2. Pod A queries: wildcard http rule answered with proxy address
	t.Run("pod A http wildcard", func(t *testing.T) {
		resp := sendDNSQueryFromPacketConn(t, connA, dnsAddr, "sub.http-wild.example.com.", dnsmessage.TypeA)
		assertAnswerA(t, resp)
	})

	// 3. Pod A queries: exact https rule answered with proxy address
	t.Run("pod A https exact", func(t *testing.T) {
		resp := sendDNSQueryFromPacketConn(t, connA, dnsAddr, "https-exact.example.com.", dnsmessage.TypeA)
		assertAnswerA(t, resp)
	})

	// 4. Pod A queries: wildcard https rule answered with proxy address
	t.Run("pod A https wildcard", func(t *testing.T) {
		resp := sendDNSQueryFromPacketConn(t, connA, dnsAddr, "sub.https-wild.example.com.", dnsmessage.TypeA)
		assertAnswerA(t, resp)
	})

	// 5. Pod A queries: name outside its policy gets NXDOMAIN
	t.Run("pod A unlisted host gets NXDOMAIN", func(t *testing.T) {
		resp := sendDNSQueryFromPacketConn(t, connA, dnsAddr, "outside.example.com.", dnsmessage.TypeA)
		assertNXDOMAIN(t, resp)
	})

	// 6. Pod A queries: name in pod B's policy gets NXDOMAIN
	t.Run("pod A cannot resolve pod B host", func(t *testing.T) {
		resp := sendDNSQueryFromPacketConn(t, connA, dnsAddr, "pod-b-only.example.com.", dnsmessage.TypeA)
		assertNXDOMAIN(t, resp)
	})

	// 7. Pod B queries: pod A's host gets NXDOMAIN (isolation)
	t.Run("pod B cannot resolve pod A host", func(t *testing.T) {
		resp := sendDNSQueryFromPacketConn(t, connB, dnsAddr, "http-exact.example.com.", dnsmessage.TypeA)
		assertNXDOMAIN(t, resp)
	})

	// 8. Pod B queries: own host answered with proxy address
	t.Run("pod B resolves own host", func(t *testing.T) {
		resp := sendDNSQueryFromPacketConn(t, connB, dnsAddr, "pod-b-only.example.com.", dnsmessage.TypeA)
		assertAnswerA(t, resp)
	})

	// 9. Unbound pod C queries: gets no answer (dropped)
	t.Run("unbound pod gets no answer then succeeds after bind", func(t *testing.T) {
		sendDNSQueryFromPacketConnExpectTimeout(t, connC, dnsAddr, "http-exact.example.com.", dnsmessage.TypeA, 100*time.Millisecond)

		// Once policy is bound, retry succeeds
		_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
			PodUid: podCUID,
			Policy: &portalsv1.EgressPolicy{
				Rules: []*portalsv1.EgressRule{
					{
						Http: &portalsv1.HttpRule{
							Hostnames: []string{"http-exact.example.com"},
							Ports:     &portalsv1.Ports{Numbers: []int32{80}},
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("Bind failed for pod C: %v", err)
		}

		resp := sendDNSQueryFromPacketConn(t, connC, dnsAddr, "http-exact.example.com.", dnsmessage.TypeA)
		assertAnswerA(t, resp)
	})

	// 10. Unknown source address: query is dropped (UDP times out without response)
	t.Run("unknown caller is dropped on UDP", func(t *testing.T) {
		sendDNSQueryFromPacketConnExpectTimeout(t, connUnknown, dnsAddr, "http-exact.example.com.", dnsmessage.TypeA, 100*time.Millisecond)
	})
}

func TestEgressHandler_ShortNameResolution_PodNamespaceIsolation(t *testing.T) {
	var nsACalls atomic.Int32
	var nsBCalls atomic.Int32
	var agentNSCalls atomic.Int32

	upstreamNSA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nsACalls.Add(1)
		if r.Host != "backend" {
			t.Errorf("upstreamNSA expected Host 'backend', got %q", r.Host)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("response from ns-a"))
	}))
	defer upstreamNSA.Close()

	upstreamNSB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nsBCalls.Add(1)
		if r.Host != "backend" {
			t.Errorf("upstreamNSB expected Host 'backend', got %q", r.Host)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("response from ns-b"))
	}))
	defer upstreamNSB.Close()

	upstreamAgentNS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agentNSCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("response from service-portal-system"))
	}))
	defer upstreamAgentNS.Close()

	// Transport routes based on dialed req.URL.Host to simulate cluster DNS resolution
	routingTransport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch addr {
			case "backend.ns-a.svc.cluster.local:80":
				return (&net.Dialer{}).DialContext(ctx, network, upstreamNSA.Listener.Addr().String())
			case "backend.ns-b.svc.cluster.local:80":
				return (&net.Dialer{}).DialContext(ctx, network, upstreamNSB.Listener.Addr().String())
			case "backend.service-portal-system.svc.cluster.local:80":
				return (&net.Dialer{}).DialContext(ctx, network, upstreamAgentNS.Listener.Addr().String())
			default:
				return nil, fmt.Errorf("unexpected dial destination %s", addr)
			}
		},
	}

	pm, store := newTestEnv(t)

	podAIP := "10.244.1.10"
	podAUID := "pod-caller-a"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       podAUID,
		Namespace: "ns-a",
		Name:      "client-a",
		IPs:       []string{podAIP},
	})

	podBIP := "10.244.1.20"
	podBUID := "pod-caller-b"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       podBUID,
		Namespace: "ns-b",
		Name:      "client-b",
		IPs:       []string{podBIP},
	})

	// Both pods have a policy allowing short name "backend"
	policy := &portalsv1.EgressPolicy{
		Rules: []*portalsv1.EgressRule{
			{
				Http: &portalsv1.HttpRule{
					Hostnames: []string{"backend"},
					Ports:     &portalsv1.Ports{Numbers: []int32{80}},
				},
			},
		},
	}

	if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: podAUID, Policy: policy}); err != nil {
		t.Fatalf("bind pod A failed: %v", err)
	}
	if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: podBUID, Policy: policy}); err != nil {
		t.Fatalf("bind pod B failed: %v", err)
	}

	handler := NewEgressHandler(pm, store, routingTransport, nil)
	handler.clusterDomain = "cluster.local"
	handler.podSearchRest = "svc.cluster.local"

	// 1. Pod A in ns-a requests http://backend/
	reqA := httptest.NewRequest("GET", "http://backend/data", nil)
	reqA.RemoteAddr = podAIP + ":12345"
	recA := httptest.NewRecorder()
	handler.ServeHTTP(recA, reqA)

	respA := recA.Result()
	defer respA.Body.Close()
	bodyA, _ := io.ReadAll(respA.Body)

	if respA.StatusCode != http.StatusOK {
		t.Fatalf("Pod A request failed with status %d: %s", respA.StatusCode, string(bodyA))
	}
	if string(bodyA) != "response from ns-a" {
		t.Errorf("Pod A expected response from ns-a, got %q", string(bodyA))
	}
	if nsACalls.Load() != 1 {
		t.Errorf("expected 1 call to ns-a upstream, got %d", nsACalls.Load())
	}

	// 2. Pod B in ns-b requests http://backend/
	reqB := httptest.NewRequest("GET", "http://backend/data", nil)
	reqB.RemoteAddr = podBIP + ":23456"
	recB := httptest.NewRecorder()
	handler.ServeHTTP(recB, reqB)

	respB := recB.Result()
	defer respB.Body.Close()
	bodyB, _ := io.ReadAll(respB.Body)

	if respB.StatusCode != http.StatusOK {
		t.Fatalf("Pod B request failed with status %d: %s", respB.StatusCode, string(bodyB))
	}
	if string(bodyB) != "response from ns-b" {
		t.Errorf("Pod B expected response from ns-b, got %q", string(bodyB))
	}
	if nsBCalls.Load() != 1 {
		t.Errorf("expected 1 call to ns-b upstream, got %d", nsBCalls.Load())
	}

	// 3. Crucial assertion: Upstream in agent's namespace (service-portal-system) must NEVER be dialed
	if agentNSCalls.Load() != 0 {
		t.Errorf("expected 0 calls to node agent namespace upstream, got %d", agentNSCalls.Load())
	}
}

func TestEgressHandler_ShortNameResolution_FailClosed(t *testing.T) {
	pm, store := newTestEnv(t)

	policy := &portalsv1.EgressPolicy{
		Rules: []*portalsv1.EgressRule{
			{
				Http: &portalsv1.HttpRule{
					Hostnames: []string{"backend"},
					Ports:     &portalsv1.Ports{Numbers: []int32{80}},
				},
			},
		},
	}

	// Pod without namespace metadata cannot have short in-cluster name resolved
	t.Run("missing namespace fails closed", func(t *testing.T) {
		podNoNSIP := "10.244.1.30"
		podNoNSUID := "pod-no-ns"
		pm.AddOrUpdatePod(&PodInfo{
			UID:       podNoNSUID,
			Namespace: "", // missing namespace
			Name:      "pod-missing-ns",
			IPs:       []string{podNoNSIP},
		})

		if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: podNoNSUID, Policy: policy}); err != nil {
			t.Fatalf("bind failed: %v", err)
		}

		handler := NewEgressHandler(pm, store, nil, nil)
		handler.clusterDomain = "cluster.local"
		handler.podSearchRest = "svc.cluster.local"

		req := httptest.NewRequest("GET", "http://backend/test", nil)
		req.RemoteAddr = podNoNSIP + ":34567"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		resp := rec.Result()
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for pod with missing namespace, got %d", resp.StatusCode)
		}
	})

	// Pod with valid namespace but handler missing resolv.conf cluster search domain fails closed
	t.Run("missing cluster search domain fails closed", func(t *testing.T) {
		podValidIP := "10.244.1.31"
		podValidUID := "pod-valid-ns"
		pm.AddOrUpdatePod(&PodInfo{
			UID:       podValidUID,
			Namespace: "ns-a",
			Name:      "pod-valid-ns",
			IPs:       []string{podValidIP},
		})
		if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: podValidUID, Policy: policy}); err != nil {
			t.Fatalf("bind failed: %v", err)
		}

		hNoCluster := NewEgressHandler(pm, store, nil, nil)
		hNoCluster.clusterDomain = ""
		hNoCluster.podSearchRest = "" // no cluster search domain in resolv.conf

		req := httptest.NewRequest("GET", "http://backend/test", nil)
		req.RemoteAddr = podValidIP + ":34568"
		rec := httptest.NewRecorder()
		hNoCluster.ServeHTTP(rec, req)

		resp := rec.Result()
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for missing cluster search domain, got %d", resp.StatusCode)
		}
	})
}

func TestEgressHandler_ShortNameResolution_TLSUpstreamVerification(t *testing.T) {
	// Generate a test CA
	caPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed generating CA key: %v", err)
	}
	caTemplate := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Upstream CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("failed creating CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("failed parsing CA cert: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	// Server cert is issued strictly for "backend.ns-a.svc.cluster.local", NOT for bare "backend".
	serverPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed generating server key: %v", err)
	}
	serverTemplate := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "backend.ns-a.svc.cluster.local"},
		DNSNames:     []string{"backend.ns-a.svc.cluster.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, &serverTemplate, &caTemplate, &serverPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("failed creating server cert: %v", err)
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Assert that the upstream sees the original Host header as sent by the pod
		if r.Host != "backend" {
			t.Errorf("upstream expected Host 'backend', got %q", r.Host)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("tls response from ns-a"))
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{serverDER},
				PrivateKey:  serverPriv,
			},
		},
	}
	server.StartTLS()
	defer server.Close()

	// Transport verifies TLS against the completed URL host using the CA pool
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{
			RootCAs: caPool,
		},
	}

	pm, store := newTestEnv(t)

	podAIP := "10.244.1.10"
	podAUID := "pod-tls-a"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       podAUID,
		Namespace: "ns-a",
		Name:      "client-a",
		IPs:       []string{podAIP},
	})

	podBIP := "10.244.1.20"
	podBUID := "pod-tls-b"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       podBUID,
		Namespace: "ns-b",
		Name:      "client-b",
		IPs:       []string{podBIP},
	})

	policy := &portalsv1.EgressPolicy{
		Rules: []*portalsv1.EgressRule{
			{
				Https: &portalsv1.HttpsRule{
					Hostnames: []string{"backend"},
					Ports:     &portalsv1.Ports{Numbers: []int32{443}},
				},
			},
		},
	}

	if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: podAUID, Policy: policy}); err != nil {
		t.Fatalf("bind pod A failed: %v", err)
	}
	if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: podBUID, Policy: policy}); err != nil {
		t.Fatalf("bind pod B failed: %v", err)
	}

	handler := NewEgressHandler(pm, store, transport, nil)
	handler.clusterDomain = "cluster.local"
	handler.podSearchRest = "svc.cluster.local"

	// 1. Pod A (in ns-a) requests https://backend/
	// Upstream TLS cert verification validates against backend.ns-a.svc.cluster.local (succeeds)
	reqA := httptest.NewRequest("GET", "https://backend/path", nil)
	reqA.RemoteAddr = podAIP + ":12345"
	recA := httptest.NewRecorder()
	handler.ServeHTTP(recA, reqA)

	respA := recA.Result()
	defer respA.Body.Close()
	bodyA, _ := io.ReadAll(respA.Body)

	if respA.StatusCode != http.StatusOK {
		t.Fatalf("Pod A request failed with status %d: %s", respA.StatusCode, string(bodyA))
	}
	if string(bodyA) != "tls response from ns-a" {
		t.Errorf("expected 'tls response from ns-a', got %q", string(bodyA))
	}

	// 2. Pod B (in ns-b) requests https://backend/
	// Upstream TLS cert verification validates against backend.ns-b.svc.cluster.local.
	// Since server cert is only valid for backend.ns-a.svc.cluster.local, verification fails.
	reqB := httptest.NewRequest("GET", "https://backend/path", nil)
	reqB.RemoteAddr = podBIP + ":23456"
	recB := httptest.NewRecorder()
	handler.ServeHTTP(recB, reqB)

	respB := recB.Result()
	defer respB.Body.Close()

	if respB.StatusCode != http.StatusBadGateway {
		t.Fatalf("Pod B request expected 502 Bad Gateway due to TLS SAN mismatch, got %d", respB.StatusCode)
	}
}

func TestParseResolvConf(t *testing.T) {
	tmp, err := os.CreateTemp("", "resolv-test-*")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer os.Remove(tmp.Name())

	content := `nameserver 10.96.0.10
search service-portal-system.svc.custom.internal svc.custom.internal custom.internal extra.search.domain
options ndots:5
`
	if _, err := tmp.WriteString(content); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	tmp.Close()

	searches, domain, podRest := parseResolvConf(tmp.Name())
	if len(searches) != 4 {
		t.Errorf("expected 4 search domains, got %d (%v)", len(searches), searches)
	}
	if domain != "custom.internal" {
		t.Errorf("expected cluster domain 'custom.internal', got %q", domain)
	}
	if podRest != "svc.custom.internal" {
		t.Errorf("expected pod search rest 'svc.custom.internal', got %q", podRest)
	}

	// File with search line but no cluster domain entry (no <namespace>.svc.<domain>)
	tmpNoCluster, err := os.CreateTemp("", "resolv-test-nocluster-*")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer os.Remove(tmpNoCluster.Name())
	if _, err := tmpNoCluster.WriteString("search mycorp.local external.domain\n"); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	tmpNoCluster.Close()

	searchesNoCluster, domainNoCluster, podRestNoCluster := parseResolvConf(tmpNoCluster.Name())
	if len(searchesNoCluster) != 2 {
		t.Errorf("expected 2 search domains, got %d", len(searchesNoCluster))
	}
	if domainNoCluster != "" {
		t.Errorf("expected empty cluster domain, got %q", domainNoCluster)
	}
	if podRestNoCluster != "" {
		t.Errorf("expected empty pod search rest, got %q", podRestNoCluster)
	}

	// Nonexistent file returns empty values with no fallback
	searchesNone, domainNone, podRestNone := parseResolvConf("/nonexistent/file/path")
	if searchesNone != nil || domainNone != "" || podRestNone != "" {
		t.Errorf("expected nil/empty for nonexistent file, got %v, %q, %q", searchesNone, domainNone, podRestNone)
	}
}

func TestClientIP(t *testing.T) {
	tests := []struct {
		name string
		addr net.Addr
		want string
	}{
		{
			name: "IPv4",
			addr: &net.TCPAddr{IP: net.ParseIP("10.244.1.5"), Port: 12345},
			want: "10.244.1.5",
		},
		{
			name: "IPv6",
			addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 12345},
			want: "2001:db8::1",
		},
		{
			name: "IPv4-mapped",
			addr: &net.TCPAddr{IP: net.ParseIP("::ffff:10.244.1.5"), Port: 12345},
			want: "10.244.1.5",
		},
		{
			name: "nil",
			addr: nil,
			want: "",
		},
		{
			name: "unparseable RemoteAddr",
			addr: parseRemoteAddr("invalid:remote:addr"),
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := clientIP(tc.addr); got != tc.want {
				t.Errorf("clientIP(%v) = %q, want %q", tc.addr, got, tc.want)
			}
		})
	}
}

func TestEgressHandler_EvaluateQuery_Logging(t *testing.T) {
	pm, store := newTestEnv(t)

	boundUID := "pod-bound-uid"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       boundUID,
		Namespace: "sandbox",
		Name:      "bound-pod",
		IPs:       []string{"10.244.1.10"},
	})
	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: boundUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Http: &portalsv1.HttpRule{
						Hostnames: []string{"allowed.example.com"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	pm.AddOrUpdatePod(&PodInfo{
		UID:       "pod-unbound-uid",
		Namespace: "sandbox",
		Name:      "unbound-pod",
		IPs:       []string{"10.244.1.20"},
	})

	handler := NewEgressHandler(pm, store, nil, nil)

	tests := []struct {
		name         string
		clientIP     string
		host         string
		qtype        dnsmessage.Type
		wantDecision dns.QueryDecision
		wantLog      bool
		wantReason   string
		wantAction   string
		wantPod      string
		wantPodUID   string
	}{
		{
			name:         "unknown caller",
			clientIP:     "10.244.1.99",
			host:         "allowed.example.com",
			qtype:        dnsmessage.TypeA,
			wantDecision: dns.DecisionDrop,
			wantLog:      true,
			wantReason:   "unknown caller",
			wantAction:   "dropped",
		},
		{
			name:         "pod has no policy",
			clientIP:     "10.244.1.20",
			host:         "allowed.example.com",
			qtype:        dnsmessage.TypeAAAA,
			wantDecision: dns.DecisionDrop,
			wantLog:      true,
			wantReason:   "pod has no policy",
			wantAction:   "dropped",
			wantPod:      "sandbox/unbound-pod",
			wantPodUID:   "pod-unbound-uid",
		},
		{
			name:         "name not in policy",
			clientIP:     "10.244.1.10",
			host:         "forbidden.example.com",
			qtype:        dnsmessage.TypeA,
			wantDecision: dns.DecisionNXDomain,
			wantLog:      true,
			wantReason:   "name not in policy",
			wantAction:   "NXDOMAIN",
			wantPod:      "sandbox/bound-pod",
			wantPodUID:   "pod-bound-uid",
		},
		{
			name:         "allowed query",
			clientIP:     "10.244.1.10",
			host:         "allowed.example.com",
			qtype:        dnsmessage.TypeA,
			wantDecision: dns.DecisionAllow,
			wantLog:      false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logBuf bytes.Buffer
			logger := textlogger.NewLogger(textlogger.NewConfig(textlogger.Output(&logBuf)))
			ctx := klog.NewContext(t.Context(), logger)

			addr := &net.UDPAddr{IP: net.ParseIP(tc.clientIP), Port: 54321}
			got := handler.EvaluateQuery(ctx, tc.host, tc.qtype, addr)
			if got != tc.wantDecision {
				t.Fatalf("EvaluateQuery() = %v, want %v", got, tc.wantDecision)
			}
			out := logBuf.String()
			if !tc.wantLog {
				if len(out) > 0 {
					t.Errorf("expected no log, got:\n%s", out)
				}
				return
			}
			for _, substr := range []string{
				`source="` + tc.clientIP + `:54321"`,
				`name="` + tc.host + `"`,
				`type="` + strings.TrimPrefix(tc.qtype.String(), "Type") + `"`,
				`reason="` + tc.wantReason + `"`,
				`action="` + tc.wantAction + `"`,
			} {
				if !strings.Contains(out, substr) {
					t.Errorf("log missing %s, got:\n%s", substr, out)
				}
			}
			if tc.wantPod != "" {
				if !strings.Contains(out, `pod="`+tc.wantPod+`"`) {
					t.Errorf("log missing pod=%q, got:\n%s", tc.wantPod, out)
				}
				if !strings.Contains(out, `podUID="`+tc.wantPodUID+`"`) {
					t.Errorf("log missing podUID=%q, got:\n%s", tc.wantPodUID, out)
				}
			} else {
				if strings.Contains(out, "pod=") || strings.Contains(out, "podUID=") {
					t.Errorf("expected no pod keys for unknown caller, got:\n%s", out)
				}
			}
		})
	}
}

func TestEgressHandler_EvaluateHTTP(t *testing.T) {
	pm, store := newTestEnv(t)

	boundUID := "pod-bound-uid"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       boundUID,
		Namespace: "sandbox",
		Name:      "bound-pod",
		IPs:       []string{"10.244.1.10"},
	})
	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: boundUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Http: &portalsv1.HttpRule{Hostnames: []string{"http.example.com"}},
				},
				{
					Https: &portalsv1.HttpsRule{Hostnames: []string{"https.example.com"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	pm.AddOrUpdatePod(&PodInfo{
		UID:       "pod-unbound-uid",
		Namespace: "sandbox",
		Name:      "unbound-pod",
		IPs:       []string{"10.244.1.20"},
	})

	handler := NewEgressHandler(pm, store, nil, nil)

	tests := []struct {
		name         string
		clientIP     string
		proto        portalsv1.Protocol
		host         string
		wantDecision httpDecision
	}{
		{"unknown caller", "10.244.1.99", portalsv1.ProtocolHTTP, "http.example.com", httpDecisionRefuseUnknown},
		{"unbound pod", "10.244.1.20", portalsv1.ProtocolHTTP, "http.example.com", httpDecisionHold},
		{"allowed http", "10.244.1.10", portalsv1.ProtocolHTTP, "http.example.com", httpDecisionAllow},
		{"allowed https", "10.244.1.10", portalsv1.ProtocolHTTPS, "https.example.com", httpDecisionAllow},
		{"protocol mismatch refused", "10.244.1.10", portalsv1.ProtocolHTTPS, "http.example.com", httpDecisionRefuse},
		{"unpermitted host refused", "10.244.1.10", portalsv1.ProtocolHTTP, "forbidden.example.com", httpDecisionRefuse},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := &net.TCPAddr{IP: net.ParseIP(tc.clientIP), Port: 12345}
			got, _, _ := handler.evaluateHTTP(addr, tc.proto, tc.host)
			if got != tc.wantDecision {
				t.Fatalf("evaluateHTTP() = %v, want %v", got, tc.wantDecision)
			}
		})
	}
}

func TestEgressHandler_EvaluateQuery_Deduplication(t *testing.T) {
	pm, store := newTestEnv(t)

	boundUID := "pod-bound-uid"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       boundUID,
		Namespace: "sandbox",
		Name:      "bound-pod",
		IPs:       []string{"10.244.1.10"},
	})
	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: boundUID,
		Policy: &portalsv1.EgressPolicy{},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	handler := NewEgressHandler(pm, store, nil, nil)
	baseTime := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	var currTime time.Time
	handler.deduper.now = func() time.Time { return currTime }
	handler.deduper.capacity = 2
	handler.deduper.window = 10 * time.Second

	addr := &net.UDPAddr{IP: net.ParseIP("10.244.1.10"), Port: 54321}

	steps := []struct {
		name         string
		host         string
		qtype        dnsmessage.Type
		advance      time.Duration
		wantLog      bool
		wantRepeated string
	}{
		{
			name:    "first logged",
			host:    "forbidden.example.com",
			qtype:   dnsmessage.TypeA,
			advance: 0,
			wantLog: true,
		},
		{
			name:    "repeat suppressed",
			host:    "forbidden.example.com",
			qtype:   dnsmessage.TypeAAAA,
			advance: time.Second,
			wantLog: false,
		},
		{
			name:    "repeat suppressed again",
			host:    "forbidden.example.com",
			qtype:   dnsmessage.TypeA,
			advance: time.Second,
			wantLog: false,
		},
		{
			name:         "logged again after window with suppressed count",
			host:         "forbidden.example.com",
			qtype:        dnsmessage.TypeA,
			advance:      10 * time.Second,
			wantLog:      true,
			wantRepeated: "repeated=2",
		},
		{
			name:    "overflow key 1",
			host:    "host-1.example.com",
			qtype:   dnsmessage.TypeA,
			advance: 0,
			wantLog: true,
		},
		{
			name:    "overflow does not grow without bound",
			host:    "host-2.example.com",
			qtype:   dnsmessage.TypeA,
			advance: 0,
			wantLog: true,
		},
	}

	for _, tc := range steps {
		t.Run(tc.name, func(t *testing.T) {
			currTime = baseTime.Add(tc.advance)
			baseTime = currTime
			var buf bytes.Buffer
			ctx := klog.NewContext(t.Context(), textlogger.NewLogger(textlogger.NewConfig(textlogger.Output(&buf))))
			got := handler.EvaluateQuery(ctx, tc.host, tc.qtype, addr)
			if got != dns.DecisionNXDomain {
				t.Fatalf("EvaluateQuery(%q) = %v, want DecisionNXDomain", tc.host, got)
			}
			out := buf.String()
			if !tc.wantLog {
				if len(out) > 0 {
					t.Fatalf("expected suppressed query to produce no log, got:\n%s", out)
				}
				return
			}
			if !strings.Contains(out, `name="`+tc.host+`"`) {
				t.Fatalf("log missing name %q, got:\n%s", tc.host, out)
			}
			if tc.wantRepeated != "" {
				if !strings.Contains(out, tc.wantRepeated) {
					t.Fatalf("log missing %q, got:\n%s", tc.wantRepeated, out)
				}
			} else if strings.Contains(out, "repeated=") {
				t.Fatalf("unexpected repeated field in log:\n%s", out)
			}
		})
	}

	handler.deduper.mu.Lock()
	mapSize := len(handler.deduper.entries)
	handler.deduper.mu.Unlock()
	if mapSize > handler.deduper.capacity {
		t.Fatalf("deduper entries %d exceeded capacity %d", mapSize, handler.deduper.capacity)
	}
}

func TestEgressHandler_EvaluateQuery_SearchDomainExpansion(t *testing.T) {
	pm, store := newTestEnv(t)

	boundUID := "pod-bound-uid"
	pm.AddOrUpdatePod(&PodInfo{
		UID:       boundUID,
		Namespace: "sandbox",
		Name:      "bound-pod",
		IPs:       []string{"10.244.1.10"},
	})
	_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: boundUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{
				{
					Https: &portalsv1.HttpsRule{
						Hostnames: []string{"api.github.com", "backend"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	handler := NewEgressHandler(pm, store, nil, nil)
	handler.searchDomains = []string{"portal-system.svc.cluster.local", "svc.cluster.local", "cluster.local"}
	handler.podSearchRest = "svc.cluster.local"
	handler.clusterDomain = "cluster.local"

	addr := &net.UDPAddr{IP: net.ParseIP("10.244.1.10"), Port: 54321}

	tests := []struct {
		name         string
		host         string
		verbosity    int
		wantDecision dns.QueryDecision
		wantLog      bool
	}{
		{"search expansion suppressed at V(0)", "api.github.com.sandbox.svc.cluster.local", 0, dns.DecisionNXDomain, false},
		{"svc search expansion suppressed at V(0)", "api.github.com.svc.cluster.local", 0, dns.DecisionNXDomain, false},
		{"cluster search expansion suppressed at V(0)", "api.github.com.cluster.local", 0, dns.DecisionNXDomain, false},
		{"search expansion logged at V(1)", "api.github.com.sandbox.svc.cluster.local", 1, dns.DecisionNXDomain, true},
		{"unpermitted name expansion logged at V(0)", "evil.com.sandbox.svc.cluster.local", 0, dns.DecisionNXDomain, true},
		{"allowed short name in different namespace FQDN logged at V(0)", "backend.other-ns.svc.cluster.local", 0, dns.DecisionNXDomain, true},
		{"allowed query answered", "api.github.com", 0, dns.DecisionAllow, false},
		{"allowed query logged at V(1)", "api.github.com", 1, dns.DecisionAllow, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			opts := []textlogger.ConfigOption{textlogger.Output(&buf)}
			if tc.verbosity > 0 {
				opts = append(opts, textlogger.Verbosity(tc.verbosity))
			}
			ctx := klog.NewContext(t.Context(), textlogger.NewLogger(textlogger.NewConfig(opts...)))
			got := handler.EvaluateQuery(ctx, tc.host, dnsmessage.TypeA, addr)
			if got != tc.wantDecision {
				t.Fatalf("EvaluateQuery(%q) = %v, want %v", tc.host, got, tc.wantDecision)
			}
			out := buf.String()
			if tc.wantLog && !strings.Contains(out, `name="`+tc.host+`"`) {
				t.Errorf("expected log for %q, got:\n%s", tc.host, out)
			}
			if !tc.wantLog && len(out) > 0 {
				t.Errorf("expected no log for %q, got:\n%s", tc.host, out)
			}
		})
	}
}

func TestEgressHandler_BackendURLForwarding(t *testing.T) {
	t.Run("http rule forwards to http backend and applies header effects", func(t *testing.T) {
		var receivedPath, receivedQuery, receivedHost, receivedAuth, receivedEmail string
		var receivedProject []string
		var backendCalls atomic.Int32
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			backendCalls.Add(1)
			receivedPath = r.URL.Path
			receivedQuery = r.URL.RawQuery
			receivedHost = r.Host
			receivedAuth = r.Header.Get("Authorization")
			receivedProject = r.Header.Values("X-Project-Id")
			receivedEmail = r.Header.Get("X-Service-Account")
			w.Header().Set("X-Cache", "HIT")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("from-http-backend"))
		}))
		defer backend.Close()

		var dialedAddrs []string
		transport := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialedAddrs = append(dialedAddrs, addr)
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		}

		pm, store := newTestEnv(t)
		podIP := "10.244.9.1"
		podUID := "pod-backend-http"
		pm.AddOrUpdatePod(&PodInfo{UID: podUID, Namespace: "default", Name: "pod-http", IPs: []string{podIP}})

		_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
			PodUid: podUID,
			Policy: &portalsv1.EgressPolicy{
				Rules: []*portalsv1.EgressRule{
					{
						Http: &portalsv1.HttpRule{
							Hostnames: []string{"deb.debian.org"},
							Ports:     &portalsv1.Ports{Numbers: []int32{80}},
							Effects: &portalsv1.HttpRuleEffects{
								BackendUrl: backend.URL,
								ReplaceHeaders: []*portalsv1.CredentialHeader{
									{
										Header:        "Authorization",
										Prefix:        "Bearer ",
										CredentialUri: "secret://mirror-token",
									},
								},
								SetHeaders: []*portalsv1.StaticHeader{
									{Header: "X-Project-Id", Value: "sandbox-proj"},
									{Header: "X-Service-Account", Value: "sa@sandbox-proj.iam.gserviceaccount.com"},
								},
							},
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("Bind failed: %v", err)
		}
		if _, err := store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{
			PodUid:  podUID,
			Secrets: map[string]*portalsv1.Secret{"mirror-token": {Value: []byte("real-mirror-secret")}},
		}); err != nil {
			t.Fatalf("InjectSecrets failed: %v", err)
		}

		handler := NewEgressHandler(pm, store, transport, nil)
		req := httptest.NewRequest("GET", "http://deb.debian.org/debian/dists/stable/Release?arch=amd64", nil)
		req.RemoteAddr = podIP + ":41000"
		req.Header.Set("Authorization", "placeholder")
		req.Header.Add("X-Project-Id", "spoofed")
		req.Header.Set("Connection", "X-Project-Id")

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		resp := w.Result()
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected status 200, got %d", resp.StatusCode)
		}
		if backendCalls.Load() != 1 {
			t.Fatalf("expected 1 backend call, got %d", backendCalls.Load())
		}
		if receivedPath != "/debian/dists/stable/Release" {
			t.Errorf("path = %q, want %q", receivedPath, "/debian/dists/stable/Release")
		}
		if receivedQuery != "arch=amd64" {
			t.Errorf("query = %q, want %q", receivedQuery, "arch=amd64")
		}
		if receivedHost != "deb.debian.org" {
			t.Errorf("Host = %q, want %q", receivedHost, "deb.debian.org")
		}
		if receivedAuth != "Bearer real-mirror-secret" {
			t.Errorf("Authorization = %q, want %q", receivedAuth, "Bearer real-mirror-secret")
		}
		if len(receivedProject) != 1 || receivedProject[0] != "sandbox-proj" {
			t.Errorf("X-Project-Id = %v, want [sandbox-proj]", receivedProject)
		}
		if receivedEmail != "sa@sandbox-proj.iam.gserviceaccount.com" {
			t.Errorf("X-Service-Account = %q, want sa@sandbox-proj.iam.gserviceaccount.com", receivedEmail)
		}
		if resp.Header.Get("X-Cache") != "HIT" {
			t.Errorf("X-Cache = %q, want HIT", resp.Header.Get("X-Cache"))
		}
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "from-http-backend" {
			t.Errorf("body = %q, want %q", string(body), "from-http-backend")
		}
		if len(dialedAddrs) != 1 || dialedAddrs[0] != backend.Listener.Addr().String() {
			t.Errorf("dialed = %v, want [%s]", dialedAddrs, backend.Listener.Addr().String())
		}
	})

	t.Run("https rule forwards transparently to http backend", func(t *testing.T) {
		var receivedPath, receivedQuery, receivedHost, receivedAuth string
		var receivedTLS bool
		var backendCalls atomic.Int32
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			backendCalls.Add(1)
			receivedPath = r.URL.Path
			receivedQuery = r.URL.RawQuery
			receivedHost = r.Host
			receivedAuth = r.Header.Get("Authorization")
			receivedTLS = r.TLS != nil
			w.Header().Set("X-Backend", "goproxy-cache")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Version":"v0.9.1"}`))
		}))
		defer backend.Close()

		caCertPath, caKeyPath := createTestCA(t)
		signer, err := proxy.NewCertSigner(caCertPath, caKeyPath)
		if err != nil {
			t.Fatalf("NewCertSigner failed: %v", err)
		}
		caCertPEM, err := os.ReadFile(caCertPath)
		if err != nil {
			t.Fatalf("read CA cert failed: %v", err)
		}
		caPool := x509.NewCertPool()
		caPool.AppendCertsFromPEM(caCertPEM)

		pm, store := newTestEnv(t)
		podIP := "127.0.0.1"
		podUID := "pod-https-to-http"
		pm.AddOrUpdatePod(&PodInfo{UID: podUID, Namespace: "default", Name: "pod-go", IPs: []string{podIP}})

		_, err = store.Bind(t.Context(), &portalsv1.PodPolicy{
			PodUid: podUID,
			Policy: &portalsv1.EgressPolicy{
				Rules: []*portalsv1.EgressRule{
					{
						Https: &portalsv1.HttpsRule{
							Hostnames: []string{"proxy.golang.org"},
							Ports:     &portalsv1.Ports{Numbers: []int32{443}},
							Effects: &portalsv1.HttpRuleEffects{
								BackendUrl: backend.URL,
								ReplaceHeaders: []*portalsv1.CredentialHeader{
									{
										Header:        "Authorization",
										Prefix:        "Bearer ",
										CredentialUri: "secret://goproxy-token",
									},
								},
							},
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("Bind failed: %v", err)
		}
		if _, err := store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{
			PodUid:  podUID,
			Secrets: map[string]*portalsv1.Secret{"goproxy-token": {Value: []byte("cache-auth-secret")}},
		}); err != nil {
			t.Fatalf("InjectSecrets failed: %v", err)
		}

		handler := NewEgressHandler(pm, store, nil, signer)

		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen failed: %v", err)
		}
		defer listener.Close()

		tlsListener := tls.NewListener(listener, &tls.Config{
			GetCertificate: handler.GetCertificate,
		})
		srv := &http.Server{Handler: handler}
		go func() {
			_ = srv.Serve(tlsListener)
		}()
		defer srv.Close()

		client := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
				},
				TLSClientConfig: &tls.Config{
					RootCAs: caPool,
				},
			},
		}

		req, err := http.NewRequestWithContext(t.Context(), "GET", "https://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.info?go-get=1", nil)
		if err != nil {
			t.Fatalf("NewRequest failed: %v", err)
		}
		req.Header.Set("Authorization", "placeholder-token")

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("HTTPS request through proxy failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected status 200, got %d", resp.StatusCode)
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Fatal("expected transparent TLS connection to client")
		}
		if resp.TLS.PeerCertificates[0].Subject.CommonName != "proxy.golang.org" {
			t.Errorf("peer cert CN = %q, want proxy.golang.org", resp.TLS.PeerCertificates[0].Subject.CommonName)
		}
		if backendCalls.Load() != 1 {
			t.Fatalf("expected 1 backend call, got %d", backendCalls.Load())
		}
		if receivedTLS {
			t.Error("expected backend to receive plain HTTP, got TLS")
		}
		if receivedPath != "/github.com/pkg/errors/@v/v0.9.1.info" {
			t.Errorf("path = %q, want %q", receivedPath, "/github.com/pkg/errors/@v/v0.9.1.info")
		}
		if receivedQuery != "go-get=1" {
			t.Errorf("query = %q, want %q", receivedQuery, "go-get=1")
		}
		if receivedHost != "proxy.golang.org" {
			t.Errorf("Host = %q, want %q", receivedHost, "proxy.golang.org")
		}
		if receivedAuth != "Bearer cache-auth-secret" {
			t.Errorf("Authorization = %q, want %q", receivedAuth, "Bearer cache-auth-secret")
		}
		if resp.Header.Get("X-Backend") != "goproxy-cache" {
			t.Errorf("X-Backend = %q, want goproxy-cache", resp.Header.Get("X-Backend"))
		}
		body, _ := io.ReadAll(resp.Body)
		if string(body) != `{"Version":"v0.9.1"}` {
			t.Errorf("body = %q, want %q", string(body), `{"Version":"v0.9.1"}`)
		}
	})

	t.Run("http rule forwards to https backend", func(t *testing.T) {
		var receivedTLS bool
		backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			receivedTLS = r.TLS != nil
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("from-https-backend"))
		}))
		defer backend.Close()

		pm, store := newTestEnv(t)
		podIP := "10.244.9.2"
		podUID := "pod-http-to-https"
		pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})

		_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
			PodUid: podUID,
			Policy: &portalsv1.EgressPolicy{
				Rules: []*portalsv1.EgressRule{
					{
						Http: &portalsv1.HttpRule{
							Hostnames: []string{"registry.example.com"},
							Ports:     &portalsv1.Ports{Numbers: []int32{80}},
							Effects: &portalsv1.HttpRuleEffects{
								BackendUrl: backend.URL,
							},
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("Bind failed: %v", err)
		}

		handler := NewEgressHandler(pm, store, backend.Client().Transport, nil)
		req := httptest.NewRequest("GET", "http://registry.example.com/pkg.tgz", nil)
		req.RemoteAddr = podIP + ":42000"

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		resp := w.Result()
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected status 200, got %d", resp.StatusCode)
		}
		if !receivedTLS {
			t.Error("expected backend to receive HTTPS")
		}
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "from-https-backend" {
			t.Errorf("body = %q, want %q", string(body), "from-https-backend")
		}
	})

	t.Run("deciding rule backend takes precedence over wildcard rule", func(t *testing.T) {
		var wildcardCalls, exactCalls atomic.Int32
		wildcardBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wildcardCalls.Add(1)
			_, _ = w.Write([]byte("wildcard"))
		}))
		defer wildcardBackend.Close()

		exactBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			exactCalls.Add(1)
			_, _ = w.Write([]byte("exact"))
		}))
		defer exactBackend.Close()

		pm, store := newTestEnv(t)
		podIP := "10.244.9.3"
		podUID := "pod-precedence"
		pm.AddOrUpdatePod(&PodInfo{UID: podUID, IPs: []string{podIP}})

		_, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
			PodUid: podUID,
			Policy: &portalsv1.EgressPolicy{
				Rules: []*portalsv1.EgressRule{
					{
						Https: &portalsv1.HttpsRule{
							Hostnames: []string{"*.golang.org"},
							Effects:   &portalsv1.HttpRuleEffects{BackendUrl: wildcardBackend.URL},
						},
					},
					{
						Https: &portalsv1.HttpsRule{
							Hostnames: []string{"proxy.golang.org"},
							Effects:   &portalsv1.HttpRuleEffects{BackendUrl: exactBackend.URL},
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("Bind failed: %v", err)
		}

		handler := NewEgressHandler(pm, store, nil, nil)

		req1 := httptest.NewRequest("GET", "https://proxy.golang.org/a", nil)
		req1.RemoteAddr = podIP + ":43001"
		w1 := httptest.NewRecorder()
		handler.ServeHTTP(w1, req1)
		if w1.Result().StatusCode != http.StatusOK || w1.Body.String() != "exact" {
			t.Fatalf("proxy.golang.org got status=%d body=%q, want 200/exact", w1.Result().StatusCode, w1.Body.String())
		}

		req2 := httptest.NewRequest("GET", "https://sum.golang.org/b", nil)
		req2.RemoteAddr = podIP + ":43002"
		w2 := httptest.NewRecorder()
		handler.ServeHTTP(w2, req2)
		if w2.Result().StatusCode != http.StatusOK || w2.Body.String() != "wildcard" {
			t.Fatalf("sum.golang.org got status=%d body=%q, want 200/wildcard", w2.Result().StatusCode, w2.Body.String())
		}

		if exactCalls.Load() != 1 || wildcardCalls.Load() != 1 {
			t.Errorf("calls exact=%d wildcard=%d, want 1 and 1", exactCalls.Load(), wildcardCalls.Load())
		}
	})

	t.Run("169.254.169.254 routes to backend_url when matched and denies otherwise", func(t *testing.T) {
		var receivedHost, receivedPath, receivedFlavor string
		var backendCalls atomic.Int32
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			backendCalls.Add(1)
			receivedHost, receivedPath, receivedFlavor = r.Host, r.URL.Path, r.Header.Get("Metadata-Flavor")
			_, _ = w.Write([]byte(`{"access_token":"synthetic"}`))
		}))
		defer backend.Close()

		pm, store := newTestEnv(t)
		allowedIP, deniedIP := "10.244.9.10", "10.244.9.11"
		pm.AddOrUpdatePod(&PodInfo{UID: "pod-imds-allow", IPs: []string{allowedIP}})
		pm.AddOrUpdatePod(&PodInfo{UID: "pod-imds-wildcard", IPs: []string{deniedIP}})

		bind := func(uid string, rule *portalsv1.EgressRule) {
			t.Helper()
			if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
				PodUid: uid,
				Policy: &portalsv1.EgressPolicy{
					Rules: []*portalsv1.EgressRule{rule},
				},
			}); err != nil {
				t.Fatalf("Bind %s failed: %v", uid, err)
			}
		}
		bind("pod-imds-allow", &portalsv1.EgressRule{
			Http: &portalsv1.HttpRule{
				Hostnames: []string{"169.254.169.254"},
				Effects:   &portalsv1.HttpRuleEffects{BackendUrl: backend.URL},
			},
		})
		bind("pod-imds-wildcard", &portalsv1.EgressRule{
			Http: &portalsv1.HttpRule{
				Hostnames: []string{"*"},
				Ports:     &portalsv1.Ports{All: &portalsv1.AllPorts{}},
			},
		})

		handler := NewEgressHandler(pm, store, nil, nil)

		req := httptest.NewRequest("GET", "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token", nil)
		req.RemoteAddr = allowedIP + ":44001"
		req.Header.Set("Metadata-Flavor", "Google")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Result().StatusCode != http.StatusOK || w.Body.String() != `{"access_token":"synthetic"}` {
			t.Fatalf("allowed IMDS request got status=%d body=%q", w.Result().StatusCode, w.Body.String())
		}
		if receivedHost != "169.254.169.254" || receivedPath != "/computeMetadata/v1/instance/service-accounts/default/token" || receivedFlavor != "Google" {
			t.Errorf("backend received host=%q path=%q flavor=%q", receivedHost, receivedPath, receivedFlavor)
		}

		deniedReq := httptest.NewRequest("GET", "http://169.254.169.254/computeMetadata/v1/", nil)
		deniedReq.RemoteAddr = deniedIP + ":44002"
		wDenied := httptest.NewRecorder()
		handler.ServeHTTP(wDenied, deniedReq)
		if wDenied.Result().StatusCode != http.StatusForbidden {
			t.Fatalf("wildcard pod IMDS request got status=%d, want 403", wDenied.Result().StatusCode)
		}
		if backendCalls.Load() != 1 {
			t.Errorf("backend calls = %d, want 1", backendCalls.Load())
		}
	})
}

func TestEgressHandler_HTTPSUpgradeWithReplaceHeaders(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer real-gcp-token" {
			http.Error(w, fmt.Sprintf("unexpected Authorization %q", got), http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v1/pods" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("pods-ok"))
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
		_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\nX-Stream-Proto: %s\r\n\r\n", upgrade, r.Header.Get("X-Stream-Protocol-Version"))
		_ = brw.Flush()
		for range 2 {
			line, err := brw.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = brw.WriteString("echo:" + line)
			_ = brw.Flush()
		}
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	caCertPath, caKeyPath := createTestCA(t)
	signer, err := proxy.NewCertSigner(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("NewCertSigner failed: %v", err)
	}
	caCertPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		t.Fatalf("read CA cert failed: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCertPEM)

	pm, store := newTestEnv(t)
	podUID := "pod-upgrade"
	pm.AddOrUpdatePod(&PodInfo{UID: podUID, Namespace: "default", Name: "kubectl", IPs: []string{"127.0.0.1"}})
	if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{
		PodUid: podUID,
		Policy: &portalsv1.EgressPolicy{
			Rules: []*portalsv1.EgressRule{{
				Https: &portalsv1.HttpsRule{
					Hostnames: []string{"*.us-central1.gke.goog"},
					Ports:     &portalsv1.Ports{Numbers: []int32{443}},
					Effects: &portalsv1.HttpRuleEffects{
						ReplaceHeaders: []*portalsv1.CredentialHeader{{
							Header:        "Authorization",
							Prefix:        "Bearer ",
							CredentialUri: "secret://gcp-token",
						}},
					},
				},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind failed: %v", err)
	}
	if _, err := store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{
		PodUid:  podUID,
		Secrets: map[string]*portalsv1.Secret{"gcp-token": {Value: []byte("real-gcp-token")}},
	}); err != nil {
		t.Fatalf("InjectSecrets failed: %v", err)
	}

	upstreamTransport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}
	handler := NewEgressHandler(pm, store, upstreamTransport, signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: handler}
	go func() {
		_ = srv.Serve(tls.NewListener(ln, &tls.Config{GetCertificate: handler.GetCertificate}))
	}()
	defer srv.Close()

	const targetHost = "gke-test.us-central1.gke.goog"
	t.Run("non-upgrade HTTPS request succeeds", func(t *testing.T) {
		client := &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			},
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+targetHost+"/api/v1/pods", nil)
		if err != nil {
			t.Fatalf("NewRequest failed: %v", err)
		}
		req.Header.Set("Authorization", "Bearer placeholder")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("HTTPS GET failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "pods-ok" {
			t.Fatalf("got status=%d body=%q, want 200/pods-ok", resp.StatusCode, string(body))
		}
	})

	for _, tc := range []struct {
		name, method, upgrade, streamProto string
	}{
		{name: "SPDY/3.1", method: http.MethodPost, upgrade: "SPDY/3.1", streamProto: "portforward.k8s.io"},
		{name: "websocket", method: http.MethodGet, upgrade: "websocket", streamProto: "v5.channel.k8s.io"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: caPool, ServerName: targetHost})
			if err != nil {
				t.Fatalf("tls.Dial failed: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			rawReq := fmt.Sprintf("%s /api/v1/namespaces/default/pods/app/exec HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer placeholder\r\nConnection: Upgrade\r\nUpgrade: %s\r\nX-Stream-Protocol-Version: %s\r\n\r\n",
				tc.method, targetHost, tc.upgrade, tc.streamProto)
			if _, err := io.WriteString(conn, rawReq); err != nil {
				t.Fatalf("write upgrade request failed: %v", err)
			}
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, &http.Request{Method: tc.method})
			if err != nil {
				t.Fatalf("ReadResponse failed: %v", err)
			}
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("status = %d, want 101", resp.StatusCode)
			}
			if !strings.EqualFold(resp.Header.Get("Upgrade"), tc.upgrade) || resp.Header.Get("X-Stream-Proto") != tc.streamProto {
				t.Fatalf("unexpected upgrade response headers: %v", resp.Header)
			}
			for _, msg := range []string{"frame-one\n", "frame-two\n"} {
				if _, err := io.WriteString(conn, msg); err != nil {
					t.Fatalf("write frame failed: %v", err)
				}
				got, err := br.ReadString('\n')
				if err != nil {
					t.Fatalf("read frame failed: %v", err)
				}
				if got != "echo:"+msg {
					t.Fatalf("got frame %q, want %q", got, "echo:"+msg)
				}
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEgressHandler_NamespaceDefaultAndMerge(t *testing.T) {
	var hitHost, hitAuth string
	signer, err := proxy.NewCertSigner(createTestCA(t))
	if err != nil {
		t.Fatal(err)
	}
	pm, store := newTestEnv(t)
	pm.AddOrUpdatePod(&PodInfo{UID: "pod-u", Namespace: "team-a", Name: "u", IPs: []string{"10.244.0.10"}})
	pm.AddOrUpdatePod(&PodInfo{UID: "pod-b", Namespace: "team-a", Name: "b", IPs: []string{"10.244.0.11"}})
	pm.AddOrUpdatePod(&PodInfo{UID: "pod-o", Namespace: "other", Name: "o", IPs: []string{"10.244.0.12"}})
	if err := store.SetNamespaceDefault("team-a", &portalsv1.EgressPolicy{Rules: []*portalsv1.EgressRule{
		{Http: &portalsv1.HttpRule{Hostnames: []string{"cache.example.com"}, Effects: &portalsv1.HttpRuleEffects{BackendUrl: "http://ns:80"}}},
		{Https: &portalsv1.HttpsRule{Hostnames: []string{"pkg.example.com"}, Effects: &portalsv1.HttpRuleEffects{BackendUrl: "http://ns:80"}}},
	}}); err != nil {
		t.Fatal(err)
	}
	h := NewEgressHandler(pm, store, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hitHost, hitAuth = r.URL.Host, r.Header.Get("Authorization")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
	}), signer)
	doReq := func(addr net.Addr, target string) int {
		w, req := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = addr.String()
		req.Header.Set("Authorization", "placeholder")
		if strings.HasPrefix(target, "https://") {
			req.TLS = &tls.ConnectionState{}
		}
		h.ServeHTTP(w, req)
		return w.Code
	}
	uAddr, bAddr, oAddr := &net.TCPAddr{IP: net.ParseIP("10.244.0.10"), Port: 1}, &net.TCPAddr{IP: net.ParseIP("10.244.0.11"), Port: 1}, &net.TCPAddr{IP: net.ParseIP("10.244.0.12"), Port: 1}
	sni := func(name string) error {
		_, err := h.GetCertificate(&tls.ClientHelloInfo{ServerName: name, Conn: &mockConn{remoteAddr: uAddr}})
		return err
	}
	if doReq(uAddr, "http://cache.example.com/") != 200 || hitHost != "ns:80" || hitAuth != "placeholder" ||
		doReq(uAddr, "https://pkg.example.com/") != 200 || hitHost != "ns:80" ||
		doReq(uAddr, "http://blocked.example.com/") != 403 || sni("pkg.example.com") != nil || sni("blocked.example.com") == nil ||
		h.EvaluateQuery(t.Context(), "pkg.example.com", dnsmessage.TypeA, uAddr) != dns.DecisionAllow ||
		h.EvaluateQuery(t.Context(), "blocked.example.com", dnsmessage.TypeA, uAddr) != dns.DecisionNXDomain ||
		h.EvaluateQuery(t.Context(), "pkg.example.com", dnsmessage.TypeA, oAddr) != dns.DecisionDrop {
		t.Fatalf("unexpected unbound namespace-default enforcement (host=%q auth=%q)", hitHost, hitAuth)
	}
	podRule := &portalsv1.HttpRule{Hostnames: []string{"cache.example.com"}, Effects: &portalsv1.HttpRuleEffects{
		BackendUrl: "http://pod:80", ReplaceHeaders: []*portalsv1.CredentialHeader{{Header: "Authorization", Prefix: "Bearer ", CredentialUri: "secret://tok"}},
	}}
	if _, err := store.Bind(t.Context(), &portalsv1.PodPolicy{PodUid: "pod-b", Policy: &portalsv1.EgressPolicy{Rules: []*portalsv1.EgressRule{{Http: podRule}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InjectSecrets(t.Context(), &portalsv1.PodSecrets{PodUid: "pod-b", Secrets: map[string]*portalsv1.Secret{"tok": {Value: []byte("pod-secret")}}}); err != nil {
		t.Fatal(err)
	}
	if code := doReq(bAddr, "http://cache.example.com/"); code != 200 || hitHost != "pod:80" || hitAuth != "Bearer pod-secret" ||
		h.EvaluateQuery(t.Context(), "pkg.example.com", dnsmessage.TypeA, bAddr) != dns.DecisionAllow {
		t.Fatalf("merged tie/DNS failed: code=%d host=%q auth=%q", code, hitHost, hitAuth)
	}
}
