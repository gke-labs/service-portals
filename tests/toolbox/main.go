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

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("Usage: toolbox <server|client|probe> [args]")
	}

	mode := os.Args[1]
	switch mode {
	case "server":
		runServer()
	case "client":
		if len(os.Args) < 3 {
			log.Fatal("Usage: toolbox client <url>")
		}
		runClient(os.Args[2])
	case "probe":
		if len(os.Args) < 3 {
			log.Fatal("Usage: toolbox probe <tcp|dns|connect> [args]")
		}
		runProbe(os.Args[2:])
	default:
		log.Fatalf("Unknown mode: %s", mode)
	}
}

func runServer() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	var goproxyListHits atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("Received request: %s %s (Host: %s)", r.Method, r.URL.Path, r.Host)
		if strings.HasSuffix(r.URL.Path, "/info/refs") && r.URL.Query().Get("service") == "git-upload-pack" {
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte("001e# service=git-upload-pack\n00000000")); err != nil {
				log.Printf("Failed to write git advertisement response: %v", err)
			}
			return
		}
		switch r.URL.Path {
		case "/example.com/mod/@v/v1.0.0.info", "/example.com/head/@v/v1.2.3.info":
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write([]byte(`{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}`)); err != nil {
				log.Printf("Failed to write goproxy info response: %v", err)
			}
			return
		case "/example.com/mod/@v/v1.0.0.mod":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if _, err := w.Write([]byte("module example.com/mod\n\ngo 1.21\n")); err != nil {
				log.Printf("Failed to write goproxy mod response: %v", err)
			}
			return
		case "/example.com/mod/@v/v1.0.0.zip":
			w.Header().Set("Content-Type", "application/zip")
			if _, err := w.Write([]byte("fake-goproxy-zip-payload")); err != nil {
				log.Printf("Failed to write goproxy zip response: %v", err)
			}
			return
		case "/example.com/mod/@v/list":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			body := "v1.0.0\n"
			if goproxyListHits.Add(1) > 1 {
				body = "v1.0.0\nv1.1.0\n"
			}
			if _, err := w.Write([]byte(body)); err != nil {
				log.Printf("Failed to write goproxy list response: %v", err)
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")

		headers := make(map[string][]string)
		for k, v := range r.Header {
			headers[k] = v
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			log.Printf("Failed to read body: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		resp := map[string]any{
			"headers": headers,
			"body":    string(body),
			"method":  r.Method,
			"path":    r.URL.Path,
		}

		if err := json.NewEncoder(w).Encode(resp); err != nil {
			log.Printf("Failed to encode response: %v", err)
		}
	})

	tlsCert := os.Getenv("TLS_CERT_FILE")
	tlsKey := os.Getenv("TLS_KEY_FILE")
	if tlsCert != "" && tlsKey != "" {
		tlsPort := os.Getenv("TLS_PORT")
		if tlsPort == "" {
			tlsPort = "8443"
		}
		go func() {
			log.Printf("Starting HTTPS echo server on :%s", tlsPort)
			srv := &http.Server{Addr: ":" + tlsPort, Handler: handler}
			if err := srv.ListenAndServeTLS(tlsCert, tlsKey); err != nil && err != http.ErrServerClosed {
				log.Fatalf("HTTPS server failed: %v", err)
			}
		}()
	}

	log.Printf("Starting echo server on :%s", port)
	srv := &http.Server{Addr: ":" + port, Handler: handler}
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server failed: %v", err)
	}
}

func runClient(targetURL string) {
	log.Printf("Sending request to %s", targetURL)
	resp, err := http.Get(targetURL)
	if err != nil {
		log.Fatalf("Request failed: %v", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("Failed to close response body: %v", err)
		}
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatalf("Failed to read response body: %v", err)
	}

	fmt.Printf("Status: %s\n", resp.Status)
	fmt.Printf("Body: %s\n", string(body))
}

func runProbe(args []string) {
	if len(args) < 2 {
		log.Fatal("Usage: toolbox probe tcp <host:port> [timeout] OR toolbox probe dns <server> <name> [timeout] OR toolbox probe connect <addr> <target> [timeout]")
	}

	probeType := args[0]
	switch probeType {
	case "connect":
		if len(args) < 3 {
			log.Fatal("Usage: toolbox probe connect <addr> <target> [timeout]")
		}
		addr := args[1]
		target := args[2]
		timeout := 3 * time.Second
		if len(args) >= 4 {
			d, err := time.ParseDuration(args[3])
			if err != nil {
				log.Fatalf("invalid duration %q: %v", args[3], err)
			}
			timeout = d
		}

		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			log.Fatalf("tcp dial to %s failed: %v", addr, err)
		}
		defer func() {
			if err := conn.Close(); err != nil {
				log.Printf("failed to close connection to %s: %v", addr, err)
			}
		}()

		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			log.Fatalf("failed to set deadline: %v", err)
		}

		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if _, err := conn.Write([]byte(req)); err != nil {
			log.Fatalf("failed to write CONNECT request: %v", err)
		}

		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		if err != nil {
			log.Fatalf("failed to read response: %v", err)
		}
		defer func() {
			if err := resp.Body.Close(); err != nil {
				log.Printf("failed to close response body: %v", err)
			}
		}()

		fmt.Printf("STATUS %d\n", resp.StatusCode)
		os.Exit(0)

	case "tcp":
		target := args[1]
		timeout := 3 * time.Second
		if len(args) >= 3 {
			d, err := time.ParseDuration(args[2])
			if err != nil {
				log.Fatalf("invalid duration %q: %v", args[2], err)
			}
			timeout = d
		}
		conn, err := net.DialTimeout("tcp", target, timeout)
		if err != nil {
			log.Fatalf("tcp dial to %s failed: %v", target, err)
		}
		if err := conn.Close(); err != nil {
			log.Fatalf("failed to close connection to %s: %v", target, err)
		}
		fmt.Printf("CONNECTED %s\n", target)
		os.Exit(0)

	case "dns":
		if len(args) < 3 {
			log.Fatal("Usage: toolbox probe dns <server> <name> [timeout]")
		}
		server := args[1]
		name := args[2]
		timeout := 3 * time.Second
		if len(args) >= 4 {
			d, err := time.ParseDuration(args[3])
			if err != nil {
				log.Fatalf("invalid duration %q: %v", args[3], err)
			}
			timeout = d
		}

		if server == "cluster" || server == "default" {
			deadline := time.Now().Add(timeout)
			backoff := 50 * time.Millisecond
			maxBackoff := 500 * time.Millisecond
			var lastErr error

			for {
				remaining := time.Until(deadline)
				if remaining <= 0 {
					break
				}
				attemptTimeout := remaining
				if attemptTimeout > 1*time.Second {
					attemptTimeout = 1 * time.Second
				}
				ctx, cancel := context.WithTimeout(context.Background(), attemptTimeout)
				ips, err := net.DefaultResolver.LookupHost(ctx, name)
				cancel()
				if err == nil {
					fmt.Printf("RESOLVED %s: %v\n", name, ips)
					os.Exit(0)
				}
				lastErr = err

				if time.Until(deadline) <= 0 {
					break
				}
				sleepTime := backoff
				if rem := time.Until(deadline); sleepTime > rem {
					sleepTime = rem
				}
				time.Sleep(sleepTime)
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}

			resolv, err := os.ReadFile("/etc/resolv.conf")
			if err != nil {
				log.Printf("failed to read /etc/resolv.conf: %v", err)
			} else {
				fmt.Fprintf(os.Stderr, "/etc/resolv.conf:\n%s\n", string(resolv))
			}
			log.Fatalf("dns lookup of %s failed: %v", name, lastErr)
		}

		serverAddr := server
		if !strings.Contains(serverAddr, ":") {
			serverAddr = serverAddr + ":53"
		}

		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: timeout}
				return d.DialContext(ctx, "udp", serverAddr)
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		ips, err := r.LookupHost(ctx, name)
		if err != nil {
			log.Fatalf("dns lookup of %s via %s failed: %v", name, serverAddr, err)
		}
		fmt.Printf("RESOLVED %s via %s: %v\n", name, serverAddr, ips)
		os.Exit(0)

	default:
		log.Fatalf("Unknown probe type: %s", probeType)
	}
}
