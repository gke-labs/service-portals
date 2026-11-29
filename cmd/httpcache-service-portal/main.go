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
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gke-labs/service-portals/pkg/httpcache"
)

func main() {
	listenAddr, cfg, err := parseFlags(os.Args[1:], os.Getenv)
	if err != nil {
		log.Fatal(err)
	}

	handler, err := httpcache.NewHandler(cfg)
	if err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           withHealthz(handler),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("httpcache-service-portal shutdown error: %v", err)
		}
	}()

	log.Printf("httpcache-service-portal listening on %s (cache: %s, allowed hosts: %d)", listenAddr, cfg.CacheDir, len(cfg.AllowedHosts))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func withHealthz(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				if _, err := fmt.Fprintln(w, "ok"); err != nil {
					log.Printf("httpcache-service-portal: writing healthz response: %v", err)
				}
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

func parseFlags(args []string, getenv func(string) string) (string, httpcache.Config, error) {
	var cfg httpcache.Config
	cfg.InitDefaults()
	cfg.CacheDir = filepath.Join(os.TempDir(), "httpcache-service-portal")

	listenDefault := envString(getenv, "LISTEN_ADDR", ":8080")
	cacheDirDefault := envString(getenv, "CACHE_DIR", cfg.CacheDir)
	defaultSchemeDefault := envString(getenv, "DEFAULT_SCHEME", cfg.DefaultScheme)
	allowedHostsDefault := envString(getenv, "ALLOWED_HOSTS", "")

	maxCacheDefault, err := envInt64(getenv, "MAX_CACHE_BYTES", cfg.MaxCacheBytes)
	if err != nil {
		return "", httpcache.Config{}, err
	}
	maxObjectDefault, err := envInt64(getenv, "MAX_OBJECT_BYTES", cfg.MaxObjectBytes)
	if err != nil {
		return "", httpcache.Config{}, err
	}
	ttlDefault, err := envDuration(getenv, "DEFAULT_TTL", cfg.DefaultTTL)
	if err != nil {
		return "", httpcache.Config{}, err
	}

	fs := flag.NewFlagSet("httpcache-service-portal", flag.ContinueOnError)
	listenAddr := fs.String("listen-addr", listenDefault, "Address to listen on (env: LISTEN_ADDR)")
	fs.StringVar(&cfg.CacheDir, "cache-dir", cacheDirDefault, "On-disk cache directory (env: CACHE_DIR)")
	fs.Int64Var(&cfg.MaxCacheBytes, "max-cache-bytes", maxCacheDefault, "Maximum on-disk cache size in bytes; 0 disables eviction (env: MAX_CACHE_BYTES)")
	fs.Int64Var(&cfg.MaxObjectBytes, "max-object-bytes", maxObjectDefault, "Maximum single cached object size in bytes; 0 disables per-object limit (env: MAX_OBJECT_BYTES)")
	fs.DurationVar(&cfg.DefaultTTL, "default-ttl", ttlDefault, "Default cache TTL for responses without explicit freshness headers (env: DEFAULT_TTL)")
	fs.StringVar(&cfg.DefaultScheme, "default-scheme", defaultSchemeDefault, "Default upstream scheme (http or https) for allowed hosts without a scheme prefix (env: DEFAULT_SCHEME)")
	allowedHostsCSV := fs.String("allowed-hosts", allowedHostsDefault, "Comma-separated list of allowed upstream hosts, e.g. http://deb.debian.org,dl.k8s.io,*.githubusercontent.com (env: ALLOWED_HOSTS)")

	if err := fs.Parse(args); err != nil {
		return "", httpcache.Config{}, err
	}

	cfg.AllowedHosts = splitCSV(*allowedHostsCSV)
	return *listenAddr, cfg, nil
}

func envString(getenv func(string) string, key, fallback string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt64(getenv func(string) string, key string, fallback int64) (int64, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return n, nil
}

func envDuration(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return d, nil
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
