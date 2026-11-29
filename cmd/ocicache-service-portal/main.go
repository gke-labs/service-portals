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

	"github.com/gke-labs/service-portals/pkg/ocicache"
)

func parseConfig(args []string, getenv func(string) string) (string, ocicache.Config, error) {
	var cfg ocicache.Config
	cfg.InitDefaults()
	cfg.CacheDir = filepath.Join(os.TempDir(), "ocicache")

	listenAddr := ":8080"
	if v := getenv("LISTEN_ADDR"); v != "" {
		listenAddr = v
	}
	if v := getenv("CACHE_DIR"); v != "" {
		cfg.CacheDir = v
	}
	if v := getenv("MAX_CACHE_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return "", cfg, fmt.Errorf("invalid MAX_CACHE_BYTES %q: %w", v, err)
		}
		cfg.MaxCacheBytes = n
	}
	if v := getenv("TAG_TTL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return "", cfg, fmt.Errorf("invalid TAG_TTL %q: %w", v, err)
		}
		cfg.TagTTL = d
	}
	allowedCSV := strings.Join(cfg.AllowedRegistries, ",")
	if v := getenv("ALLOWED_REGISTRIES"); v != "" {
		allowedCSV = v
	}

	fs := flag.NewFlagSet("ocicache-service-portal", flag.ContinueOnError)
	fs.StringVar(&listenAddr, "listen-addr", listenAddr, "Address to listen on (env: LISTEN_ADDR)")
	fs.StringVar(&cfg.CacheDir, "cache-dir", cfg.CacheDir, "Directory for on-disk OCI cache (env: CACHE_DIR)")
	fs.Int64Var(&cfg.MaxCacheBytes, "max-cache-bytes", cfg.MaxCacheBytes, "Maximum on-disk cache size in bytes; 0 disables the cap (env: MAX_CACHE_BYTES)")
	fs.DurationVar(&cfg.TagTTL, "tag-ttl", cfg.TagTTL, "Cache TTL for mutable tag manifests (env: TAG_TTL)")
	fs.StringVar(&allowedCSV, "allowed-registries", allowedCSV, "Comma-separated list of allowed upstream OCI registry hostnames/wildcards (env: ALLOWED_REGISTRIES)")
	if err := fs.Parse(args); err != nil {
		return "", cfg, err
	}

	cfg.AllowedRegistries = splitCSV(allowedCSV)
	return listenAddr, cfg, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func main() {
	listenAddr, cfg, err := parseConfig(os.Args[1:], os.Getenv)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		log.Fatalf("invalid configuration: %v", err)
	}

	h, err := ocicache.NewHandler(cfg)
	if err != nil {
		log.Fatalf("creating ocicache handler: %v", err)
	}

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           h,
		ReadHeaderTimeout: 30 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown error: %v", err)
		}
	}()

	log.Printf("ocicache-service-portal listening on %s (cache: %s, max-bytes: %d, tag-ttl: %s, registries: %s)",
		listenAddr, cfg.CacheDir, cfg.MaxCacheBytes, cfg.TagTTL, strings.Join(cfg.AllowedRegistries, ","))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
