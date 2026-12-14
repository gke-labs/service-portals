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
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/ocicache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
)

type options struct {
	listenAddr   string
	allowedHosts string
	cacheCfg     diskcache.Config
	ociCfg       ocicache.Config
}

func parseFlags(args []string, output io.Writer) (options, error) {
	var opts options
	opts.cacheCfg.InitDefaults()
	opts.cacheCfg.Dir = "/cache"
	opts.ociCfg.InitDefaults()

	fs := flag.NewFlagSet("ocicache-service-portal", flag.ContinueOnError)
	if output != nil {
		fs.SetOutput(output)
	}
	fs.StringVar(&opts.listenAddr, "listen-addr", ":8080", "Address to listen on")
	fs.StringVar(&opts.cacheCfg.Dir, "cache-dir", opts.cacheCfg.Dir, "On-disk cache directory")
	fs.Int64Var(&opts.cacheCfg.MaxBytes, "max-cache-bytes", opts.cacheCfg.MaxBytes, "Maximum on-disk cache size in bytes (0 disables eviction)")
	fs.StringVar(&opts.allowedHosts, "allowed-hosts", "", "Comma-separated allowed upstream OCI registry hostnames (fail-closed if empty)")
	fs.DurationVar(&opts.ociCfg.TagTTL, "tag-ttl", opts.ociCfg.TagTTL, "Cache TTL for mutable tag manifests")
	fs.StringVar(&opts.ociCfg.UpstreamScheme, "upstream-scheme", opts.ociCfg.UpstreamScheme, "Upstream OCI registry URL scheme (http or https)")
	return opts, fs.Parse(args)
}

func newHandler(opts options) (http.Handler, error) {
	var allowEntries []string
	if opts.allowedHosts != "" {
		allowEntries = []string{opts.allowedHosts}
	}
	allowed, err := pullthrough.ParseAllowlist(allowEntries)
	if err != nil {
		return nil, fmt.Errorf("parsing --allowed-hosts: %w", err)
	}

	cache, err := diskcache.New(opts.cacheCfg)
	if err != nil {
		return nil, fmt.Errorf("initializing disk cache: %w", err)
	}

	ociCfg := opts.ociCfg
	ociCfg.AllowedHosts = allowed
	ociCfg.Store = pullthrough.DiskStore(cache)
	ociHandler, err := ocicache.NewHandler(ociCfg)
	if err != nil {
		return nil, fmt.Errorf("initializing ocicache handler: %w", err)
	}
	if len(allowEntries) == 0 {
		log.Printf("ocicache-service-portal: --allowed-hosts is empty; all upstream hosts will be denied")
	}

	// Serve /healthz directly without ServeMux path cleaning or Host allowlist checks.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			ociHandler.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			if _, err := fmt.Fprintln(w, "ok"); err != nil {
				log.Printf("ocicache-service-portal: writing healthz response: %v", err)
			}
		}
	}), nil
}

func run(ctx context.Context, args []string) error {
	opts, err := parseFlags(args, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	handler, err := newHandler(opts)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              opts.listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("ocicache-service-portal listening on %s (cache: %s)", opts.listenAddr, opts.cacheCfg.Dir)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutting down server: %w", err)
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}
