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
	"path/filepath"
	"syscall"
	"time"

	"github.com/gke-labs/service-portals/pkg/goproxy"
	"github.com/gke-labs/service-portals/pkg/pullthrough/cachestore"
)

type options struct {
	listenAddr string
	cacheCfg   cachestore.Config
	proxyCfg   goproxy.Config
}

func parseFlags(args []string, output io.Writer) (options, error) {
	var opts options
	opts.cacheCfg.InitDefaults()
	opts.cacheCfg.Disk.Dir = filepath.Join(os.TempDir(), "goproxy-cache")
	opts.proxyCfg.InitDefaults()

	fs := flag.NewFlagSet("goproxy-cache", flag.ContinueOnError)
	if output != nil {
		fs.SetOutput(output)
	}
	fs.StringVar(&opts.listenAddr, "listen-addr", ":8080", "Address to listen on")
	fs.StringVar(&opts.proxyCfg.UpstreamURL, "upstream-url", opts.proxyCfg.UpstreamURL, "Upstream Go module proxy URL")
	opts.cacheCfg.AddFlags(fs)
	fs.DurationVar(&opts.proxyCfg.MutableTTL, "mutable-ttl", opts.proxyCfg.MutableTTL, "Cache TTL for mutable endpoints (/@v/list, /@latest)")
	return opts, fs.Parse(args)
}

func newHandler(ctx context.Context, opts options) (http.Handler, error) {
	store, err := cachestore.New(ctx, opts.cacheCfg)
	if err != nil {
		return nil, fmt.Errorf("initializing cache store: %w", err)
	}
	cfg := opts.proxyCfg
	cfg.Store = store
	return goproxy.NewHandler(cfg)
}

func run(ctx context.Context, args []string) error {
	opts, err := parseFlags(args, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	handler, err := newHandler(ctx, opts)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              opts.listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	shutdownDone := make(chan error, 1)
	serveDone := make(chan struct{})
	defer close(serveDone)
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			shutdownDone <- srv.Shutdown(shutdownCtx)
		case <-serveDone:
		}
	}()

	log.Printf("goproxy-cache listening on %s -> %s (cache: %s, remote: %q)", opts.listenAddr, opts.proxyCfg.UpstreamURL, opts.cacheCfg.Disk.Dir, opts.cacheCfg.RemoteURL)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	if ctx.Err() != nil {
		if err := <-shutdownDone; err != nil {
			return fmt.Errorf("shutting down server: %w", err)
		}
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil {
		log.Fatal(err)
	}
}
