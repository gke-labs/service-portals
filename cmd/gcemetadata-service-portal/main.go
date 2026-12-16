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
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gke-labs/service-portals/pkg/gcemetadata"
	"k8s.io/klog/v2"
)

type options struct {
	listenAddr string
	cfg        gcemetadata.Config
}

func parseFlags(args []string) (options, error) {
	var opts options
	opts.cfg.InitDefaults()
	scopes := strings.Join(opts.cfg.Scopes, ",")

	fs := flag.NewFlagSet("gcemetadata-service-portal", flag.ContinueOnError)
	klog.InitFlags(fs)
	fs.StringVar(&opts.listenAddr, "listen-addr", ":8080", "Address to listen on")
	fs.StringVar(&opts.cfg.AccessToken, "access-token", opts.cfg.AccessToken, "Placeholder bearer token returned by /token")
	fs.DurationVar(&opts.cfg.TokenTTL, "token-ttl", opts.cfg.TokenTTL, "Token lifetime reported as expires_in")
	fs.StringVar(&opts.cfg.ProjectID, "project-id", "", "Default GCE project ID")
	fs.StringVar(&opts.cfg.NumericProjectID, "numeric-project-id", "", "Default numeric GCE project ID")
	fs.StringVar(&opts.cfg.ProjectIDHeader, "project-id-header", "", "Opt-in request header overriding project ID")
	fs.StringVar(&opts.cfg.NumericProjectIDHeader, "numeric-project-id-header", "", "Opt-in request header overriding numeric project ID")
	fs.StringVar(&opts.cfg.ServiceAccountEmail, "service-account-email", opts.cfg.ServiceAccountEmail, "Default service account email")
	fs.StringVar(&opts.cfg.ServiceAccountEmailHeader, "service-account-email-header", "", "Opt-in request header overriding service account email")
	fs.StringVar(&scopes, "scopes", scopes, "Comma-separated OAuth2 scopes")
	fs.StringVar(&opts.cfg.Zone, "zone", opts.cfg.Zone, "Synthetic instance zone")
	fs.StringVar(&opts.cfg.InstanceID, "instance-id", opts.cfg.InstanceID, "Synthetic instance ID")
	if err := fs.Parse(args); err != nil {
		return opts, err
	}

	opts.cfg.Scopes = nil
	for s := range strings.SplitSeq(scopes, ",") {
		if s = strings.TrimSpace(s); s != "" {
			opts.cfg.Scopes = append(opts.cfg.Scopes, s)
		}
	}
	return opts, nil
}

func newHandler(cfg gcemetadata.Config) (http.Handler, error) {
	metadataHandler, err := gcemetadata.NewHandler(cfg)
	if err != nil {
		return nil, fmt.Errorf("initializing gcemetadata handler: %w", err)
	}

	// Serve /healthz directly without ServeMux path cleaning or Metadata-Flavor checks.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			metadataHandler.ServeHTTP(w, r)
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
				klog.FromContext(r.Context()).Error(err, "writing healthz response")
			}
		}
	}), nil
}

func run(ctx context.Context) error {
	opts, err := parseFlags(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	handler, err := newHandler(opts.cfg)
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
		klog.FromContext(ctx).Info("gcemetadata-service-portal listening", "addr", opts.listenAddr)
		errCh <- srv.ListenAndServe()
	}()

	var serveErr error
	select {
	case serveErr = <-errCh:
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutting down server: %w", err)
		}
		serveErr = <-errCh
	}
	if errors.Is(serveErr, http.ErrServerClosed) {
		return nil
	}
	return serveErr
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx)
	stop()
	klog.Flush()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
