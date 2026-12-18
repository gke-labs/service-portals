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
	"os"
	"os/signal"
	"syscall"

	"github.com/gke-labs/service-portals/pkg/portals"
	klog "k8s.io/klog/v2"
)

func parseFlags(args []string, output io.Writer) (portals.Config, error) {
	fs := flag.NewFlagSet("service-portal-agent", flag.ContinueOnError)
	if output != nil {
		fs.SetOutput(output)
	}
	klog.InitFlags(fs)
	rulesDir := fs.String("rules-dir", "", "Directory containing configuration rules")
	activityDir := fs.String("activity-dir", "", "Directory for persisted per-pod activity logs")
	serveDNSFlag := fs.Bool("serve-dns", false, "Serve bounded DNS for configured rule hosts")
	dnsBindAddr := fs.String("dns-bind-addr", "", "Address to bind DNS server")
	dnsPort := fs.String("dns-port", portals.ResolveDNSPort(""), "Port to bind DNS server")

	if verbosity := os.Getenv("LOG_VERBOSITY"); verbosity != "" {
		if err := fs.Set("v", verbosity); err != nil {
			return portals.Config{}, fmt.Errorf("setting log verbosity from LOG_VERBOSITY=%q: %w", verbosity, err)
		}
	}

	if err := fs.Parse(args); err != nil {
		return portals.Config{}, err
	}

	serveDNS := *serveDNSFlag
	if env := os.Getenv("SERVE_DNS"); env != "" {
		serveDNS = (env == "true" || env == "1")
	}

	config := portals.Config{
		ServeDNS:     serveDNS,
		DNSBindAddr:  *dnsBindAddr,
		ProxyDNSPort: *dnsPort,
	}
	if *rulesDir != "" {
		config.RulesDir = *rulesDir
	}
	if *activityDir != "" {
		config.ActivityDir = *activityDir
	}
	return config, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	config, err := parseFlags(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}

	if err := portals.Run(ctx, config); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}
