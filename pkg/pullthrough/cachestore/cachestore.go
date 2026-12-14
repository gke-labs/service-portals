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

// Package cachestore builds a pullthrough.Store pairing a required local
// diskcache L1 with an optional remote L2 backend (currently gs://). It lives
// in a subpackage under pkg/pullthrough so it can import remote backend
// packages such as pkg/pullthrough/gcs explicitly without an import cycle.
package cachestore

import (
	"context"
	"flag"
	"fmt"
	"net/url"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"github.com/gke-labs/service-portals/pkg/pullthrough"
	"github.com/gke-labs/service-portals/pkg/pullthrough/gcs"
)

// Config configures a pull-through cache store backed by local diskcache (L1)
// and an optional remote L2 cache URL.
type Config struct {
	// Disk configures the required local L1 disk cache.
	Disk diskcache.Config
	// RemoteURL optionally configures an L2 remote cache backend (e.g. gs://bucket/prefix).
	// When empty, only the local L1 disk cache is used.
	RemoteURL string
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	c.Disk.InitDefaults()
}

// AddFlags registers --cache-dir, --max-cache-bytes, and --remote-cache-url on fs.
func (c *Config) AddFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.Disk.Dir, "cache-dir", c.Disk.Dir, "On-disk cache directory")
	fs.Int64Var(&c.Disk.MaxBytes, "max-cache-bytes", c.Disk.MaxBytes, "Maximum on-disk cache size in bytes (0 disables eviction)")
	fs.StringVar(&c.RemoteURL, "remote-cache-url", c.RemoteURL, "Optional remote L2 cache URL (e.g. gs://bucket/prefix)")
}

// New builds a pullthrough.Store pairing local diskcache (L1) with an optional
// remote L2 backend when cfg.RemoteURL is non-empty.
func New(ctx context.Context, cfg Config) (pullthrough.Store, error) {
	l1, err := diskcache.New(cfg.Disk)
	if err != nil {
		return nil, fmt.Errorf("initializing disk cache: %w", err)
	}
	if cfg.RemoteURL == "" {
		return pullthrough.DiskStore(l1), nil
	}
	u, err := url.Parse(cfg.RemoteURL)
	if err != nil {
		return nil, fmt.Errorf("invalid remote cache URL %q: %w", cfg.RemoteURL, err)
	}
	var l2 pullthrough.RemoteStore
	switch u.Scheme {
	case "gs":
		var gcsCfg gcs.Config
		gcsCfg.InitDefaults()
		gcsCfg.URL = cfg.RemoteURL
		l2, err = gcs.New(ctx, gcsCfg)
	case "":
		return nil, fmt.Errorf("invalid remote cache URL %q: missing scheme (supported: gs)", cfg.RemoteURL)
	default:
		return nil, fmt.Errorf("unsupported remote cache URL scheme %q (supported: gs)", u.Scheme)
	}
	if err != nil {
		return nil, fmt.Errorf("initializing remote cache: %w", err)
	}
	return pullthrough.NewTieredStore(l1, l2)
}
