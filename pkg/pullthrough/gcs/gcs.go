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

package gcs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gke-labs/service-portals/pkg/pullthrough"
	"golang.org/x/oauth2/google"
	"k8s.io/klog/v2"
)

const (
	defaultEndpoint   = "https://storage.googleapis.com"
	gcsScope          = "https://www.googleapis.com/auth/devstorage.read_write"
	modTimeHeader     = "X-Goog-Meta-Modtime"
	maxErrorBodyBytes = 4 << 10
)

var (
	_        pullthrough.RemoteStore = (*Store)(nil)
	bucketRe                         = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
)

// Config configures a GCS-backed pullthrough.RemoteStore.
type Config struct {
	// URL is the target GCS location in gs://<bucket> or gs://<bucket>/<prefix> form.
	URL string
	// Endpoint is the GCS XML API base URL; populated by InitDefaults.
	Endpoint string
	// HTTPClient optionally overrides the HTTP client used for GCS requests.
	// When nil, New authenticates via Google Cloud Application Default Credentials.
	HTTPClient *http.Client
}

// InitDefaults sets default configuration values.
func (c *Config) InitDefaults() {
	c.Endpoint = defaultEndpoint
}

// Store implements pullthrough.RemoteStore against a GCS bucket via the GCS XML API.
type Store struct {
	baseURL string // pre-escaped endpoint/bucket/[prefix/]
	client  *http.Client
}

// New creates a GCS L2 cache store for cfg.URL.
// Callers must call cfg.InitDefaults() before overriding fields.
func New(ctx context.Context, cfg Config) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket, prefix, err := parseURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	if err := validateEndpoint(cfg.Endpoint); err != nil {
		return nil, err
	}

	client := cfg.HTTPClient
	if client == nil {
		client, err = google.DefaultClient(ctx, gcsScope)
		if err != nil {
			return nil, fmt.Errorf("initializing Google Cloud credentials: %w", err)
		}
	}

	escaped := strings.TrimRight((&url.URL{Path: bucket + "/" + prefix}).EscapedPath(), "/")
	baseURL := strings.TrimRight(cfg.Endpoint, "/") + "/" + escaped + "/"
	return &Store{baseURL: baseURL, client: client}, nil
}

// Open streams the cached object for key from GCS, returning os.ErrNotExist on 404.
func (s *Store) Open(ctx context.Context, key string) (*pullthrough.RemoteObject, error) {
	u := s.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return &pullthrough.RemoteObject{
			Body:    resp.Body,
			Size:    resp.ContentLength,
			ModTime: parseModTime(ctx, resp.Header),
		}, nil
	}
	msg := readAndClose(ctx, resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("gcs object %q: %w", u, os.ErrNotExist)
	}
	return nil, fmt.Errorf("gcs GET %q: status %d: %s", u, resp.StatusCode, msg)
}

// Write streams r atomically into GCS under key without closing r.
// When expectedSize >= 0, Write aborts and returns io.ErrUnexpectedEOF if r
// yields fewer or more than expectedSize bytes.
func (s *Store) Write(ctx context.Context, key string, r io.Reader, expectedSize int64, modTime time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		r = http.NoBody
	}

	// Wrap with NopCloser so net/http never closes a caller-owned io.ReadCloser.
	var body io.Reader = io.NopCloser(r)
	var checked *exactSizeReader
	switch {
	case expectedSize == 0:
		if err := verifyEmpty(r); err != nil {
			return err
		}
		body = http.NoBody
	case expectedSize > 0:
		checked = &exactSizeReader{r: r, remaining: expectedSize}
		body = checked
	}

	u := s.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, body)
	if err != nil {
		return err
	}
	req.ContentLength = max(expectedSize, -1)
	req.Header.Set("Content-Type", "application/octet-stream")
	if !modTime.IsZero() {
		req.Header.Set(modTimeHeader, modTime.UTC().Format(time.RFC3339Nano))
	}

	resp, err := s.client.Do(req)
	if err != nil {
		if checked != nil && ctx.Err() == nil {
			if ep := checked.err.Load(); ep != nil {
				return *ep
			}
		}
		return err
	}
	msg := readAndClose(ctx, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("gcs PUT %q: status %d: %s", u, resp.StatusCode, msg)
	}
	return nil
}

func (s *Store) objectURL(key string) string {
	return s.baseURL + fmt.Sprintf("%x", sha256.Sum256([]byte(key)))
}

func validateEndpoint(endpoint string) error {
	eu, err := url.Parse(endpoint)
	if err != nil || (eu.Scheme != "http" && eu.Scheme != "https") || eu.Host == "" ||
		eu.User != nil || eu.RawQuery != "" || eu.ForceQuery || strings.Contains(endpoint, "#") {
		return fmt.Errorf("invalid gcs endpoint %q", endpoint)
	}
	return nil
}

func parseURL(rawURL string) (string, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "gs" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(rawURL, "#") {
		return "", "", fmt.Errorf("invalid gcs URL %q: expected gs://<bucket>[/<prefix>]", rawURL)
	}
	if !bucketRe.MatchString(u.Host) || strings.Contains(u.Host, "..") {
		return "", "", fmt.Errorf("invalid gcs URL %q: invalid bucket %q", rawURL, u.Host)
	}
	prefix := strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), "/")
	if u.Path != "" && u.Path != "/" {
		for seg := range strings.SplitSeq(prefix, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "", "", fmt.Errorf("invalid gcs URL %q: invalid prefix %q", rawURL, u.Path)
			}
		}
	}
	return u.Host, prefix, nil
}

func parseModTime(ctx context.Context, h http.Header) time.Time {
	headers := [][2]string{
		{modTimeHeader, time.RFC3339Nano},
		{"Last-Modified", http.TimeFormat},
	}
	for _, f := range headers {
		v := h.Get(f[0])
		if v == "" {
			continue
		}
		t, err := time.Parse(f[1], v)
		if err == nil {
			return t
		}
		klog.FromContext(ctx).Error(err, "parsing GCS time header", "header", f[0], "value", v)
	}
	return time.Time{}
}

func readAndClose(ctx context.Context, body io.ReadCloser) string {
	b, rerr := io.ReadAll(io.LimitReader(body, maxErrorBodyBytes))
	if err := errors.Join(rerr, body.Close()); err != nil {
		klog.FromContext(ctx).Error(err, "draining GCS response body")
	}
	return strings.TrimSpace(string(b))
}

// exactSizeReader enforces that r yields exactly remaining bytes while streaming.
// Before returning the final bytes it probes one byte past the boundary so net/http
// aborts the PUT without committing if the stream is either shorter or longer.
type exactSizeReader struct {
	r         io.Reader
	remaining int64
	err       atomic.Pointer[error]
}

func (e *exactSizeReader) Read(p []byte) (int, error) {
	if ep := e.err.Load(); ep != nil {
		return 0, *ep
	}
	if e.remaining == 0 {
		return 0, io.EOF
	}
	n, err := e.r.Read(p[:min(int64(len(p)), e.remaining)])
	e.remaining -= int64(n)
	if err == nil && e.remaining == 0 {
		if err = verifyEmpty(e.r); err == nil {
			return n, io.EOF
		}
	} else if err == io.EOF && e.remaining > 0 {
		err = fmt.Errorf("short read (%d bytes remaining): %w", e.remaining, io.ErrUnexpectedEOF)
	} else if err == nil || err == io.EOF {
		return n, err
	}
	e.err.CompareAndSwap(nil, &err)
	return 0, err
}

func verifyEmpty(r io.Reader) error {
	n, err := io.CopyN(io.Discard, r, 1)
	if n > 0 {
		return fmt.Errorf("stream exceeded expected size: %w", io.ErrUnexpectedEOF)
	}
	if err != io.EOF {
		return err
	}
	return nil
}
