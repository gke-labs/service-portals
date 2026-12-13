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

package pullthrough

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"k8s.io/klog/v2"
)

const defaultFetchTimeout = 5 * time.Minute

// Entry is a framed cache entry; Body is nil when returned from Store.Stat.
type Entry struct {
	Body    io.ReadSeekCloser
	Size    int64
	ModTime time.Time
}

// Store persists framed JSON metadata alongside a seekable body stream.
// Missing keys return an error matching os.ErrNotExist; oversized writes return diskcache.ErrTooLarge.
type Store interface {
	Open(ctx context.Context, key string, metaOut any) (*Entry, error)
	Stat(ctx context.Context, key string, metaOut any) (Entry, error)
	Write(ctx context.Context, key string, meta any, body io.Reader, expectedBodySize int64, modTime time.Time) error
}

// DiskStore adapts a *diskcache.Cache to Store.
func DiskStore(c *diskcache.Cache) Store {
	if c == nil {
		return nil
	}
	return &diskStore{c}
}

type diskStore struct{ *diskcache.Cache }
type framedBody struct {
	*io.SectionReader
	io.Closer
}

func (s *diskStore) Open(ctx context.Context, key string, metaOut any) (*Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e, err := s.OpenFramed(key, metaOut)
	if err != nil {
		return nil, err
	}
	return &Entry{Body: framedBody{e.Body, e}, Size: e.BodySize, ModTime: e.ModTime}, nil
}

func (s *diskStore) Stat(ctx context.Context, key string, metaOut any) (Entry, error) {
	e, err := s.Open(ctx, key, metaOut)
	if err != nil {
		return Entry{}, err
	}
	return Entry{Size: e.Size, ModTime: e.ModTime}, e.Body.Close()
}

func (s *diskStore) Write(ctx context.Context, key string, meta any, body io.Reader, expectedBodySize int64, modTime time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.WriteFramed(key, meta, body, expectedBodySize, modTime)
}

// Gate enforces GET/HEAD methods (405 with Allow) and a fail-closed host allowlist (403).
func Gate(allowed *Allowlist, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !allowed.Allowed(r.Host) {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// HasAuth reports whether r carries Authorization or Cookie credentials (RFC 9111 §3.5).
func HasAuth(r *http.Request) bool {
	return r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != ""
}

// CopyHeaders copies non-hop-by-hop headers (RFC 7230) from src to dst.
func CopyHeaders(dst, src http.Header) {
	skip := make(map[string]struct{})
	for _, v := range src.Values("Connection") {
		for tok := range strings.SplitSeq(v, ",") {
			if s := strings.TrimSpace(tok); s != "" {
				skip[http.CanonicalHeaderKey(s)] = struct{}{}
			}
		}
	}
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		switch ck {
		case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Trailers", "Transfer-Encoding", "Upgrade":
			continue
		}
		if _, ok := skip[ck]; !ok && len(vals) > 0 {
			dst[ck] = append(dst[ck], vals...)
		}
	}
}

// ProxyDirect forwards r directly to target, omitting hop-by-hop headers.
// When followRedirects is false, 3xx responses are returned without following Location.
func ProxyDirect(w http.ResponseWriter, r *http.Request, client *http.Client, target string, followRedirects bool) {
	var body io.Reader
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		body = r.Body
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}
	if body != nil {
		req.ContentLength = r.ContentLength
	}
	CopyHeaders(req.Header, r.Header)
	if !followRedirects {
		cp := *client
		cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &cp
	}
	resp, err := client.Do(req)
	if err != nil {
		if r.Context().Err() == nil {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		}
		return
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			klog.FromContext(r.Context()).Error(err, "closing upstream body")
		}
	}()
	CopyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		if _, err := io.Copy(w, resp.Body); err != nil {
			klog.FromContext(r.Context()).Error(err, "streaming response")
		}
	}
}

type flight[T any] struct {
	done chan struct{}
	val  T
	err  error
}

// Singleflight deduplicates concurrent work by key, detaching execution from
// leader cancellation and bounding it by Timeout (default 5m).
type Singleflight[T any] struct {
	Timeout  time.Duration
	mu       sync.Mutex
	inflight map[string]*flight[T]
}

// Do runs fn once per concurrent key and returns its result to all waiters.
func (g *Singleflight[T]) Do(ctx context.Context, key string, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	g.mu.Lock()
	if g.inflight == nil {
		g.inflight = make(map[string]*flight[T])
	}
	f, ok := g.inflight[key]
	if !ok {
		f = &flight[T]{done: make(chan struct{})}
		g.inflight[key] = f
		timeout := g.Timeout
		if timeout <= 0 {
			timeout = defaultFetchTimeout
		}
		go func() {
			defer func() {
				g.mu.Lock()
				delete(g.inflight, key)
				g.mu.Unlock()
				close(f.done)
			}()
			// Detach from leader cancellation so one disconnect does not abort shared fetches.
			fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
			defer cancel()
			f.val, f.err = fn(fetchCtx)
		}()
	}
	g.mu.Unlock()
	select {
	case <-f.done:
		return f.val, f.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}
