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
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"k8s.io/klog/v2"
)

// Meta is the framed JSON metadata persisted alongside a cached response body.
type Meta struct {
	Headers http.Header `json:"headers,omitempty"`
}

// Cacheable reports whether resp may be stored in a shared cache (RFC 9111).
func Cacheable(resp *http.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusOK {
		return false
	}
	for tok := range strings.SplitSeq(strings.Join(resp.Header.Values("Vary"), ","), ",") {
		if strings.TrimSpace(tok) == "*" {
			return false
		}
	}
	for part := range strings.SplitSeq(strings.Join(resp.Header.Values("Cache-Control"), ","), ",") {
		name, _, _ := strings.Cut(part, "=")
		if cc := strings.ToLower(strings.TrimSpace(name)); cc == "no-store" || cc == "private" {
			return false
		}
	}
	return true
}

// ServeEntry serves a cached entry via http.ServeContent without fabricating Last-Modified.
func ServeEntry(w http.ResponseWriter, r *http.Request, meta Meta, entry Entry) {
	copyCleanHeaders(w.Header(), meta.Headers)
	var modTime time.Time
	if lm := w.Header().Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			modTime = t
		} else {
			w.Header().Del("Last-Modified")
			klog.FromContext(r.Context()).V(2).Info("ignoring unparseable Last-Modified", "value", lm, "err", err)
		}
	}
	var body io.ReadSeeker = entry.Body
	if r.Method == http.MethodHead || (body == nil && entry.Size == 0) {
		if r.Method == http.MethodHead && len(w.Header().Values("Content-Type")) == 0 {
			w.Header()["Content-Type"] = nil // suppress 512-byte sniff on HEAD
		}
		body = io.NewSectionReader(strings.NewReader(""), 0, entry.Size)
	} else if body == nil {
		http.Error(w, "missing cached body", http.StatusInternalServerError)
		return
	}
	if w.Header().Get(CacheHeader) == "" {
		w.Header().Set(CacheHeader, entry.cacheOutcome())
	}
	http.ServeContent(w, r, "", modTime, body)
}

// Fetcher serves cached framed entries from Store and coalesces cache-miss fills via Singleflight.
type Fetcher struct {
	Store       Store
	Client      *http.Client
	Timeout     time.Duration
	PrepareMeta func(*Meta, *http.Response)
	initOnce    sync.Once
	flights     Singleflight[string]
}

// ServeCached serves key from Store if present; HEAD uses Store.Stat without Open.
func (f *Fetcher) ServeCached(w http.ResponseWriter, r *http.Request, key string) bool {
	return f.serveCached(w, r, key, "")
}

func (f *Fetcher) serveCached(w http.ResponseWriter, r *http.Request, key, cacheOutcome string) bool {
	if f.Store == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	meta, entry := Meta{}, Entry{}
	var err error
	if r.Method == http.MethodHead {
		entry, err = f.Store.Stat(r.Context(), key, &meta)
	} else if e, openErr := f.Store.Open(r.Context(), key, &meta); openErr == nil {
		defer closeLogged(r.Context(), e.Body)
		entry = *e
	} else {
		err = openErr
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && r.Context().Err() == nil {
			klog.FromContext(r.Context()).Error(err, "reading cache entry")
		}
		return false
	}
	if cacheOutcome != "" {
		entry.cacheStatus = cacheOutcome
	}
	ServeEntry(w, r, meta, entry)
	return true
}

type directStream struct {
	resp   *http.Response
	cancel context.CancelFunc
}

var leaderClosed = new(directStream)

// Serve handles r using Store under key, coalescing GET misses against target via Singleflight.
func (f *Fetcher) Serve(w http.ResponseWriter, r *http.Request, key, target string) {
	if f.ServeCached(w, r, key) {
		return
	}
	if f.Store == nil || r.Method != http.MethodGet {
		ProxyDirect(w, r, f.Client, target, true)
		return
	}
	f.initOnce.Do(func() { f.flights.Timeout = f.Timeout })

	var handoff atomic.Pointer[directStream]
	hdr := make(http.Header, 2)
	for _, k := range []string{"Accept", "User-Agent"} {
		if v := r.Header.Values(k); len(v) > 0 {
			hdr[k] = append([]string(nil), v...)
		}
	}
	outcome, err := f.flights.Do(r.Context(), key, func(fetchCtx context.Context) (string, error) {
		return f.fill(fetchCtx, key, target, hdr, &handoff)
	})
	if d := handoff.Swap(leaderClosed); d != nil {
		defer d.cancel()
		if err == nil {
			defer context.AfterFunc(r.Context(), d.cancel)()
			streamResponse(w, r, d.resp)
			return
		}
		closeLogged(r.Context(), d.resp.Body)
	}
	if err != nil {
		if r.Context().Err() == nil {
			klog.FromContext(r.Context()).Error(err, "upstream fetch failed")
			http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		}
		return
	}
	if outcome != "" && f.serveCached(w, r, key, outcome) {
		return
	}
	ProxyDirect(w, r, f.Client, target, true)
}

func (f *Fetcher) fill(fetchCtx context.Context, key, target string, hdr http.Header, handoff *atomic.Pointer[directStream]) (string, error) {
	if entry, err := f.Store.Stat(fetchCtx, key, nil); err == nil {
		return entry.cacheOutcome(), nil
	} else if !errors.Is(err, os.ErrNotExist) && fetchCtx.Err() == nil {
		klog.FromContext(fetchCtx).Error(err, "checking cache before fill")
	}
	// Detach request context so a direct handoff outlives Singleflight's defer cancel().
	reqCtx, reqCancel := context.WithCancel(context.WithoutCancel(fetchCtx))
	stopTimeout := context.AfterFunc(fetchCtx, reqCancel)
	var resp *http.Response
	defer func() {
		if reqCancel != nil {
			stopTimeout()
			if resp != nil {
				closeLogged(fetchCtx, resp.Body)
			}
			reqCancel()
		}
	}()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	req.Header = hdr
	if resp, err = f.Client.Do(req); err != nil {
		return "", err
	}
	if Cacheable(resp) {
		meta := Meta{Headers: make(http.Header)}
		copyCleanHeaders(meta.Headers, resp.Header)
		if f.PrepareMeta != nil {
			f.PrepareMeta(&meta, resp)
		}
		cr := &io.LimitedReader{R: resp.Body, N: 1<<63 - 1}
		if err = f.Store.Write(fetchCtx, key, meta, cr, resp.ContentLength, time.Now()); !errors.Is(err, diskcache.ErrTooLarge) {
			if err != nil {
				return "", err
			}
			return CacheMiss, nil
		}
		if cr.N < 1<<63-1 {
			return "", nil
		}
	}
	if !stopTimeout() {
		return "", fetchCtx.Err()
	}
	if handoff.CompareAndSwap(nil, &directStream{resp, reqCancel}) {
		resp, reqCancel = nil, nil
	}
	return "", nil
}

func streamResponse(w http.ResponseWriter, r *http.Request, resp *http.Response) {
	defer closeLogged(r.Context(), resp.Body)
	CopyHeaders(w.Header(), resp.Header)
	w.Header().Set(CacheHeader, CacheBypass)
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		if _, err := io.Copy(w, resp.Body); err != nil {
			klog.FromContext(r.Context()).Error(err, "streaming response")
		}
	}
}

func copyCleanHeaders(dst, src http.Header) {
	CopyHeaders(dst, src)
	dst.Del("Content-Length")
	dst.Del("Content-Range")
	dst.Del("Accept-Ranges")
}

func closeLogged(ctx context.Context, c io.Closer) {
	if err := c.Close(); err != nil {
		klog.FromContext(ctx).Error(err, "closing body")
	}
}
