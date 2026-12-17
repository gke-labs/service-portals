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
	"os"
	"time"

	"github.com/gke-labs/service-portals/pkg/diskcache"
	"k8s.io/klog/v2"
)

// RemoteObject is an open object returned by RemoteStore.Open.
// Size may be negative if unknown; ModTime may be zero if unavailable.
type RemoteObject struct {
	Body    io.ReadCloser
	Size    int64
	ModTime time.Time
}

// RemoteStore is a minimal context-aware object read/write backend used as an L2 cache tier.
// Missing keys return an error matching os.ErrNotExist.
type RemoteStore interface {
	Open(ctx context.Context, key string) (*RemoteObject, error)
	Write(ctx context.Context, key string, r io.Reader, expectedSize int64, modTime time.Time) error
}

// NewTieredStore returns a Store backed by a required local disk cache (L1) in
// front of an optional remote object store (L2). When l2 is nil, NewTieredStore
// returns DiskStore(l1).
func NewTieredStore(l1 *diskcache.Cache, l2 RemoteStore) (Store, error) {
	if l1 == nil {
		return nil, errors.New("local L1 disk cache is required")
	}
	l1Store := DiskStore(l1)
	if l2 == nil {
		return l1Store, nil
	}
	return &tieredStore{l1: l1, l1Store: l1Store, l2: l2}, nil
}

type tieredStore struct {
	l1        *diskcache.Cache
	l1Store   Store
	l2        RemoteStore
	backfills Singleflight[bool]
}

func (s *tieredStore) Open(ctx context.Context, key string, metaOut any) (*Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e, err := s.l1Store.Open(ctx, key, metaOut)
	if err == nil {
		e.cacheStatus = cacheHitL1
		return e, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	fromL2, err := s.backfill(ctx, key)
	if err != nil {
		return nil, err
	}
	e, err = s.l1Store.Open(ctx, key, metaOut)
	if err == nil {
		if fromL2 {
			e.cacheStatus = cacheHitL2
		} else {
			e.cacheStatus = cacheHitL1
		}
	}
	return e, err
}

func (s *tieredStore) Stat(ctx context.Context, key string, metaOut any) (Entry, error) {
	e, err := s.Open(ctx, key, metaOut)
	if err != nil {
		return Entry{}, err
	}
	return Entry{Size: e.Size, ModTime: e.ModTime, cacheStatus: e.cacheStatus}, e.Body.Close()
}

func (s *tieredStore) Write(ctx context.Context, key string, meta any, body io.Reader, expectedBodySize int64, modTime time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.l1.WriteFramed(key, meta, body, expectedBodySize, modTime); err != nil {
		return err
	}
	f, info, err := s.l1.Open(key)
	if err != nil {
		klog.FromContext(ctx).Error(err, "opening L1 cache entry for L2 write")
		return nil
	}
	defer func() {
		if err := f.Close(); err != nil {
			klog.FromContext(ctx).Error(err, "closing L1 cache entry")
		}
	}()
	if modTime.IsZero() {
		modTime = info.ModTime()
	}
	if err := s.l2.Write(ctx, key, f, info.Size(), modTime); err != nil {
		klog.FromContext(ctx).Error(err, "writing entry to L2 cache")
	}
	return nil
}

func (s *tieredStore) backfill(ctx context.Context, key string) (bool, error) {
	return s.backfills.Do(ctx, key, func(fetchCtx context.Context) (bool, error) {
		if _, err := s.l1.Stat(key); err == nil {
			return false, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		obj, err := s.l2.Open(fetchCtx, key)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				klog.FromContext(fetchCtx).Error(err, "reading entry from L2 cache")
			}
			return false, os.ErrNotExist
		}
		if obj == nil || obj.Body == nil {
			klog.FromContext(fetchCtx).Error(errors.New("L2 returned nil object body"), "reading entry from L2 cache")
			return false, os.ErrNotExist
		}
		defer func() {
			if err := obj.Body.Close(); err != nil {
				klog.FromContext(fetchCtx).Error(err, "closing L2 cache body")
			}
		}()
		if err := s.l1.Write(key, obj.Body, obj.Size, obj.ModTime); err != nil {
			klog.FromContext(fetchCtx).Error(err, "backfilling L1 cache from L2")
			return false, os.ErrNotExist
		}
		return true, nil
	})
}
