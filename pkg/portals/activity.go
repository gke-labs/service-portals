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

package portals

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultActivityPerPodCap      = 1000
	defaultActivityPerPodMaxBytes = 1 << 20
	defaultActivityMaxTotalBytes  = 64 << 20
	defaultActivityMaxExitedPods  = 128
	defaultActivityRetentionTTL   = 5 * time.Minute
	maxActivityMethodLen          = 64
	maxActivityFieldLen           = 256
	maxActivityURLLen             = 4096
	maxActivityMetadataEntries    = 16
	maxActivityMetadataKeyLen     = 128
	maxActivityMetadataValLen     = 512
	activityFileSuffix            = ".jsonl"
	activityPrevFileSuffix        = ".jsonl.1"
	maxActivityLineBytes          = 128 * 1024
)

type activityEntry struct {
	Seq           uint64            `json:"seq"`
	Timestamp     time.Time         `json:"ts"`
	Protocol      string            `json:"protocol,omitempty"`
	Action        string            `json:"action,omitempty"`
	Reason        string            `json:"reason,omitempty"`
	Method        string            `json:"method,omitempty"`
	URL           string            `json:"url,omitempty"`
	BackendURL    string            `json:"backend_url,omitempty"`
	StatusCode    int               `json:"status_code,omitempty"`
	Duration      time.Duration     `json:"duration_ns,omitempty"`
	ResponseBytes int64             `json:"response_bytes,omitempty"`
	DNSName       string            `json:"dns_name,omitempty"`
	DNSType       string            `json:"dns_type,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

type podActivity struct {
	entries                    []activityEntry
	head                       int
	dropped, nextSeq, curFirst uint64
	curSize, prevSize          int64
	updatedAt, exitedAt        time.Time
}

type activityStore struct {
	mu                            sync.RWMutex
	dir                           string
	pods                          map[string]*podActivity
	perPodCap, maxExitedPods      int
	perPodMaxBytes, maxTotalBytes int64
	totalBytes                    int64
	retentionTTL                  time.Duration
	now                           func() time.Time
}

func newActivityStore() *activityStore {
	return &activityStore{pods: make(map[string]*podActivity), perPodCap: defaultActivityPerPodCap, perPodMaxBytes: defaultActivityPerPodMaxBytes, maxTotalBytes: defaultActivityMaxTotalBytes, maxExitedPods: defaultActivityMaxExitedPods, retentionTTL: defaultActivityRetentionTTL, now: time.Now}
}

func openActivityStore(dir string) (*activityStore, error) {
	s := newActivityStore()
	if dir == "" {
		return s, nil
	}
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if err = os.MkdirAll(dir, 0700); err == nil {
			err = os.Chmod(dir, 0700)
		}
		if err == nil {
			info, err = os.Lstat(dir)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("activity directory %q: %w", dir, err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, fmt.Errorf("activity directory %q must be mode 0700 (got %04o)", dir, info.Mode().Perm())
	}
	s.dir = dir
	if err := s.loadFromDisk(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *activityStore) podPath(podUID, suffix string) string {
	return filepath.Join(s.dir, url.PathEscape(podUID)+suffix)
}

func removeQuiet(path string) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("activity: remove %s: %v", path, err)
	}
}

func scanActivityFile(path string, fn func([]byte) bool) {
	f, err := os.Open(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("activity: open %s: %v", path, err)
		}
		return
	}
	defer func() {
		if err := f.Close(); err != nil {
			log.Printf("activity: close %s: %v", path, err)
		}
	}()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), maxActivityLineBytes)
	for sc.Scan() {
		if !fn(sc.Bytes()) {
			return
		}
	}
	if err := sc.Err(); err != nil {
		log.Printf("activity: scan %s: %v", path, err)
	}
}

func trimPartialLine(path string, size int64) int64 {
	if size <= 0 {
		return 0
	}
	f, err := os.Open(path)
	if err != nil {
		return size
	}
	var tail [1]byte
	_, rErr := f.ReadAt(tail[:], size-1)
	if cErr := f.Close(); cErr != nil {
		log.Printf("activity: close %s: %v", path, cErr)
	}
	if rErr != nil || tail[0] == '\n' {
		return size
	}
	data, err := os.ReadFile(path)
	if err != nil {
		log.Printf("activity: read %s: %v", path, err)
		return size
	}
	newSize := int64(bytes.LastIndexByte(data, '\n') + 1)
	if err := os.Truncate(path, newSize); err != nil {
		log.Printf("activity: truncate %s: %v", path, err)
		return size
	}
	return newSize
}

func (s *activityStore) loadFromDisk() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("reading activity directory %q: %w", s.dir, err)
	}
	for _, d := range entries {
		s.loadSegment(d)
	}
	s.enforceTotalCapLocked("")
	return nil
}

func (s *activityStore) loadSegment(d os.DirEntry) {
	if d.IsDir() {
		return
	}
	name, path := d.Name(), filepath.Join(s.dir, d.Name())
	suffix, isPrev := activityFileSuffix, strings.HasSuffix(name, activityPrevFileSuffix)
	if isPrev {
		suffix = activityPrevFileSuffix
	} else if !strings.HasSuffix(name, activityFileSuffix) {
		return
	}
	uid, uErr := url.PathUnescape(strings.TrimSuffix(name, suffix))
	fi, iErr := d.Info()
	if uErr != nil || uid == "" || iErr != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		log.Printf("activity: dropping %s: invalid or insecure file mode", name)
		removeQuiet(path)
		return
	}
	size := fi.Size()
	if !isPrev {
		size = trimPartialLine(path, size)
	}
	var first, last uint64
	scanActivityFile(path, func(line []byte) bool {
		var hdr struct {
			Seq uint64 `json:"seq"`
		}
		if json.Unmarshal(line, &hdr) == nil && hdr.Seq > 0 {
			first, last = cmp.Or(first, hdr.Seq), hdr.Seq
		}
		return true
	})
	if last == 0 {
		removeQuiet(path)
		return
	}
	p := s.pods[uid]
	if p == nil {
		p = &podActivity{dropped: first - 1}
		s.pods[uid] = p
	} else {
		p.dropped = min(p.dropped, first-1)
	}
	if isPrev {
		p.prevSize = size
	} else {
		p.curFirst, p.curSize = first, size
	}
	p.nextSeq = max(p.nextSeq, last+1)
	if fi.ModTime().After(p.updatedAt) {
		p.updatedAt = fi.ModTime()
	}
	s.totalBytes += size
}

func (s *activityStore) Record(podUID string, e activityEntry) {
	if podUID == "" {
		return
	}
	e.Method = capString(e.Method, maxActivityMethodLen)
	e.URL = capString(e.URL, maxActivityURLLen)
	e.BackendURL = capString(e.BackendURL, maxActivityURLLen)
	e.DNSName = capString(e.DNSName, maxActivityFieldLen)
	e.Reason = capString(e.Reason, maxActivityFieldLen)
	e.Metadata = boundMetadata(e.Metadata)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if e.Timestamp.IsZero() {
		e.Timestamp = now
	}
	p := s.pods[podUID]
	if p == nil {
		p = &podActivity{}
		s.pods[podUID] = p
	}
	p.updatedAt = now
	if s.dir != "" {
		s.recordDiskLocked(podUID, p, e)
		return
	}
	e.Seq = p.dropped + uint64(len(p.entries)) + 1
	if len(p.entries) < s.perPodCap {
		p.entries = append(p.entries, e)
		return
	}
	p.entries[p.head], p.head = e, (p.head+1)%s.perPodCap
	p.dropped++
}

func (s *activityStore) recordDiskLocked(podUID string, p *podActivity, e activityEntry) {
	e.Seq = max(uint64(1), p.nextSeq)
	line, err := json.Marshal(e)
	if err != nil {
		log.Printf("activity: marshal %s: %v", podUID, err)
		return
	}
	line = append(line, '\n')
	lineLen := int64(len(line))

	podCap := s.perPodMaxBytes
	if s.maxTotalBytes > 0 {
		podCap = min(podCap, s.maxTotalBytes)
	}
	activePath := s.podPath(podUID, activityFileSuffix)
	if p.curSize > 0 && (p.curSize+lineLen > max(int64(1), podCap/2) || p.prevSize+p.curSize+lineLen > podCap) {
		if err := os.Rename(activePath, s.podPath(podUID, activityPrevFileSuffix)); err != nil {
			log.Printf("activity: rotate %s: %v", podUID, err)
			return
		}
		if p.prevSize > 0 {
			s.totalBytes -= p.prevSize
			if p.curFirst > 0 {
				p.dropped = p.curFirst - 1
			}
		}
		p.prevSize, p.curSize, p.curFirst = p.curSize, 0, 0
	}
	if p.curSize == 0 && p.prevSize > 0 && p.prevSize+lineLen > podCap {
		removeQuiet(s.podPath(podUID, activityPrevFileSuffix))
		s.totalBytes, p.prevSize = s.totalBytes-p.prevSize, 0
		if p.nextSeq > 0 {
			p.dropped = p.nextSeq - 1
		}
	}

	f, err := os.OpenFile(activePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		log.Printf("activity: open %s: %v", activePath, err)
		return
	}
	_, wErr := f.Write(line)
	if wErr != nil {
		if tErr := f.Truncate(p.curSize); tErr != nil {
			log.Printf("activity: truncate %s: %v", activePath, tErr)
		}
	}
	if err := cmp.Or(wErr, f.Close()); err != nil {
		log.Printf("activity: write %s: %v", activePath, err)
		return
	}
	p.curFirst = cmp.Or(p.curFirst, e.Seq)
	p.curSize += lineLen
	p.nextSeq = e.Seq + 1
	s.totalBytes += lineLen
	s.enforceTotalCapLocked(podUID)
}

// Query returns entries with Seq >= sinceSeq (up to limit if > 0), nextSeq, and dropped count.
func (s *activityStore) Query(podUID string, sinceSeq uint64, limit int) ([]activityEntry, uint64, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.pods[podUID]
	if p == nil || (!p.exitedAt.IsZero() && p.exitedAt.Before(s.now().Add(-s.retentionTTL))) {
		return nil, 0, 0
	}
	if s.dir != "" {
		return s.queryDiskLocked(podUID, p, sinceSeq, limit)
	}
	n := len(p.entries)
	nextSeq := p.dropped + uint64(n) + 1
	if n == 0 || sinceSeq >= nextSeq {
		return nil, nextSeq, p.dropped
	}
	start := int(max(sinceSeq, p.dropped+1) - (p.dropped + 1))
	count := n - start
	if limit > 0 {
		count = min(count, limit)
	}
	out := make([]activityEntry, count)
	for i := range count {
		out[i] = p.entries[(p.head+start+i)%n]
		out[i].Metadata = maps.Clone(out[i].Metadata)
	}
	return out, out[count-1].Seq + 1, p.dropped
}

func (s *activityStore) queryDiskLocked(podUID string, p *podActivity, sinceSeq uint64, limit int) ([]activityEntry, uint64, uint64) {
	if p.nextSeq == 0 {
		return nil, 0, 0
	}
	if sinceSeq >= p.nextSeq {
		return nil, p.nextSeq, p.dropped
	}
	var out []activityEntry
	collect := func(path string) {
		scanActivityFile(path, func(line []byte) bool {
			var e activityEntry
			if json.Unmarshal(line, &e) == nil && e.Seq >= sinceSeq {
				out = append(out, e)
			}
			return limit <= 0 || len(out) < limit
		})
	}
	if p.prevSize > 0 && (p.curFirst == 0 || sinceSeq < p.curFirst) {
		collect(s.podPath(podUID, activityPrevFileSuffix))
	}
	if p.curSize > 0 && (limit <= 0 || len(out) < limit) {
		collect(s.podPath(podUID, activityFileSuffix))
	}
	if len(out) == 0 {
		return nil, p.nextSeq, p.dropped
	}
	return out, out[len(out)-1].Seq + 1, p.dropped
}

func (s *activityStore) markExited(podUIDs ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, uid := range podUIDs {
		if p := s.pods[uid]; p != nil && p.exitedAt.IsZero() {
			p.exitedAt = now
		}
	}
	s.evictExitedLocked(now)
}

func (s *activityStore) prune(now time.Time, active func(string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if active != nil {
		for uid, p := range s.pods {
			if active(uid) {
				p.exitedAt = time.Time{}
			} else if p.exitedAt.IsZero() {
				p.exitedAt = now
			}
		}
	}
	s.evictExitedLocked(now)
}

func (s *activityStore) deletePodLocked(uid string) {
	p := s.pods[uid]
	if p == nil {
		return
	}
	if s.dir != "" {
		removeQuiet(s.podPath(uid, activityFileSuffix))
		removeQuiet(s.podPath(uid, activityPrevFileSuffix))
		s.totalBytes -= p.curSize + p.prevSize
	}
	delete(s.pods, uid)
}

func (s *activityStore) evictExitedLocked(now time.Time) {
	cutoff := now.Add(-s.retentionTTL)
	var exited []string
	for uid, p := range s.pods {
		if !p.exitedAt.IsZero() {
			if p.exitedAt.Before(cutoff) {
				s.deletePodLocked(uid)
			} else {
				exited = append(exited, uid)
			}
		}
	}
	if len(exited) <= s.maxExitedPods {
		return
	}
	slices.SortFunc(exited, func(a, b string) int {
		return cmp.Or(s.pods[a].exitedAt.Compare(s.pods[b].exitedAt), strings.Compare(a, b))
	})
	for _, uid := range exited[:len(exited)-s.maxExitedPods] {
		s.deletePodLocked(uid)
	}
}

func (s *activityStore) enforceTotalCapLocked(keepUID string) {
	if s.dir == "" || s.maxTotalBytes <= 0 || s.totalBytes <= s.maxTotalBytes {
		return
	}
	boolRank := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	uids := slices.Collect(maps.Keys(s.pods))
	slices.SortFunc(uids, func(a, b string) int {
		pa, pb := s.pods[a], s.pods[b]
		return cmp.Or(
			cmp.Compare(boolRank(pa.exitedAt.IsZero()), boolRank(pb.exitedAt.IsZero())),
			pa.exitedAt.Compare(pb.exitedAt),
			cmp.Compare(boolRank(a == keepUID), boolRank(b == keepUID)),
			pa.updatedAt.Compare(pb.updatedAt),
			strings.Compare(a, b),
		)
	})
	dropSeg := func(uid, suffix string, size *int64, nextFirst uint64) {
		removeQuiet(s.podPath(uid, suffix))
		s.totalBytes, *size = s.totalBytes-*size, 0
		if nextFirst > 0 {
			s.pods[uid].dropped = nextFirst - 1
		}
	}
	// Evict exited pods first, then rotated segments, then active segments of other pods.
	for _, pass := range []int{0, 1, 2} {
		for _, uid := range uids {
			if s.totalBytes <= s.maxTotalBytes {
				return
			}
			p := s.pods[uid]
			switch {
			case p == nil:
			case pass == 0 && !p.exitedAt.IsZero():
				s.deletePodLocked(uid)
			case pass == 1 && p.prevSize > 0:
				dropSeg(uid, activityPrevFileSuffix, &p.prevSize, cmp.Or(p.curFirst, p.nextSeq))
			case pass == 2 && uid != keepUID && p.curSize > 0:
				p.curFirst = 0
				dropSeg(uid, activityFileSuffix, &p.curSize, p.nextSeq)
			}
		}
	}
}

func capString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	for maxLen > 0 && !utf8.RuneStart(s[maxLen]) {
		maxLen--
	}
	return strings.Clone(s[:maxLen]) // avoid pinning oversized backing string
}

func boundMetadata(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	keys := slices.Sorted(maps.Keys(in))
	keys = keys[:min(len(keys), maxActivityMetadataEntries)]
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		out[capString(k, maxActivityMetadataKeyLen)] = capString(in[k], maxActivityMetadataValLen)
	}
	return out
}
