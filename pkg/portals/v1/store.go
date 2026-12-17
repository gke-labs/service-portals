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

package portalsv1

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// SecretBytes holds sensitive token bytes. Its formatting and logging representations
// never include the underlying value to prevent accidental secret leakage.
type SecretBytes struct {
	value []byte
}

// String returns "[REDACTED]" to prevent secret leakage.
func (s SecretBytes) String() string { return "[REDACTED]" }

// GoString returns "[REDACTED]" to prevent secret leakage in %#v formats.
func (s SecretBytes) GoString() string { return "[REDACTED]" }

// Format implements fmt.Formatter so secret bytes are never printed by fmt verbs.
func (s SecretBytes) Format(f fmt.State, c rune) {
	if _, err := io.WriteString(f, "[REDACTED]"); err != nil {
		return
	}
}

// LogValue implements slog.LogValuer so slog never logs secret bytes.
func (s SecretBytes) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// Bytes returns a copy of the secret token bytes.
func (s SecretBytes) Bytes() []byte { return bytes.Clone(s.value) }

type storedSecret struct {
	value    SecretBytes
	metadata *SecretMetadata
}

type podEntry struct {
	identity  string
	policy    *EgressPolicy
	secrets   map[string]storedSecret
	bound     bool
	revision  string
	updatedAt time.Time
}

// BindingStore is a store keyed by pod UID that holds egress policy
// and secrets and implements PodBindServiceServer.
type BindingStore struct {
	UnimplementedPodBindServiceServer
	mu         sync.RWMutex
	pods       map[string]*podEntry
	nsDefaults map[string]*EgressPolicy
	dir        string
}

var _ PodBindServiceServer = (*BindingStore)(nil)

// NewBindingStore creates a new BindingStore. If dir is non-empty,
// bindings are persisted to disk and restored across restarts.
func NewBindingStore(dir string) (*BindingStore, error) {
	if dir != "" {
		if err := checkDir(dir); err != nil {
			return nil, err
		}
	}
	s := &BindingStore{pods: make(map[string]*podEntry), nsDefaults: make(map[string]*EgressPolicy), dir: dir}
	if dir != "" {
		return s, s.loadFromDisk()
	}
	return s, nil
}

func checkDir(dir string) error {
	info, err := os.Stat(dir)
	if os.IsNotExist(err) {
		if err = os.MkdirAll(dir, 0700); err == nil {
			err = os.Chmod(dir, 0700)
		}
		if err != nil {
			return fmt.Errorf("creating directory %q: %w", dir, err)
		}
		info, err = os.Stat(dir)
	}
	if err != nil {
		return fmt.Errorf("stat directory %q: %w", dir, err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return fmt.Errorf("directory %q must be mode 0700 (got %04o)", dir, info.Mode().Perm())
	}
	return nil
}

const (
	bindingFileSuffix    = ".pb"
	nsDefaultFileSuffix  = ".nspb"
	oldBindingFileSuffix = ".json"
)

func (s *BindingStore) dropEntry(key, path, reason string) {
	log.Printf("dropping binding entry %s: %s", key, reason)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("failed to remove %s: %v", path, err)
	}
}

func (s *BindingStore) loadFromDisk() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("reading directory %q: %w", s.dir, err)
	}
	for _, d := range entries {
		if d.IsDir() {
			continue
		}
		path := filepath.Join(s.dir, d.Name())
		if strings.HasPrefix(d.Name(), ".tmp-") {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				log.Printf("failed to remove temp file %s: %v", d.Name(), err)
			}
			continue
		}
		if strings.HasSuffix(d.Name(), nsDefaultFileSuffix) {
			ns, err := url.PathUnescape(strings.TrimSuffix(d.Name(), nsDefaultFileSuffix))
			fi, fiErr := d.Info()
			var pol EgressPolicy
			if err != nil || ns == "" || fiErr != nil || fi.Mode().Perm()&0077 != 0 {
				s.dropEntry("namespace "+d.Name(), path, "invalid or insecure file")
			} else if data, err := os.ReadFile(path); err != nil || proto.Unmarshal(data, &pol) != nil || ValidateNamespaceDefaultPolicy(&pol) != nil {
				s.dropEntry("namespace "+ns, path, "unreadable or invalid policy")
			} else {
				s.nsDefaults[ns] = &pol
			}
			continue
		}
		if strings.HasSuffix(d.Name(), oldBindingFileSuffix) {
			podUID, err := url.PathUnescape(strings.TrimSuffix(d.Name(), oldBindingFileSuffix))
			if err != nil {
				podUID = d.Name()
			}
			s.dropEntry(podUID, path, "old format")
			continue
		}
		if !strings.HasSuffix(d.Name(), bindingFileSuffix) {
			continue
		}
		podUID, err := url.PathUnescape(strings.TrimSuffix(d.Name(), bindingFileSuffix))
		if err != nil {
			podUID = d.Name()
		}
		fi, err := d.Info()
		if err != nil || fi.Mode().Perm()&0077 != 0 {
			s.dropEntry(podUID, path, "insecure file mode")
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			s.dropEntry(podUID, path, "read error")
			continue
		}
		var stored StoredBinding
		if err := proto.Unmarshal(data, &stored); err != nil {
			s.dropEntry(podUID, path, "malformed content")
			continue
		}
		if stored.GetPodUid() != "" {
			podUID = stored.GetPodUid()
		}
		pol := stored.GetPolicy()
		if pol != nil {
			if err := pol.Validate(); err != nil {
				s.dropEntry(podUID, path, "invalid policy")
				continue
			}
		}
		if stored.GetBound() && pol == nil {
			s.dropEntry(podUID, path, "missing policy")
			continue
		}
		entry := &podEntry{identity: stored.GetIdentity(), policy: pol, bound: stored.GetBound(), revision: stored.GetRevision(), updatedAt: time.Now(), secrets: make(map[string]storedSecret, len(stored.GetSecrets()))}
		for k, v := range stored.GetSecrets() {
			var meta *SecretMetadata
			if v.GetMetadata() != nil {
				meta = proto.CloneOf(v.GetMetadata())
			}
			entry.secrets[k] = storedSecret{
				value:    SecretBytes{value: bytes.Clone(v.GetValue())},
				metadata: meta,
			}
		}
		s.pods[podUID] = entry
	}
	return nil
}

func (s *BindingStore) filePath(podUID string) string {
	return filepath.Join(s.dir, url.PathEscape(podUID)+bindingFileSuffix)
}

func (s *BindingStore) nsFilePath(namespace string) string {
	return filepath.Join(s.dir, url.PathEscape(namespace)+nsDefaultFileSuffix)
}

func (s *BindingStore) saveLocked(podUID string, entry *podEntry) error {
	if s.dir == "" {
		return nil
	}
	stored := &StoredBinding{
		PodUid:   podUID,
		Identity: entry.identity,
		Policy:   entry.policy,
		Bound:    entry.bound,
		Revision: entry.revision,
	}
	if len(entry.secrets) > 0 {
		stored.Secrets = make(map[string]*Secret, len(entry.secrets))
		for k, v := range entry.secrets {
			stored.Secrets[k] = &Secret{
				Value:    v.value.Bytes(),
				Metadata: v.metadata,
			}
		}
	}
	return s.writeProtoAtomic(s.filePath(podUID), stored)
}

func (s *BindingStore) writeProtoAtomic(dst string, msg proto.Message) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshaling %s: %w", filepath.Base(dst), err)
	}
	f, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
				log.Printf("failed to remove temp file %s: %v", tmp, err)
			}
		}
	}()
	err = os.Chmod(tmp, 0600)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cErr := f.Close(); err == nil {
		err = cErr
	}
	if err != nil {
		return fmt.Errorf("writing temp file: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("committing %s: %w", filepath.Base(dst), err)
	}
	tmp = ""
	return nil
}

// Bind validates the egress policy and associates it with the pod UID.
// Rejects an invalid policy with the joined validation errors.
func (s *BindingStore) Bind(ctx context.Context, req *PodPolicy) (*BindResponse, error) {
	if req == nil || req.GetPodUid() == "" {
		return nil, status.Error(codes.InvalidArgument, "pod_uid cannot be empty")
	}
	policy := req.GetPolicy()
	if err := policy.Validate(); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entry := s.pods[req.GetPodUid()]
	newEntry := &podEntry{identity: req.GetIdentity(), policy: proto.CloneOf(policy), bound: true, revision: req.GetRevision(), updatedAt: time.Now()}
	if entry != nil {
		newEntry.secrets = entry.secrets
	} else {
		newEntry.secrets = make(map[string]storedSecret)
	}
	if err := s.saveLocked(req.GetPodUid(), newEntry); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to persist binding: %v", err)
	}
	s.pods[req.GetPodUid()] = newEntry

	resp := &BindResponse{PodUid: req.GetPodUid(), Bound: true}
	if req.GetWait() {
		accStatus, missing := s.acceptanceLocked(req.GetPodUid())
		resp.Status = accStatus
		resp.MissingSecrets = missing
	}
	return resp, nil
}

// InjectSecrets replaces the whole set of named secrets for the pod UID.
// The request message is never logged, and secret bytes are copied into the
// store's own SecretBytes type whose formatting never reveals the values.
func (s *BindingStore) InjectSecrets(ctx context.Context, req *PodSecrets) (*InjectSecretsResponse, error) {
	if req == nil || req.GetPodUid() == "" {
		return nil, status.Error(codes.InvalidArgument, "pod_uid cannot be empty")
	}

	newSecrets := make(map[string]storedSecret, len(req.GetSecrets()))
	for k, v := range req.GetSecrets() {
		if v == nil {
			return nil, status.Errorf(codes.InvalidArgument, "secret %q cannot be nil", k)
		}
		var meta *SecretMetadata
		if v.GetMetadata() != nil {
			meta = proto.CloneOf(v.GetMetadata())
		}
		newSecrets[k] = storedSecret{
			value:    SecretBytes{value: bytes.Clone(v.GetValue())},
			metadata: meta,
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entry := s.pods[req.GetPodUid()]
	newEntry := &podEntry{secrets: newSecrets, updatedAt: time.Now()}
	if entry != nil {
		newEntry.identity = entry.identity
		newEntry.policy = entry.policy
		newEntry.bound = entry.bound
		newEntry.revision = entry.revision
	}
	if err := s.saveLocked(req.GetPodUid(), newEntry); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to persist secrets: %v", err)
	}
	s.pods[req.GetPodUid()] = newEntry

	resp := &InjectSecretsResponse{PodUid: req.GetPodUid()}
	if req.GetWait() {
		accStatus, missing := s.acceptanceLocked(req.GetPodUid())
		resp.Status = accStatus
		resp.MissingSecrets = missing
	}
	return resp, nil
}

// Unbind dissociates a pod UID, removing policy and secrets together.
// If the store is durable, removing the stored entry from disk must succeed
// before memory is cleared, so a failed write fails the call fail-closed.
func (s *BindingStore) Unbind(ctx context.Context, req *UnbindRequest) (*UnbindResponse, error) {
	if req == nil || req.GetPodUid() == "" {
		return nil, status.Error(codes.InvalidArgument, "pod_uid cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.dir != "" {
		if err := os.Remove(s.filePath(req.GetPodUid())); err != nil && !os.IsNotExist(err) {
			return nil, status.Errorf(codes.Internal, "failed to remove stored binding for pod %s: %v", req.GetPodUid(), err)
		}
	}
	delete(s.pods, req.GetPodUid())
	return &UnbindResponse{PodUid: req.GetPodUid(), Bound: false}, nil
}

// RemovePod removes a pod's policy and secrets from memory and from disk.
func (s *BindingStore) RemovePod(podUID string) {
	if podUID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removePodLocked(podUID)
}

func (s *BindingStore) removePodLocked(podUID string) {
	delete(s.pods, podUID)
	if s.dir != "" {
		if err := os.Remove(s.filePath(podUID)); err != nil && !os.IsNotExist(err) {
			log.Printf("failed to remove stored binding for pod %s: %v", podUID, err)
		}
	}
}

// DropExpiredAbsent removes stored bindings last updated before cutoff for pods
// where active(uid) returns false, returning the removed pod UIDs.
func (s *BindingStore) DropExpiredAbsent(cutoff time.Time, active func(string) bool) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var removed []string
	for uid, entry := range s.pods {
		if entry.updatedAt.Before(cutoff) && (active == nil || !active(uid)) {
			s.removePodLocked(uid)
			removed = append(removed, uid)
		}
	}
	sort.Strings(removed)
	return removed
}

// DropAbsent removes stored bindings for any pods not present in activeUIDs.
func (s *BindingStore) DropAbsent(activeUIDs []string) {
	active := make(map[string]bool, len(activeUIDs))
	for _, uid := range activeUIDs {
		active[uid] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for uid := range s.pods {
		if !active[uid] {
			delete(s.pods, uid)
		}
	}
	if s.dir != "" {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			log.Printf("failed to read binding store directory: %v", err)
			return
		}
		for _, d := range entries {
			if d.IsDir() || !strings.HasSuffix(d.Name(), bindingFileSuffix) {
				continue
			}
			uid, err := url.PathUnescape(strings.TrimSuffix(d.Name(), bindingFileSuffix))
			if err == nil && !active[uid] {
				if err := os.Remove(filepath.Join(s.dir, d.Name())); err != nil && !os.IsNotExist(err) {
					log.Printf("failed to remove stored binding file %s: %v", d.Name(), err)
				}
			}
		}
	}
}

func cloneSecretMetadata(secrets map[string]storedSecret) map[string]*SecretMetadata {
	if len(secrets) == 0 {
		return nil
	}
	out := make(map[string]*SecretMetadata, len(secrets))
	for k, v := range secrets {
		if v.metadata != nil {
			out[k] = proto.CloneOf(v.metadata)
		} else {
			out[k] = &SecretMetadata{}
		}
	}
	return out
}

// Get retrieves the current binding and status of a pod.
func (s *BindingStore) Get(ctx context.Context, req *GetRequest) (*GetResponse, error) {
	if req == nil || req.GetPodUid() == "" {
		return nil, status.Error(codes.InvalidArgument, "pod_uid cannot be empty")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.pods[req.GetPodUid()]
	if !ok {
		return &GetResponse{PodUid: req.GetPodUid(), Bound: false}, nil
	}
	if !entry.bound {
		return &GetResponse{
			PodUid:         req.GetPodUid(),
			Bound:          false,
			SecretMetadata: cloneSecretMetadata(entry.secrets),
		}, nil
	}

	accStatus, missing := s.acceptanceLocked(req.GetPodUid())
	return &GetResponse{
		PodUid:         req.GetPodUid(),
		Identity:       entry.identity,
		Policy:         proto.CloneOf(entry.policy),
		Bound:          true,
		Status:         accStatus,
		MissingSecrets: missing,
		Revision:       entry.revision,
		SecretMetadata: cloneSecretMetadata(entry.secrets),
	}, nil
}

// Policy returns the egress policy for a pod UID, or nil if the pod has no binding.
// Callers treat a nil policy as deny. Callers must not modify the returned policy.
func (s *BindingStore) Policy(podUID string) *EgressPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.pods[podUID]
	if !ok || !entry.bound {
		return nil
	}
	return entry.policy
}

// ValidateNamespaceDefaultPolicy validates an egress policy for use as a namespace default.
// Rules carrying replace_headers are rejected so secrets remain strictly per-pod.
func ValidateNamespaceDefaultPolicy(policy *EgressPolicy) error {
	errs := []error{policy.Validate()}
	for i, r := range policy.GetRules() {
		if len(r.GetHttp().GetEffects().GetReplaceHeaders()) > 0 || len(r.GetHttps().GetEffects().GetReplaceHeaders()) > 0 {
			errs = append(errs, fmt.Errorf("rules[%d]: replace_headers is not allowed in namespace default policy", i))
		}
	}
	return errors.Join(errs...)
}

// SetNamespaceDefault validates and stores a default egress policy for namespace.
// Rules with replace_headers are rejected so secrets remain strictly per-pod.
func (s *BindingStore) SetNamespaceDefault(namespace string, policy *EgressPolicy) error {
	if namespace == "" {
		return errors.New("namespace cannot be empty")
	}
	if err := ValidateNamespaceDefaultPolicy(policy); err != nil {
		return err
	}
	return s.setNamespaceDefault(namespace, policy)
}

func (s *BindingStore) setNamespaceDefault(namespace string, policy *EgressPolicy) error {
	cloned := proto.CloneOf(policy)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir != "" {
		if err := s.writeProtoAtomic(s.nsFilePath(namespace), cloned); err != nil {
			return fmt.Errorf("persisting namespace default for %s: %w", namespace, err)
		}
	}
	s.nsDefaults[namespace] = cloned
	return nil
}

// NamespaceDefault returns a copy of the default egress policy for namespace, or nil if unset.
func (s *BindingStore) NamespaceDefault(namespace string) *EgressPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return proto.CloneOf(s.nsDefaults[namespace])
}

// DeleteNamespaceDefault removes the default egress policy for namespace.
func (s *BindingStore) DeleteNamespaceDefault(namespace string) error {
	if namespace == "" {
		return errors.New("namespace cannot be empty")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir != "" {
		if err := os.Remove(s.nsFilePath(namespace)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing namespace default for %s: %w", namespace, err)
		}
	}
	delete(s.nsDefaults, namespace)
	return nil
}

// SetNamespaceDefaultPolicy implements PodBindServiceServer.
func (s *BindingStore) SetNamespaceDefaultPolicy(_ context.Context, req *SetNamespaceDefaultPolicyRequest) (*SetNamespaceDefaultPolicyResponse, error) {
	if req.GetNamespace() == "" {
		return nil, status.Error(codes.InvalidArgument, "namespace cannot be empty")
	}
	if err := ValidateNamespaceDefaultPolicy(req.GetPolicy()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := s.setNamespaceDefault(req.GetNamespace(), req.GetPolicy()); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to persist namespace default: %v", err)
	}
	return &SetNamespaceDefaultPolicyResponse{Namespace: req.GetNamespace()}, nil
}

// GetNamespaceDefaultPolicy implements PodBindServiceServer.
func (s *BindingStore) GetNamespaceDefaultPolicy(_ context.Context, req *GetNamespaceDefaultPolicyRequest) (*GetNamespaceDefaultPolicyResponse, error) {
	if req.GetNamespace() == "" {
		return nil, status.Error(codes.InvalidArgument, "namespace cannot be empty")
	}
	pol := s.NamespaceDefault(req.GetNamespace())
	return &GetNamespaceDefaultPolicyResponse{Namespace: req.GetNamespace(), Found: pol != nil, Policy: pol}, nil
}

// DeleteNamespaceDefaultPolicy implements PodBindServiceServer.
func (s *BindingStore) DeleteNamespaceDefaultPolicy(_ context.Context, req *DeleteNamespaceDefaultPolicyRequest) (*DeleteNamespaceDefaultPolicyResponse, error) {
	if req.GetNamespace() == "" {
		return nil, status.Error(codes.InvalidArgument, "namespace cannot be empty")
	}
	if err := s.DeleteNamespaceDefault(req.GetNamespace()); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to remove namespace default: %v", err)
	}
	return &DeleteNamespaceDefaultPolicyResponse{Namespace: req.GetNamespace()}, nil
}

// EffectivePolicy returns the merged egress policy for (podUID, namespace), or nil
// if neither exists. Per-pod rules precede namespace defaults so EgressPolicy.Match
// awards exact ties to the pod. Callers must not modify the returned policy.
func (s *BindingStore) EffectivePolicy(podUID, namespace string) *EgressPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nsPol := s.nsDefaults[namespace]
	entry, ok := s.pods[podUID]
	if !ok || !entry.bound {
		return nsPol
	}
	if nsPol == nil {
		return entry.policy
	}
	return &EgressPolicy{Rules: slices.Concat(entry.policy.GetRules(), nsPol.GetRules())}
}

// ResolveSecret resolves a named secret for the given pod UID.
func (s *BindingStore) ResolveSecret(podUID, name string) (SecretBytes, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.pods[podUID]
	if !ok {
		return SecretBytes{}, false
	}
	sec, ok := entry.secrets[name]
	if !ok {
		return SecretBytes{}, false
	}
	return sec.value, true
}

// Acceptance reports the acceptance status of a pod UID and any missing secret names.
// Accepted means the node holds the policy and every secret the policy names.
func (s *BindingStore) Acceptance(podUID string) (AcceptanceStatus, []string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.acceptanceLocked(podUID)
}

func (s *BindingStore) acceptanceLocked(podUID string) (AcceptanceStatus, []string) {
	entry, ok := s.pods[podUID]
	if !ok || !entry.bound || entry.policy == nil {
		return AcceptanceStatus_ACCEPTANCE_STATUS_PENDING, nil
	}

	var missing []string
	seen := make(map[string]bool)
	for _, rule := range entry.policy.GetRules() {
		var effects *HttpRuleEffects
		if rule.GetHttp() != nil {
			effects = rule.GetHttp().GetEffects()
		} else if rule.GetHttps() != nil {
			effects = rule.GetHttps().GetEffects()
		}
		if effects == nil {
			continue
		}
		for _, rh := range effects.GetReplaceHeaders() {
			if rh == nil {
				continue
			}
			name, err := parseCredentialURI(rh.GetCredentialUri())
			if err != nil || name == "" || seen[name] {
				continue
			}
			seen[name] = true
			if _, ok := entry.secrets[name]; !ok {
				missing = append(missing, name)
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return AcceptanceStatus_ACCEPTANCE_STATUS_PENDING, missing
	}
	return AcceptanceStatus_ACCEPTANCE_STATUS_ACCEPTED, nil
}
