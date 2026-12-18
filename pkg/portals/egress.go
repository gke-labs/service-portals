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
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gke-labs/service-portals/pkg/dns"
	portalsv1 "github.com/gke-labs/service-portals/pkg/portals/v1"
	"github.com/gke-labs/service-portals/pkg/proxy"
	"github.com/gke-labs/service-portals/pkg/scoped"
	"golang.org/x/net/dns/dnsmessage"
	"google.golang.org/protobuf/types/known/durationpb"
)

var _ CertificateProvider = (*EgressHandler)(nil)
var _ dns.QueryEvaluator = (*EgressHandler)(nil)

// EgressHandler decides intercepted requests against the caller pod's bound egress policy.
type EgressHandler struct {
	podMap        *PodMap
	store         *portalsv1.BindingStore
	transport     http.RoundTripper
	signer        *proxy.CertSigner
	searchDomains []string // all entries from /etc/resolv.conf search line
	clusterDomain string   // cluster domain parsed from <namespace>.svc.<domain>
	podSearchRest string   // search suffix after namespace from entry 0, e.g. "svc.cluster.local"
	deduper       *refusalDeduper
	activity      *activityStore
}

func (h *EgressHandler) setActivityStore(activity *activityStore) { h.activity = activity }

// NewEgressHandler creates an EgressHandler that resolves caller pods via podMap,
// looks up egress policies and secrets in store, signs TLS certificates via signer,
// and forwards allowed traffic via transport.
func NewEgressHandler(podMap *PodMap, store *portalsv1.BindingStore, transport http.RoundTripper, signer *proxy.CertSigner) *EgressHandler {
	searches, clusterDomain, podSearchRest := parseResolvConf("/etc/resolv.conf")
	if podSearchRest == "" {
		log.Printf("Warning: /etc/resolv.conf search line has no cluster search entry (<namespace>.svc.<domain>); short in-cluster names will be refused")
	}
	return &EgressHandler{
		podMap:        podMap,
		store:         store,
		transport:     transport,
		signer:        signer,
		searchDomains: searches,
		clusterDomain: clusterDomain,
		podSearchRest: podSearchRest,
		deduper:       newRefusalDeduper(defaultMaxRefusalItems, defaultRefusalWindow),
	}
}

// parseResolvConf extracts the search list from a resolv.conf file and parses
// the cluster domain and per-pod search suffix.
//
// In Kubernetes (pkg/kubelet/network/dns/dns.go: (*Configurer).generateSearchesForDNSClusterFirst),
// kubelet generates the search list for ClusterFirst and ClusterFirstWithHostNet pods as:
//
//	[0]: <namespace>.svc.<clusterDomain>
//	[1]: svc.<clusterDomain>
//	[2]: <clusterDomain>
//	followed by the node's search domains.
//
// Because the node agent runs with dnsPolicy: ClusterFirstWithHostNet in its own namespace,
// entry 0 is <agentNamespace>.svc.<clusterDomain>. The cluster domain is extracted from
// entry 0, and the remainder after the namespace ("svc.<clusterDomain>") is saved to complete
// short in-cluster names for calling pods without hard-coding ".svc" or "cluster.local".
// If the search line contains no entry of the form <namespace>.svc.<domain>, no fallback
// is applied and short in-cluster names fail closed.
func parseResolvConf(path string) (searches []string, clusterDomain, podSearchRest string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && fields[0] == "search" {
			searches = fields[1:]
			break
		}
	}
	if len(searches) == 0 {
		return nil, "", ""
	}

	parts := strings.Split(searches[0], ".")
	if len(parts) >= 3 && parts[1] == "svc" {
		clusterDomain = strings.Join(parts[2:], ".")
		podSearchRest = strings.Join(parts[1:], ".")
	}
	return searches, clusterDomain, podSearchRest
}

// resolveUpstreamHost completes short or partly qualified in-cluster names with
// the calling pod's namespace and the cluster's search path, not the node agent's.
// Fully qualified and external names are unaffected.
//
// In Kubernetes (pkg/kubelet/network/dns/dns.go: (*Configurer).generateSearchesForDNSClusterFirst),
// kubelet generates the search list for ClusterFirst and ClusterFirstWithHostNet pods as:
//
//	<namespace>.svc.<clusterDomain>, svc.<clusterDomain>, <clusterDomain>, then host searches.
//
// Because the node agent runs with dnsPolicy: ClusterFirstWithHostNet, its own /etc/resolv.conf
// search list matches the calling pod's search list with only the namespace in the first entry
// differing. The suffix for a calling pod is derived by replacing the node agent's namespace in
// the first search entry with the calling pod's namespace.
//
// For single-label names (e.g. "backend"), only the calling pod's own namespace
// is tried: the rest of a pod's search path (and any node search domains) is
// deliberately not emulated, so a single-label name that is not a Service in the
// pod's namespace is refused. If the node agent's resolv.conf has no cluster search
// entry (<namespace>.svc.<domain>), single-label names are refused (fail closed).
//
// For TLS (https) upstreams reached by short name, setting outReq.URL.Host to the
// completed name means upstream TLS certificate verification validates against
// <name>.<namespace>.svc.<clusterDomain>, not <name>; the Host header the upstream
// sees is still what the pod sent. Keying outReq.URL.Host by the completed name
// ensures pooled connections are isolated per namespace and cannot be reused
// across pods in different namespaces.
func (h *EgressHandler) resolveUpstreamHost(targetHost string, pod *PodInfo) (string, error) {
	host := proxy.HostWithoutPort(targetHost)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return "", errors.New("empty host")
	}
	if net.ParseIP(host) != nil || host == "localhost" {
		return host, nil
	}

	if h.clusterDomain != "" {
		clusterSuffix := "." + h.clusterDomain
		if strings.HasSuffix(host, clusterSuffix) {
			return host, nil
		}
		if strings.HasSuffix(host, ".svc") {
			return host + clusterSuffix, nil
		}
	}

	if !strings.Contains(host, ".") {
		if pod == nil || pod.Namespace == "" {
			return "", errors.New("cannot resolve short name for caller: pod namespace unknown")
		}
		if h.podSearchRest == "" {
			return "", errors.New("cannot resolve short in-cluster name: no cluster search domain found in resolv.conf")
		}
		return host + "." + pod.Namespace + "." + h.podSearchRest, nil
	}

	return host, nil
}

// GetCertificate implements CertificateProvider to answer TLS handshakes with
// certificates signed by the pod-local CA when allowed by the caller pod's egress policy.
func (h *EgressHandler) GetCertificate(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if info == nil {
		return nil, errors.New("missing client hello info")
	}
	var clientAddr net.Addr
	if info.Conn != nil {
		clientAddr = info.Conn.RemoteAddr()
	}

	host := strings.TrimSpace(info.ServerName)
	cleanHost := strings.ToLower(strings.TrimSuffix(proxy.HostWithoutPort(host), "."))

	decision, pod, _ := h.evaluateHTTP(clientAddr, portalsv1.ProtocolHTTPS, cleanHost)
	switch decision {
	case httpDecisionHold:
		caller := podCaller(pod)
		remoteIP := clientIP(clientAddr)
		log.Printf("TLS handshake | Caller: %s (%s) | State: unbound | Action: drop", caller, remoteIP)
		dns.HoldConnection(info.Context(), info.Conn)
		return nil, fmt.Errorf("unbound pod (%s)", pod.UID)
	case httpDecisionRefuseUnknown:
		return nil, fmt.Errorf("unknown caller (%s)", clientIP(clientAddr))
	case httpDecisionRefuse:
		if cleanHost == "" {
			return nil, errors.New("missing server name in TLS handshake")
		}
		return nil, fmt.Errorf("access denied for caller %s: host %q not permitted by egress policy", podCaller(pod), cleanHost)
	case httpDecisionAllow:
		if h.signer == nil {
			return nil, errors.New("no CA configured to sign certificate")
		}
		return h.signer.GetCertificate(info)
	default:
		return nil, errors.New("access denied")
	}
}

const (
	defaultRefusalWindow   = 10 * time.Second
	defaultMaxRefusalItems = 1000
)

type refusalKey struct {
	caller string // pod UID or client IP
	name   string // normalized query host
	reason string // refusal reason
}

type refusalEntry struct {
	windowStart time.Time
	count       int
}

type refusalDeduper struct {
	mu       sync.Mutex
	capacity int
	window   time.Duration
	entries  map[refusalKey]refusalEntry
	now      func() time.Time
}

func newRefusalDeduper(capacity int, window time.Duration) *refusalDeduper {
	return &refusalDeduper{
		capacity: capacity,
		window:   window,
		entries:  make(map[refusalKey]refusalEntry),
		now:      time.Now,
	}
}

// record tracks a refusal for key. It returns whether the refusal should be logged
// and how many identical refusals were suppressed in the previous window.
// The suppressed count is reported on the next line for that key, so if the pod
// stops asking it is never reported. The first occurrence for a key is always logged.
func (d *refusalDeduper) record(key refusalKey) (bool, int) {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.now()

	if entry, ok := d.entries[key]; ok {
		if now.Sub(entry.windowStart) >= d.window {
			repeated := entry.count - 1
			d.entries[key] = refusalEntry{windowStart: now, count: 1}
			return true, repeated
		}
		entry.count++
		d.entries[key] = entry
		return false, 0
	}

	if len(d.entries) >= d.capacity {
		for k, e := range d.entries {
			if now.Sub(e.windowStart) >= d.window {
				delete(d.entries, k)
			}
		}
		if len(d.entries) >= d.capacity {
			clear(d.entries)
		}
	}
	d.entries[key] = refusalEntry{windowStart: now, count: 1}
	return true, 0
}

// isSearchExpansion reports whether host is an unlisted name produced by kubelet's ndots:5
// search-domain expansion of a base name that the pod's policy actually permits.
// It tests whether stripping one of the caller pod's expected search suffixes:
//  1. the pod's own first search entry (<namespace>.svc.<clusterDomain>),
//  2. the remaining search entries from the agent's /etc/resolv.conf (e.g. svc.<clusterDomain>),
//  3. the cluster domain itself (<clusterDomain>),
//
// produces a base name permitted by the policy.
// If stripping a valid search suffix yields a permitted base name, the refusal is expected
// resolver noise under ndots:5 and is logged at V(1).
// Real mismatches—where the base name is not in policy, or where the pod asks for an allowed
// short name qualified in a different namespace (e.g. backend.other-ns.svc.cluster.local)—do
// not match an allowed base name and remain logged at V(0).
func (h *EgressHandler) isSearchExpansion(pod *PodInfo, policy *portalsv1.EgressPolicy, host string) bool {
	if policy == nil {
		return false
	}
	cleanHost := strings.Trim(strings.ToLower(proxy.HostWithoutPort(host)), ".")
	check := func(sd string) bool {
		sd = strings.Trim(sd, ".")
		if sd != "" && strings.HasSuffix(cleanHost, "."+sd) {
			base := strings.TrimSuffix(cleanHost, "."+sd)
			return base != "" && (policy.CouldMatch(portalsv1.ProtocolHTTP, base) || policy.CouldMatch(portalsv1.ProtocolHTTPS, base))
		}
		return false
	}
	if pod != nil && pod.Namespace != "" && h.podSearchRest != "" {
		if check(pod.Namespace + "." + h.podSearchRest) {
			return true
		}
	}
	start := 0
	if h.podSearchRest != "" && len(h.searchDomains) > 0 {
		start = 1
	}
	for _, sd := range h.searchDomains[start:] {
		if check(sd) {
			return true
		}
	}
	return h.clusterDomain != "" && check(h.clusterDomain)
}

type httpDecision int

const (
	httpDecisionAllow httpDecision = iota
	httpDecisionHold
	httpDecisionRefuse
	httpDecisionRefuseUnknown
)

// evaluateHTTP decides what the proxy does with a caller and host for proto.
func (h *EgressHandler) evaluateHTTP(clientAddr net.Addr, proto portalsv1.Protocol, host string) (httpDecision, *PodInfo, *portalsv1.EgressPolicy) {
	pod, policy, err := h.resolveCaller(clientAddr)
	if err != nil {
		if pod == nil {
			return httpDecisionRefuseUnknown, nil, nil
		}
		return httpDecisionHold, pod, nil
	}

	cleanHost := proxy.HostWithoutPort(host)
	cleanHost = strings.TrimSuffix(strings.ToLower(cleanHost), ".")
	if cleanHost != "" && policy.CouldMatch(proto, cleanHost) {
		return httpDecisionAllow, pod, policy
	}

	return httpDecisionRefuse, pod, policy
}

// EvaluateQuery evaluates a DNS query for the caller at clientAddr in a single decision step,
// logging refused and dropped queries with source address, pod identity, query name, and reason.
func (h *EgressHandler) EvaluateQuery(ctx context.Context, host string, qtype dnsmessage.Type, clientAddr net.Addr) dns.QueryDecision {
	decision, pod, policy := h.evaluateHTTP(clientAddr, portalsv1.ProtocolHTTP, host)
	if decision == httpDecisionRefuse {
		decision, pod, policy = h.evaluateHTTP(clientAddr, portalsv1.ProtocolHTTPS, host)
	}

	switch decision {
	case httpDecisionAllow:
		h.recordDNS(pod, host, qtype, "allow", "")
		logger := scoped.Log(ctx)
		if logger.V(1).Enabled() {
			h.logDNSQuery(ctx, "dns query answered", host, qtype, clientAddr, pod, policy, "allowed by policy", "answered")
		}
		return dns.DecisionAllow
	case httpDecisionHold:
		h.recordDNS(pod, host, qtype, "drop", "pod has no policy")
		h.logDNSQuery(ctx, "dns query refused or dropped", host, qtype, clientAddr, pod, policy, "pod has no policy", "dropped")
		return dns.DecisionDrop
	case httpDecisionRefuseUnknown:
		// Where DNS genuinely differs: an unidentified caller is dropped for DNS but refused for HTTP.
		h.logDNSQuery(ctx, "dns query refused or dropped", host, qtype, clientAddr, pod, policy, "unknown caller", "dropped")
		return dns.DecisionDrop
	case httpDecisionRefuse:
		h.recordDNS(pod, host, qtype, "nxdomain", "name not in policy")
		h.logDNSQuery(ctx, "dns query refused or dropped", host, qtype, clientAddr, pod, policy, "name not in policy", "NXDOMAIN")
		return dns.DecisionNXDomain
	default:
		return dns.DecisionDrop
	}
}

func (h *EgressHandler) recordDNS(pod *PodInfo, host string, qtype dnsmessage.Type, action, reason string) {
	if h.activity != nil && pod != nil && pod.UID != "" {
		h.activity.Record(pod.UID, &portalsv1.ActivityEntry{
			Protocol: "dns", DnsName: strings.TrimSuffix(host, "."), DnsType: strings.TrimPrefix(qtype.String(), "Type"), Action: action, Reason: reason,
		})
	}
}

func (h *EgressHandler) logDNSQuery(ctx context.Context, msg, host string, qtype dnsmessage.Type, clientAddr net.Addr, pod *PodInfo, policy *portalsv1.EgressPolicy, reason, action string) {
	logger := scoped.Log(ctx)
	if h.isSearchExpansion(pod, policy, host) {
		logger = logger.V(1)
	}
	if !logger.Enabled() {
		return
	}

	podKey := ""
	if pod != nil {
		podKey = pod.UID
	} else if clientAddr != nil {
		podKey = clientIP(clientAddr)
	}

	cleanHost := strings.Trim(strings.ToLower(proxy.HostWithoutPort(host)), ".")
	shouldLog, repeated := h.deduper.record(refusalKey{
		caller: podKey,
		name:   cleanHost,
		reason: reason,
	})
	if !shouldLog {
		return
	}

	src := ""
	if clientAddr != nil {
		src = clientAddr.String()
	}
	args := []any{
		"source", src,
	}
	if pod != nil {
		args = append(args, "pod", podCaller(pod), "podUID", pod.UID)
	}
	args = append(args,
		"name", host,
		"type", strings.TrimPrefix(qtype.String(), "Type"),
		"reason", reason,
		"action", action,
	)
	if repeated > 0 {
		args = append(args, "repeated", repeated)
	}
	logger.Info(msg, args...)
}

// ServeHTTP decides an intercepted request from the caller pod's bound policy.
func (h *EgressHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	clientAddr := parseRemoteAddr(r.RemoteAddr)
	proto := portalsv1.ProtocolHTTP
	if r.TLS != nil {
		proto = portalsv1.ProtocolHTTPS
	}

	rw := &activityResponseWriter{ResponseWriter: w}
	var podUID string
	entry := &portalsv1.ActivityEntry{Protocol: string(proto), Method: r.Method, Url: requestURL(proto, r)}
	defer func() {
		if h.activity != nil && podUID != "" {
			entry.StatusCode, entry.ResponseBytes = int32(rw.status), rw.bytes
			if d := time.Since(start); d != 0 {
				entry.Duration = durationpb.New(d)
			}
			h.activity.Record(podUID, entry)
		}
	}()

	if r.Method == http.MethodConnect {
		if pod := h.lookupCaller(clientIP(clientAddr)); pod != nil {
			podUID = pod.UID
		}
		denyHTTP(rw, entry, "CONNECT not allowed", "CONNECT not allowed", http.StatusMethodNotAllowed)
		return
	}

	decision, pod, policy := h.evaluateHTTP(clientAddr, proto, r.Host)
	remoteIP := clientIP(clientAddr)

	switch decision {
	case httpDecisionRefuseUnknown:
		log.Printf("Request: %s %s | Caller: unknown (%s) | Action: denied", r.Method, r.Host, remoteIP)
		http.Error(w, "Access Denied: unknown caller", http.StatusForbidden)
	case httpDecisionHold:
		podUID, entry.Action, entry.Reason = pod.UID, "drop", "pod has no policy"
		log.Printf("Request: %s %s | Caller: %s (%s) | State: unbound | Action: drop", r.Method, r.Host, podCaller(pod), remoteIP)
		// Hold the request with no response until the client's connection closes
		// or the request is cancelled, so an unbound pod sees a timeout and retries
		// rather than receiving a 403. By the time ServeHTTP returns, the client has
		// gone, so no response is written.
		if ctx := r.Context(); ctx != nil && ctx.Done() != nil {
			<-ctx.Done()
		}
	case httpDecisionRefuse:
		podUID = pod.UID
		caller := podCaller(pod)
		targetHost, port, err := requestTarget(r)
		if err != nil {
			log.Printf("Request: %s %q | Caller: %s | Action: denied (invalid destination: %v)", r.Method, r.Host, caller, err)
			denyHTTP(rw, entry, "invalid destination", "Access Denied: invalid destination host or port", http.StatusForbidden)
			return
		}
		log.Printf("Request: %s %s:%d (proto: %s) | Caller: %s | Action: denied (no matching rule)", r.Method, targetHost, port, proto, caller)
		denyHTTP(rw, entry, "no matching rule", "Access Denied: request not allowed by egress policy", http.StatusForbidden)
	case httpDecisionAllow:
		podUID = pod.UID
		h.proxyAllowed(rw, r, proto, pod, policy, entry)
	}
}

func (h *EgressHandler) proxyAllowed(rw *activityResponseWriter, r *http.Request, proto portalsv1.Protocol, pod *PodInfo, policy *portalsv1.EgressPolicy, entry *portalsv1.ActivityEntry) {
	caller := podCaller(pod)
	targetHost, port, err := requestTarget(r)
	if err != nil {
		log.Printf("Request: %s %q | Caller: %s | Action: denied (invalid destination: %v)", r.Method, r.Host, caller, err)
		denyHTTP(rw, entry, "invalid destination", "Access Denied: invalid destination host or port", http.StatusForbidden)
		return
	}
	rule := policy.Match(proto, targetHost, port)
	if rule == nil {
		log.Printf("Request: %s %s:%d (proto: %s) | Caller: %s | Action: denied (no matching rule)", r.Method, targetHost, port, proto, caller)
		denyHTTP(rw, entry, "no matching rule", "Access Denied: request not allowed by egress policy", http.StatusForbidden)
		return
	}
	backendURL, err := rule.BackendURL()
	if err != nil {
		log.Printf("Request: %s %s:%d | Caller: %s | Action: denied (invalid backend URL: %v)", r.Method, targetHost, port, caller, err)
		denyHTTP(rw, entry, "invalid backend URL", "Access Denied: invalid backend URL", http.StatusForbidden)
		return
	}
	dialScheme, dialHost := string(proto), ""
	if backendURL != nil {
		entry.BackendUrl, dialScheme, dialHost = backendURL.String(), backendURL.Scheme, backendURL.Host
	} else {
		resolvedHost, err := h.resolveUpstreamHost(targetHost, pod)
		if err != nil {
			log.Printf("Request: %s %s:%d | Caller: %s | Action: denied (resolve error: %v)", r.Method, targetHost, port, caller, err)
			denyHTTP(rw, entry, "resolve error", "Access Denied: cannot resolve host for caller", http.StatusForbidden)
			return
		}
		dialHost = net.JoinHostPort(resolvedHost, strconv.Itoa(int(port)))
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI, outReq.URL.Scheme, outReq.URL.Host, outReq.Host = "", dialScheme, dialHost, r.Host
	if err := rule.ApplyEffects(outReq.Header, func(name string) ([]byte, error) {
		if sec, ok := h.store.ResolveSecret(pod.UID, name); ok {
			return sec.Bytes(), nil
		}
		return nil, fmt.Errorf("secret %q not found", name)
	}); err != nil {
		log.Printf("Request: %s %s:%d | Caller: %s | Action: denied (effects error: %v)", r.Method, targetHost, port, caller, err)
		denyHTTP(rw, entry, "effects error", "Access Denied: error applying egress effects", http.StatusForbidden)
		return
	}
	if backendURL != nil {
		log.Printf("Request: %s %s:%d | Caller: %s | Action: proxy (backend: %s://%s)", r.Method, targetHost, port, caller, dialScheme, dialHost)
	} else {
		log.Printf("Request: %s %s:%d | Caller: %s | Action: proxy", r.Method, targetHost, port, caller)
	}
	entry.Action = "allow"
	stripped := proxy.Forward(rw, outReq, h.transport)
	if rw.status == 0 {
		// proxy.Forward writes a status on every path except a hijacked 101 upgrade.
		rw.status = http.StatusSwitchingProtocols
	}
	if backendURL != nil {
		entry.Metadata = portalMetadata(stripped)
	}
}

func denyHTTP(rw *activityResponseWriter, entry *portalsv1.ActivityEntry, reason, msg string, code int) {
	entry.Action, entry.Reason = "deny", reason
	http.Error(rw, msg, code)
}

type activityResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *activityResponseWriter) WriteHeader(code int) {
	if w.status == 0 && (code < 100 || code >= 200 || code == http.StatusSwitchingProtocols) {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *activityResponseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *activityResponseWriter) Flush() {
	if err := http.NewResponseController(w.ResponseWriter).Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		log.Printf("Error flushing response: %v", err)
	}
}

func (w *activityResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func requestURL(proto portalsv1.Protocol, r *http.Request) string {
	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	if r.Method == http.MethodConnect || r.URL == nil {
		if host == "" {
			host = r.RequestURI
		}
		if host == "" {
			return ""
		}
		return string(proto) + "://" + host
	}
	u := *r.URL
	u.Scheme, u.Host = string(proto), host
	return u.String()
}

func portalMetadata(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	meta := make(map[string]string, len(h))
	for k, vv := range h {
		if len(vv) > 0 {
			meta[k] = strings.Join(vv, ", ")
		}
	}
	return meta
}

func (h *EgressHandler) resolveCaller(addr net.Addr) (*PodInfo, *portalsv1.EgressPolicy, error) {
	remoteIP := clientIP(addr)
	pod := h.lookupCaller(remoteIP)
	if pod == nil {
		return nil, nil, fmt.Errorf("unknown caller (%s)", remoteIP)
	}

	var policy *portalsv1.EgressPolicy
	if h.store != nil {
		policy = h.store.Policy(pod.UID)
	}
	if policy == nil {
		return pod, nil, fmt.Errorf("unbound pod (%s)", pod.UID)
	}
	return pod, policy, nil
}

func parseRemoteAddr(remoteAddr string) net.Addr {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return nil
	}
	return net.TCPAddrFromAddrPort(ap)
}

func clientIP(addr net.Addr) string {
	if a, ok := addr.(interface{ AddrPort() netip.AddrPort }); ok {
		ip := a.AddrPort().Addr().Unmap()
		if ip.IsValid() {
			return ip.String()
		}
	}
	return ""
}

func (h *EgressHandler) lookupCaller(ip string) *PodInfo {
	if h.podMap == nil {
		return nil
	}
	if pod, ok := h.podMap.GetPodByIP(ip); ok && pod != nil && pod.UID != "" {
		return pod
	}
	return nil
}

func podCaller(pod *PodInfo) string {
	if pod.Namespace != "" && pod.Name != "" {
		return pod.Namespace + "/" + pod.Name
	}
	return pod.UID
}

func requestTarget(r *http.Request) (string, int32, error) {
	if r.Host == "" {
		return "", 0, errors.New("missing host")
	}
	var hostname string
	var port int32
	if hStr, pStr, err := net.SplitHostPort(r.Host); err == nil {
		p, err := strconv.ParseUint(pStr, 10, 16)
		if err != nil || p == 0 {
			return "", 0, errors.New("invalid port")
		}
		hostname, port = hStr, int32(p)
	} else {
		hostname = r.Host
		if strings.HasPrefix(hostname, "[") && strings.HasSuffix(hostname, "]") {
			hostname = hostname[1 : len(hostname)-1]
		}
		if strings.Contains(hostname, ":") && net.ParseIP(hostname) == nil {
			return "", 0, errors.New("invalid host")
		}
		if r.TLS != nil {
			port = 443
		} else {
			port = 80
		}
	}
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if hostname == "" {
		return "", 0, errors.New("empty host")
	}
	return hostname, port, nil
}
