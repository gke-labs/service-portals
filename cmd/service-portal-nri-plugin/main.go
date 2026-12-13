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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/gke-labs/service-portals/pkg/networking"
	"github.com/gke-labs/service-portals/pkg/portals"
	"k8s.io/klog/v2"
)

const (
	interceptLabelKey = "service-portal.gke.io/intercept"
	interceptLabelVal = "true"
)

type pluginConfig struct {
	socketPath     string
	pluginName     string
	pluginIndex    string
	proxyHost      string
	proxyHostV6    string
	proxyPort      string
	proxyHTTPSPort string
	proxyDNSPort   string
	adminURL       string
	caCertPath     string
}

type podNetworkState struct {
	hostInterface string
	podIP         string
	podIPv6       string
	isDualStack   bool
	runtimeClass  string
}

type syncWork struct {
	gen  uint64
	pods []*api.PodSandbox
	done chan struct{}
}

type portalPlugin struct {
	cfg          pluginConfig
	mu           sync.Mutex
	pods         map[string]podNetworkState
	activePods   map[string]portals.PodInfo
	pendingSync  map[string]struct{}
	syncGen      uint64
	syncCh       chan syncWork
	lastSyncDone chan struct{}
	podLocks     [64]sync.Mutex
	proxyMu      sync.Mutex
	runIptables  func([][]string) error
	runIp6tables func([][]string) error
	resolveNet   func(context.Context, *api.PodSandbox) (string, string, string, error)
}

func (p *portalPlugin) podLock(id string) *sync.Mutex {
	var h uint32 = 2166136261
	for i := 0; i < len(id); i++ {
		h = (h ^ uint32(id[i])) * 16777619
	}
	return &p.podLocks[h%uint32(len(p.podLocks))]
}

func envOrDefault(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func parseFlags() (pluginConfig, error) {
	var cfg pluginConfig

	flag.StringVar(&cfg.socketPath, "socket-path", envOrDefault("NRI_SOCKET_PATH", "/var/run/nri/nri.sock"), "Path to containerd NRI socket")
	flag.StringVar(&cfg.pluginName, "plugin-name", envOrDefault("NRI_PLUGIN_NAME", "service-portal"), "NRI plugin name")
	flag.StringVar(&cfg.pluginIndex, "plugin-index", envOrDefault("NRI_PLUGIN_INDEX", envOrDefault("NRI_PLUGIN_IDX", "01")), "NRI plugin index")
	flag.StringVar(&cfg.proxyHost, "proxy-host", envOrDefault("PROXY_HOST", ""), "Proxy destination host or node IP")
	flag.StringVar(&cfg.proxyHostV6, "proxy-host-v6", envOrDefault("PROXY_HOST_V6", ""), "Proxy destination IPv6 host or node IPv6")
	flag.StringVar(&cfg.proxyPort, "proxy-port", envOrDefault("PROXY_PORT", "8080"), "Proxy HTTP port")
	flag.StringVar(&cfg.proxyHTTPSPort, "proxy-https-port", envOrDefault("PROXY_HTTPS_PORT", "8443"), "Proxy HTTPS port")
	flag.StringVar(&cfg.proxyDNSPort, "proxy-dns-port", portals.ResolveDNSPort(""), "Proxy DNS port")
	flag.StringVar(&cfg.adminURL, "admin-url", envOrDefault("ADMIN_URL", "unix://"+portals.DefaultAdminSocketPath), "URL or unix domain socket of the node proxy admin server")
	flag.StringVar(&cfg.caCertPath, "ca-cert-path", envOrDefault("CA_CERT_PATH", "/etc/service-portal/ca/tls.crt"), "Host path to CA certificate bundle")
	flag.Parse()

	if strings.TrimSpace(cfg.proxyHost) == "" {
		return cfg, fmt.Errorf("missing required configuration: --proxy-host or PROXY_HOST must be set to the node proxy IP")
	}
	if net.ParseIP(strings.TrimSpace(cfg.proxyHost)) == nil {
		return cfg, fmt.Errorf("invalid proxy host IP %q", cfg.proxyHost)
	}
	cfg.proxyHost = strings.TrimSpace(cfg.proxyHost)

	cfg.proxyHostV6 = strings.TrimSpace(cfg.proxyHostV6)
	if cfg.proxyHostV6 == "" {
		cfg.proxyHostV6 = networking.DiscoverNodeIPv6()
	}

	if strings.TrimSpace(cfg.caCertPath) == "" {
		return cfg, fmt.Errorf("missing required configuration: --ca-cert-path or CA_CERT_PATH must be set")
	}

	return cfg, nil
}

func podID(pod *api.PodSandbox) string {
	if pod == nil {
		return "<nil>"
	}
	if pod.Namespace != "" && pod.Name != "" {
		return fmt.Sprintf("%s/%s", pod.Namespace, pod.Name)
	}
	if pod.Id != "" {
		return pod.Id
	}
	return "<unnamed>"
}

func (p *portalPlugin) matchesPod(pod *api.PodSandbox) bool {
	if pod == nil || pod.Labels == nil {
		return false
	}
	return pod.Labels[interceptLabelKey] == interceptLabelVal
}

func getRuntimeClass(pod *api.PodSandbox) string {
	if pod == nil {
		return ""
	}
	if pod.RuntimeHandler != "" {
		return pod.RuntimeHandler
	}
	return pod.Annotations["io.kubernetes.cri.runtime-handler"]
}

func isSupportedRuntime(runtimeClass string) bool {
	switch strings.ToLower(strings.TrimSpace(runtimeClass)) {
	case "", "runc", "gvisor", "runsc", "kata", "kata-qemu", "kata-clh", "kata-fc", "kata-containers":
		return true
	default:
		return false
	}
}

func (p *portalPlugin) validateRuntime(pod *api.PodSandbox) error {
	runtimeClass := getRuntimeClass(pod)
	if !isSupportedRuntime(runtimeClass) {
		return fmt.Errorf("unsupported runtime class %q for opted-in pod %s: refusing to start unprotected pod", runtimeClass, podID(pod))
	}
	return nil
}

func (p *portalPlugin) findHostInterface(ctx context.Context, pod *api.PodSandbox, netnsPath string) (string, string, error) {
	var ips []string
	if pod != nil {
		ips = pod.Ips
	}
	return networking.FindHostInterface(ctx, ips, netnsPath)
}

func (p *portalPlugin) findNetnsPath(pod *api.PodSandbox) (string, error) {
	if pod == nil || pod.Linux == nil {
		return "", fmt.Errorf("pod %s has no Linux configuration (no network namespace entry)", podID(pod))
	}

	var netnsPath string
	for _, ns := range pod.Linux.Namespaces {
		if ns.Type == "network" && ns.Path != "" {
			netnsPath = ns.Path
			break
		}
	}
	if netnsPath == "" {
		return "", fmt.Errorf("pod %s has no network namespace entry (hostNetwork pods cannot be intercepted)", podID(pod))
	}

	targetStat, err := os.Stat(netnsPath)
	if err != nil {
		return "", fmt.Errorf("stat netns path %s for pod %s: %w", netnsPath, podID(pod), err)
	}

	selfStat, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return "", fmt.Errorf("stat /proc/self/ns/net: %w", err)
	}
	if os.SameFile(selfStat, targetStat) {
		return "", fmt.Errorf("pod %s resolved netns %s matches plugin host network namespace; node chains must never be touched", podID(pod), netnsPath)
	}

	return netnsPath, nil
}

func buildHostNetfilterRules(isIPv6 bool, hostIface, proxyHost, proxyPort, proxyHTTPSPort, proxyDNSPort string) [][]string {
	if proxyDNSPort == "" {
		proxyDNSPort = portals.ResolveDNSPort("")
	}
	prChain := "PORTAL_PR_" + hostIface
	egChain := "PORTAL_EG_" + hostIface

	dest := func(p string) string { return net.JoinHostPort(proxyHost, p) }

	rules := [][]string{
		{"-t", "nat", "-N", prChain},
		{"-t", "nat", "-F", prChain},
		{"-t", "nat", "-D", "PREROUTING", "-i", hostIface, "-j", prChain},
		{"-t", "nat", "-I", "PREROUTING", "1", "-i", hostIface, "-j", prChain},
		{"-t", "nat", "-A", prChain, "-p", "tcp", "--dport", "80", "-j", "DNAT", "--to-destination", dest(proxyPort)},
		{"-t", "nat", "-A", prChain, "-p", "tcp", "--dport", "443", "-j", "DNAT", "--to-destination", dest(proxyHTTPSPort)},
		{"-t", "nat", "-A", prChain, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", dest(proxyDNSPort)},
		{"-t", "nat", "-A", prChain, "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", dest(proxyDNSPort)},

		{"-t", "filter", "-N", egChain},
		{"-t", "filter", "-F", egChain},
		{"-t", "filter", "-D", "INPUT", "-i", hostIface, "-j", egChain},
		{"-t", "filter", "-I", "INPUT", "1", "-i", hostIface, "-j", egChain},
		{"-t", "filter", "-D", "FORWARD", "-i", hostIface, "-j", egChain},
		{"-t", "filter", "-I", "FORWARD", "1", "-i", hostIface, "-j", egChain},
		{"-t", "filter", "-A", egChain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
	}

	if isIPv6 {
		// Allow PMTU and neighbor discovery from the pod (types 1-4, 133, 135, 136).
		// Router Advertisement (134) and Redirect (137) are dropped as a pod has no legitimate reason to send them.
		for _, icmpType := range []string{"1", "2", "3", "4", "133", "135", "136"} {
			rules = append(rules, []string{"-t", "filter", "-A", egChain, "-p", "ipv6-icmp", "--icmpv6-type", icmpType, "-j", "ACCEPT"})
		}
	}

	rules = append(rules,
		[]string{"-t", "filter", "-A", egChain, "-d", proxyHost, "-p", "tcp", "--dport", proxyPort, "-j", "ACCEPT"},
		[]string{"-t", "filter", "-A", egChain, "-d", proxyHost, "-p", "tcp", "--dport", proxyHTTPSPort, "-j", "ACCEPT"},
		[]string{"-t", "filter", "-A", egChain, "-d", proxyHost, "-p", "udp", "--dport", proxyDNSPort, "-j", "ACCEPT"},
		[]string{"-t", "filter", "-A", egChain, "-d", proxyHost, "-p", "tcp", "--dport", proxyDNSPort, "-j", "ACCEPT"},
	)

	rejectTarget := "icmp-port-unreachable"
	if isIPv6 {
		rejectTarget = "icmp6-port-unreachable"
	}
	rules = append(rules,
		[]string{"-t", "filter", "-A", egChain, "-p", "tcp", "-j", "REJECT", "--reject-with", rejectTarget},
		[]string{"-t", "filter", "-A", egChain, "-p", "udp", "-j", "REJECT", "--reject-with", rejectTarget},
		[]string{"-t", "filter", "-A", egChain, "-j", "REJECT", "--reject-with", rejectTarget},
	)

	return rules
}

func buildHostIptablesRules(hostIface, proxyHost, proxyPort, proxyHTTPSPort, proxyDNSPort string) [][]string {
	return buildHostNetfilterRules(false, hostIface, proxyHost, proxyPort, proxyHTTPSPort, proxyDNSPort)
}

func buildHostIp6tablesRules(hostIface, proxyHostV6, proxyPort, proxyHTTPSPort, proxyDNSPort string) [][]string {
	return buildHostNetfilterRules(true, hostIface, proxyHostV6, proxyPort, proxyHTTPSPort, proxyDNSPort)
}

func buildHostCleanupRules(hostIface string) [][]string {
	prChain := "PORTAL_PR_" + hostIface
	egChain := "PORTAL_EG_" + hostIface

	return [][]string{
		{"-t", "nat", "-D", "PREROUTING", "-i", hostIface, "-j", prChain},
		{"-t", "nat", "-F", prChain},
		{"-t", "nat", "-X", prChain},
		{"-t", "filter", "-D", "INPUT", "-i", hostIface, "-j", egChain},
		{"-t", "filter", "-D", "FORWARD", "-i", hostIface, "-j", egChain},
		{"-t", "filter", "-F", egChain},
		{"-t", "filter", "-X", egChain},
	}
}

func runNetfilter(bin string, ruleCmds [][]string) error {
	for _, args := range ruleCmds {
		cmd := exec.Command(bin, append([]string{"-w"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return nil
			}
			msg := string(out)
			if len(args) >= 3 {
				if args[2] == "-N" && strings.Contains(strings.ToLower(msg), "already exists") {
					continue
				}
				if (args[2] == "-D" || args[2] == "-F" || args[2] == "-X") && (strings.Contains(strings.ToLower(msg), "does not exist") ||
					strings.Contains(msg, "No chain/target/match by that name") ||
					strings.Contains(strings.ToLower(msg), "bad rule") ||
					strings.Contains(strings.ToLower(msg), "too many links")) {
					continue
				}
			}
			return fmt.Errorf("%s %v failed: %w (output: %s)", bin, args, err, out)
		}
	}
	return nil
}

func runIptables(ruleCmds [][]string) error {
	return runNetfilter("iptables", ruleCmds)
}

func runIp6tables(ruleCmds [][]string) error {
	return runNetfilter("ip6tables", ruleCmds)
}

func (p *portalPlugin) executeIptables(ruleCmds [][]string) error {
	if p.runIptables != nil {
		return p.runIptables(ruleCmds)
	}
	return runIptables(ruleCmds)
}

func (p *portalPlugin) executeIp6tables(ruleCmds [][]string) error {
	if p.runIp6tables != nil {
		return p.runIp6tables(ruleCmds)
	}
	if p.runIptables != nil {
		return p.runIptables(ruleCmds)
	}
	return runIp6tables(ruleCmds)
}

func (p *portalPlugin) installHostIptablesRules(hostIface string) error {
	rules := buildHostIptablesRules(hostIface, p.cfg.proxyHost, p.cfg.proxyPort, p.cfg.proxyHTTPSPort, p.cfg.proxyDNSPort)
	return p.executeIptables(rules)
}

func (p *portalPlugin) installHostIp6tablesRules(hostIface string) error {
	proxyHostV6 := p.cfg.proxyHostV6
	if proxyHostV6 == "" {
		proxyHostV6 = networking.DiscoverNodeIPv6()
	}
	if proxyHostV6 == "" {
		return errors.New("dual-stack pod but no IPv6 proxy address: set PROXY_HOST_V6")
	}
	rules := buildHostIp6tablesRules(hostIface, proxyHostV6, p.cfg.proxyPort, p.cfg.proxyHTTPSPort, p.cfg.proxyDNSPort)
	return p.executeIp6tables(rules)
}

func (p *portalPlugin) removeHostIptablesRules(hostIface string) error {
	rules := buildHostCleanupRules(hostIface)
	if err := p.executeIptables(rules); err != nil {
		return err
	}
	return p.executeIp6tables(rules)
}

func newAdminHTTPClient(adminURL string) (*http.Client, string, error) {
	if strings.HasPrefix(adminURL, "unix://") || (strings.HasPrefix(adminURL, "/") && !strings.HasPrefix(adminURL, "http")) {
		socketPath := strings.TrimPrefix(adminURL, "unix://")
		return &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
				},
			},
			Timeout: 2 * time.Second,
		}, "http://unix", nil
	}
	return &http.Client{Timeout: 2 * time.Second}, strings.TrimRight(adminURL, "/"), nil
}

func (p *portalPlugin) notifyPodUpdate(ctx context.Context, method, path string, payload any) error {
	if p.cfg.adminURL == "" {
		return nil
	}
	var data []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("marshal pod payload: %w", err)
		}
		data = b
	}
	client, baseURL, err := newAdminHTTPClient(p.cfg.adminURL)
	if err != nil {
		return fmt.Errorf("invalid admin URL %q: %w", p.cfg.adminURL, err)
	}
	url := baseURL + path
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		body, rErr := io.ReadAll(resp.Body)
		if rErr != nil {
			body = nil
		}
		if err := resp.Body.Close(); err != nil {
			klog.V(4).Infof("error closing response body: %v", err)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("admin server returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		return nil
	}
	return fmt.Errorf("failed to notify proxy at %s: %w", url, lastErr)
}

func buildPodInfo(pod *api.PodSandbox, state podNetworkState) portals.PodInfo {
	ips := pod.Ips
	if len(ips) == 0 {
		for _, ip := range []string{state.podIP, state.podIPv6} {
			if ip != "" {
				ips = append(ips, ip)
			}
		}
	}
	return portals.PodInfo{
		UID: pod.Uid, Namespace: pod.Namespace, Name: pod.Name,
		IPs: ips, Annotations: pod.Annotations, Labels: pod.Labels,
	}
}

func (p *portalPlugin) snapshotActivePods() []portals.PodInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	pods := make([]portals.PodInfo, 0, len(p.activePods))
	for _, pod := range p.activePods {
		pods = append(pods, pod)
	}
	return pods
}

func (p *portalPlugin) syncActivePodsSnapshot(ctx context.Context) error {
	p.proxyMu.Lock()
	defer p.proxyMu.Unlock()
	return p.notifyPodUpdate(ctx, http.MethodPut, "/api/v1/pods", p.snapshotActivePods())
}

func (p *portalPlugin) syncActivePodsWithProxy(ctx context.Context) {
	pods := p.snapshotActivePods()
	if len(pods) == 0 {
		return
	}

	client, baseURL, err := newAdminHTTPClient(p.cfg.adminURL)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/pods", nil)
	if err != nil {
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	var existing []*portals.PodInfo
	if err := json.NewDecoder(resp.Body).Decode(&existing); err != nil {
		if cErr := resp.Body.Close(); cErr != nil {
			klog.V(4).Infof("error closing response body: %v", cErr)
		}
		return
	}
	if err := resp.Body.Close(); err != nil {
		klog.V(4).Infof("error closing response body: %v", err)
	}

	if len(existing) < len(pods) {
		if err := p.syncActivePodsSnapshot(ctx); err != nil {
			klog.V(2).Infof("reconciliation sync to proxy failed: %v", err)
		}
	}
}

func (p *portalPlugin) startProxySyncLoop(ctx context.Context) {
	if p.cfg.adminURL == "" {
		return
	}
	ticker := time.NewTicker(2 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				p.syncActivePodsWithProxy(ctx)
			}
		}
	}()
}

func (p *portalPlugin) resolvePodNetwork(ctx context.Context, pod *api.PodSandbox) (string, string, string, error) {
	if p.resolveNet != nil {
		return p.resolveNet(ctx, pod)
	}
	netnsPath, err := p.findNetnsPath(pod)
	if err != nil {
		return "", "", "", fmt.Errorf("unable to determine netns path for pod %s: %w", podID(pod), err)
	}
	hostIface, _, err := p.findHostInterface(ctx, pod, netnsPath)
	if err != nil {
		return "", "", "", fmt.Errorf("unable to find host interface for pod %s: %w", podID(pod), err)
	}
	var ips []string
	if pod != nil {
		ips = pod.Ips
	}
	podIPv4, podIPv6, err := networking.DiscoverPodIPs(ctx, ips, netnsPath)
	if err != nil {
		return "", "", "", fmt.Errorf("discover pod IPs for %s: %w", podID(pod), err)
	}
	return hostIface, podIPv4, podIPv6, nil
}

func (p *portalPlugin) configurePod(ctx context.Context, pod *api.PodSandbox) error {
	log := klog.FromContext(ctx)
	log.Info("Configuring pod sandbox", "pod", podID(pod), "id", pod.Id)

	runtimeClass := getRuntimeClass(pod)
	if err := p.validateRuntime(pod); err != nil {
		return err
	}

	hostIface, podIPv4, podIPv6, err := p.resolvePodNetwork(ctx, pod)
	if err != nil {
		log.Error(err, "Failed to resolve pod network", "pod", podID(pod))
		return err
	}
	isDualStack := (podIPv6 != "")

	if err := p.installHostIptablesRules(hostIface); err != nil {
		return fmt.Errorf("install host iptables rules on %s for pod %s: %w", hostIface, podID(pod), err)
	}

	if isDualStack {
		if err := p.installHostIp6tablesRules(hostIface); err != nil {
			log.Error(err, "Failed to install host ip6tables rules", "pod", podID(pod), "hostIface", hostIface)
			return fmt.Errorf("install host ip6tables rules on %s for pod %s: %w", hostIface, podID(pod), err)
		}
	}

	p.mu.Lock()
	if p.pods == nil {
		p.pods = make(map[string]podNetworkState)
	}
	p.pods[pod.Id] = podNetworkState{
		hostInterface: hostIface,
		podIP:         podIPv4,
		podIPv6:       podIPv6,
		isDualStack:   isDualStack,
		runtimeClass:  runtimeClass,
	}
	p.mu.Unlock()

	log.Info("Successfully installed host-side netfilter rules for pod", "pod", podID(pod), "hostIface", hostIface, "podIPv4", podIPv4, "podIPv6", podIPv6, "dualStack", isDualStack, "runtimeClass", runtimeClass)
	return nil
}

func (p *portalPlugin) cleanupPod(ctx context.Context, pod *api.PodSandbox) error {
	if pod == nil {
		return nil
	}
	podMu := p.podLock(pod.Id)
	podMu.Lock()
	defer podMu.Unlock()
	return p.cleanupPodLocked(ctx, pod)
}

func (p *portalPlugin) cleanupPodLocked(ctx context.Context, pod *api.PodSandbox) error {
	log := klog.FromContext(ctx)

	p.mu.Lock()
	delete(p.pendingSync, pod.Id)
	state, found := p.pods[pod.Id]
	delete(p.pods, pod.Id)
	delete(p.activePods, pod.Uid)
	p.mu.Unlock()

	hostIface := state.hostInterface
	if !found {
		if iface, _, _, err := p.resolvePodNetwork(ctx, pod); err != nil {
			log.Error(err, "Could not resolve pod network during cleanup", "pod", podID(pod))
		} else {
			hostIface = iface
		}
	}

	if hostIface != "" {
		log.Info("Cleaning up host-side netfilter rules for pod", "pod", podID(pod), "hostIface", hostIface)
		if err := p.removeHostIptablesRules(hostIface); err != nil {
			return fmt.Errorf("clean up host netfilter rules on %s for pod %s: %w", hostIface, podID(pod), err)
		}
	}

	if pod.Uid != "" {
		p.proxyMu.Lock()
		err := p.notifyPodUpdate(ctx, http.MethodDelete, "/api/v1/pods/"+pod.Uid, nil)
		p.proxyMu.Unlock()
		if err != nil {
			log.Error(err, "Failed to unregister pod with proxy", "pod", podID(pod))
			return fmt.Errorf("unregister pod %s with proxy: %w", podID(pod), err)
		}
	}

	return nil
}

func (p *portalPlugin) StopPodSandbox(ctx context.Context, pod *api.PodSandbox) error {
	if !p.matchesPod(pod) {
		return nil
	}
	return p.cleanupPod(ctx, pod)
}

func (p *portalPlugin) RemovePodSandbox(ctx context.Context, pod *api.PodSandbox) error {
	if !p.matchesPod(pod) {
		return nil
	}
	return p.cleanupPod(ctx, pod)
}

func (p *portalPlugin) startReconcileLoop(ctx context.Context) {
	p.mu.Lock()
	if p.syncCh == nil {
		p.syncCh = make(chan syncWork, 1)
	}
	ch := p.syncCh
	p.mu.Unlock()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case work := <-ch:
				p.reconcilePods(ctx, work.gen, work.pods)
				close(work.done)
			}
		}
	}()
}

func (p *portalPlugin) isSyncGenCurrent(gen uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.syncGen == gen
}

func (p *portalPlugin) Synchronize(ctx context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	log := klog.FromContext(ctx)
	log.Info("Synchronize called", "pods", len(pods), "containers", len(containers))

	// Reconcile existing sandboxes asynchronously via the single background worker
	// so Synchronize never exceeds containerd's 2s NRI plugin request timeout.
	p.mu.Lock()
	defer p.mu.Unlock()

	p.syncGen++
	p.activePods = make(map[string]portals.PodInfo)
	p.pendingSync = make(map[string]struct{})
	var matched []*api.PodSandbox
	for _, pod := range pods {
		if !p.matchesPod(pod) {
			continue
		}
		matched = append(matched, pod)
		p.pendingSync[pod.Id] = struct{}{}
		if pod.Uid != "" && len(pod.Ips) > 0 && p.validateRuntime(pod) == nil {
			p.activePods[pod.Uid] = buildPodInfo(pod, podNetworkState{})
		}
	}
	if p.syncCh == nil {
		p.syncCh = make(chan syncWork, 1)
	}
	select {
	case prev := <-p.syncCh:
		close(prev.done)
	default:
	}
	p.lastSyncDone = nil
	if len(matched) > 0 {
		done := make(chan struct{})
		p.lastSyncDone = done
		p.syncCh <- syncWork{gen: p.syncGen, pods: matched, done: done}
	}
	return nil, nil
}

func (p *portalPlugin) reconcilePods(ctx context.Context, gen uint64, pods []*api.PodSandbox) {
	log := klog.FromContext(ctx)
	if ctx.Err() != nil || !p.isSyncGenCurrent(gen) {
		return
	}

	synced := len(p.snapshotActivePods()) > 0 && p.syncActivePodsSnapshot(ctx) == nil
	updated := false
	for _, pod := range pods {
		if ctx.Err() != nil || !p.isSyncGenCurrent(gen) {
			return
		}
		if p.reconcilePod(ctx, gen, pod) {
			updated = true
		}
	}

	if ctx.Err() == nil && p.isSyncGenCurrent(gen) && (updated || (!synced && len(p.snapshotActivePods()) > 0)) {
		if err := p.syncActivePodsSnapshot(ctx); err != nil {
			log.Error(err, "Failed to synchronize pods with proxy")
		}
	}
}

func (p *portalPlugin) reconcilePod(ctx context.Context, gen uint64, pod *api.PodSandbox) bool {
	log := klog.FromContext(ctx)
	podMu := p.podLock(pod.Id)
	podMu.Lock()
	defer podMu.Unlock()

	p.mu.Lock()
	_, pending := p.pendingSync[pod.Id]
	stale := p.syncGen != gen
	p.mu.Unlock()
	if stale || !pending {
		return false
	}

	log.Info("Synchronizing existing intercepted pod sandbox", "pod", podID(pod), "id", pod.Id)
	err := p.configurePod(ctx, pod)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.syncGen != gen {
		return false
	}
	delete(p.pendingSync, pod.Id)
	if err != nil {
		log.Error(err, "Error synchronizing rules for pod", "pod", podID(pod))
		_, existed := p.activePods[pod.Uid]
		delete(p.activePods, pod.Uid)
		return existed
	}
	if pod.Uid == "" {
		return false
	}
	_, existed := p.activePods[pod.Uid]
	p.activePods[pod.Uid] = buildPodInfo(pod, p.pods[pod.Id])
	return !existed
}

func (p *portalPlugin) RunPodSandbox(ctx context.Context, pod *api.PodSandbox) error {
	log := klog.FromContext(ctx)
	if !p.matchesPod(pod) {
		return nil
	}
	if err := p.validateRuntime(pod); err != nil {
		return err
	}

	podMu := p.podLock(pod.Id)
	podMu.Lock()
	defer podMu.Unlock()

	if err := p.configurePod(ctx, pod); err != nil {
		return err
	}

	p.mu.Lock()
	state := p.pods[pod.Id]
	p.mu.Unlock()

	info := buildPodInfo(pod, state)

	p.proxyMu.Lock()
	err := p.notifyPodUpdate(ctx, http.MethodPost, "/api/v1/pods", info)
	if err == nil && pod.Uid != "" {
		p.mu.Lock()
		if p.activePods == nil {
			p.activePods = make(map[string]portals.PodInfo)
		}
		p.activePods[pod.Uid] = info
		p.mu.Unlock()
	}
	p.proxyMu.Unlock()

	if err != nil {
		log.Error(err, "Failed to register pod with proxy", "pod", podID(pod))
		if cErr := p.cleanupPodLocked(ctx, pod); cErr != nil {
			log.Error(cErr, "Failed to cleanup pod after registration failure", "pod", podID(pod))
		}
		return fmt.Errorf("register pod %s with proxy: %w", podID(pod), err)
	}

	return nil
}

func (p *portalPlugin) CreateContainer(ctx context.Context, pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	if !p.matchesPod(pod) {
		return nil, nil, nil
	}

	if err := p.validateRuntime(pod); err != nil {
		return nil, nil, err
	}

	log := klog.FromContext(ctx)
	log.Info("Intercepting container creation", "pod", podID(pod), "container", ctr.Name)

	if _, err := os.Stat(p.cfg.caCertPath); err != nil {
		return nil, nil, fmt.Errorf("CA certificate bundle not found at %s: %w", p.cfg.caCertPath, err)
	}

	adjustment := &api.ContainerAdjustment{}
	adjustment.AddEnv("SSL_CERT_FILE", "/etc/service-portal/ca/tls.crt")
	adjustment.AddMount(&api.Mount{
		Destination: "/etc/service-portal/ca/tls.crt",
		Source:      p.cfg.caCertPath,
		Type:        "bind",
		Options:     []string{"rbind", "ro"},
	})
	log.Info("Injected CA cert mount and SSL_CERT_FILE into container", "container", ctr.Name, "caCertPath", p.cfg.caCertPath)

	return adjustment, nil, nil
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "init":
			runInitCommand(os.Args[2:])
			return
		case "bind-service":
			if err := runBindServiceCommand(context.Background(), os.Args[2:], os.Stdout, os.Stdin); err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	klog.InitFlags(nil)
	cfg, err := parseFlags()
	if err != nil {
		klog.Fatalf("Invalid configuration: %v", err)
	}

	p := &portalPlugin{
		cfg:        cfg,
		pods:       make(map[string]podNetworkState),
		activePods: make(map[string]portals.PodInfo),
	}

	s, err := stub.New(p,
		stub.WithPluginName(cfg.pluginName),
		stub.WithPluginIdx(cfg.pluginIndex),
		stub.WithSocketPath(cfg.socketPath),
	)
	if err != nil {
		klog.Fatalf("Failed to create NRI stub: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	p.startReconcileLoop(ctx)
	p.startProxySyncLoop(ctx)

	klog.Infof("Starting service-portal-nri-plugin (name=%s, index=%s, socket=%s, proxyHost=%s, adminURL=%s)...", cfg.pluginName, cfg.pluginIndex, cfg.socketPath, cfg.proxyHost, cfg.adminURL)
	if err := s.Run(ctx); err != nil {
		klog.Fatalf("NRI stub run failed: %v", err)
	}
}
