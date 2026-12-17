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

var (
	errNoNetnsEntry  = errors.New("no network namespace entry")
	errNetnsNotFound = errors.New("network namespace not found")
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

type portalPlugin struct {
	cfg          pluginConfig
	mu           sync.Mutex
	netfilterMu  sync.Mutex
	pods         map[string]podNetworkState
	activePods   map[string]portals.PodInfo
	runIptables  func([][]string) error
	runIp6tables func([][]string) error
	hostLinksFn  func(context.Context) (map[string]string, error)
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
	case "", "runc", "gvisor", "runsc", "kata", "kata-qemu", "kata-clh", "kata-fc", "kata-containers",
		"kata-qemu-runtime-rs", "kata-clh-runtime-rs", "kata-dragonball":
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

func networkNamespacePath(pod *api.PodSandbox) string {
	if pod == nil || pod.Linux == nil {
		return ""
	}
	for _, ns := range pod.Linux.Namespaces {
		if ns != nil && ns.Type == "network" && ns.Path != "" {
			return ns.Path
		}
	}
	return ""
}

func (p *portalPlugin) findNetnsPath(pod *api.PodSandbox) (string, error) {
	if pod == nil || pod.Linux == nil {
		return "", fmt.Errorf("pod %s has no Linux configuration (%w)", podID(pod), errNoNetnsEntry)
	}

	netnsPath := networkNamespacePath(pod)
	if netnsPath == "" {
		return "", fmt.Errorf("pod %s has %w (hostNetwork pods cannot be intercepted)", podID(pod), errNoNetnsEntry)
	}

	targetStat, err := os.Stat(netnsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("stat netns path %s for pod %s (%w): %w", netnsPath, podID(pod), errNetnsNotFound, err)
		}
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

// shouldSkipStaleSandbox reports whether a network resolution error during
// Synchronize indicates a stopped, failed, or tearing-down sandbox without a
// live network namespace (Pid == 0 and no running/paused containers). Live
// hostNetwork pods, pods pointing at the host netns, and live pods with a
// missing netns path remain fail-closed.
func shouldSkipStaleSandbox(pod *api.PodSandbox, runningCtrs int, err error) bool {
	if pod == nil || pod.Pid != 0 || runningCtrs != 0 {
		return false
	}
	return errors.Is(err, errNoNetnsEntry) || errors.Is(err, errNetnsNotFound)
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

// parseIptablesSaveRules counts existing "-A ..." rules per table from an
// iptables-save / ip6tables-save snapshot so restore batches know which jump
// rules already exist without spawning per-rule iptables -C subprocesses.
func parseIptablesSaveRules(snapshot string) map[string]map[string]int {
	counts := make(map[string]map[string]int)
	var table string
	for _, line := range strings.Split(snapshot, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "*"):
			table = line[1:]
		case line == "COMMIT":
			table = ""
		case table != "" && strings.HasPrefix(line, "-A "):
			if counts[table] == nil {
				counts[table] = make(map[string]int)
			}
			counts[table][line]++
		}
	}
	return counts
}

type restoreTable struct {
	name       string
	chains     []string
	seenChains map[string]bool
	jumps      []string
	rules      []string
}

// buildNetfilterRestoreInput converts per-command rules into a single
// iptables-restore --noflush payload covering all tables. With --noflush,
// declaring :<chain> - [0:0] creates or atomically flushes each user chain
// within the commit (eliminating the empty-chain window during reconciliation)
// without disturbing host built-in chains. Jump deletions (-D) are emitted only
// for jumps observed in existingRules (and ordered ahead of -A appends) so
// jump replacement is atomic, idempotent, and self-healing across duplicates.
func buildNetfilterRestoreInput(ruleCmds [][]string, existingRules map[string]map[string]int) (string, error) {
	var tables []*restoreTable
	byName := make(map[string]*restoreTable)

	getTable := func(name string) *restoreTable {
		if t, ok := byName[name]; ok {
			return t
		}
		t := &restoreTable{name: name, seenChains: make(map[string]bool)}
		byName[name] = t
		tables = append(tables, t)
		return t
	}

	for _, args := range ruleCmds {
		if len(args) < 4 || args[0] != "-t" {
			return "", fmt.Errorf("unexpected netfilter rule format: %v", args)
		}
		table := getTable(args[1])
		switch args[2] {
		case "-N":
			if !table.seenChains[args[3]] {
				table.seenChains[args[3]] = true
				table.chains = append(table.chains, fmt.Sprintf(":%s - [0:0]", args[3]))
			}
		case "-F":
			// :<chain> - [0:0] with --noflush flushes an existing user chain atomically.
		case "-D":
			spec := strings.Join(args[3:], " ")
			for range existingRules[table.name]["-A "+spec] {
				table.jumps = append(table.jumps, "-D "+spec)
			}
		case "-I":
			table.jumps = append(table.jumps, strings.Join(args[2:], " "))
		default:
			table.rules = append(table.rules, strings.Join(args[2:], " "))
		}
	}

	var b strings.Builder
	for _, t := range tables {
		fmt.Fprintf(&b, "*%s\n", t.name)
		for _, section := range [][]string{t.chains, t.jumps, t.rules} {
			for _, line := range section {
				b.WriteString(line)
				b.WriteByte('\n')
			}
		}
		b.WriteString("COMMIT\n")
	}
	return b.String(), nil
}

// runNetfilterRestore applies ruleCmds in a single atomic restore commit using
// one saveBin snapshot to determine existing jump rules. Missing or failing
// binaries fail closed.
func runNetfilterRestore(saveBin, restoreBin string, ruleCmds [][]string) error {
	if len(ruleCmds) == 0 {
		return nil
	}
	saveOut, err := exec.Command(saveBin).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %w (output: %s)", saveBin, err, strings.TrimSpace(string(saveOut)))
	}
	input, err := buildNetfilterRestoreInput(ruleCmds, parseIptablesSaveRules(string(saveOut)))
	if err != nil {
		return err
	}
	if input == "" {
		return nil
	}
	cmd := exec.Command(restoreBin, "--noflush", "-w")
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s --noflush -w failed: %w (output: %s)", restoreBin, err, strings.TrimSpace(string(out)))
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

func buildBatchHostRules(hostIfaces []string, build func(string) [][]string) [][]string {
	var rules [][]string
	seen := make(map[string]bool, len(hostIfaces))
	for _, hostIface := range hostIfaces {
		if seen[hostIface] {
			continue
		}
		seen[hostIface] = true
		rules = append(rules, build(hostIface)...)
	}
	return rules
}

func (p *portalPlugin) installHostIptablesRules(hostIfaces ...string) error {
	rules := buildBatchHostRules(hostIfaces, func(hostIface string) [][]string {
		return buildHostIptablesRules(hostIface, p.cfg.proxyHost, p.cfg.proxyPort, p.cfg.proxyHTTPSPort, p.cfg.proxyDNSPort)
	})
	if len(rules) == 0 {
		return nil
	}
	if p.runIptables != nil {
		return p.runIptables(rules)
	}
	p.netfilterMu.Lock()
	defer p.netfilterMu.Unlock()
	return runNetfilterRestore("iptables-save", "iptables-restore", rules)
}

func (p *portalPlugin) installHostIp6tablesRules(hostIfaces ...string) error {
	if len(hostIfaces) == 0 {
		return nil
	}
	proxyHostV6 := p.cfg.proxyHostV6
	if proxyHostV6 == "" {
		proxyHostV6 = networking.DiscoverNodeIPv6()
	}
	if proxyHostV6 == "" {
		return errors.New("dual-stack pod but no IPv6 proxy address: set PROXY_HOST_V6")
	}
	rules := buildBatchHostRules(hostIfaces, func(hostIface string) [][]string {
		return buildHostIp6tablesRules(hostIface, proxyHostV6, p.cfg.proxyPort, p.cfg.proxyHTTPSPort, p.cfg.proxyDNSPort)
	})
	if p.runIp6tables != nil {
		return p.runIp6tables(rules)
	}
	if p.runIptables != nil {
		return p.runIptables(rules)
	}
	p.netfilterMu.Lock()
	defer p.netfilterMu.Unlock()
	return runNetfilterRestore("ip6tables-save", "ip6tables-restore", rules)
}

func (p *portalPlugin) removeHostIptablesRules(hostIface string) error {
	p.netfilterMu.Lock()
	defer p.netfilterMu.Unlock()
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

func (p *portalPlugin) syncActivePodsWithProxy(ctx context.Context) {
	p.mu.Lock()
	if len(p.activePods) == 0 {
		p.mu.Unlock()
		return
	}
	pods := make([]portals.PodInfo, 0, len(p.activePods))
	for _, pod := range p.activePods {
		pods = append(pods, pod)
	}
	p.mu.Unlock()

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
		if err := p.notifyPodUpdate(ctx, http.MethodPut, "/api/v1/pods", pods); err != nil {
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

func buildPodInfo(pod *api.PodSandbox, state podNetworkState) portals.PodInfo {
	var ips []string
	if len(pod.Ips) > 0 {
		ips = pod.Ips
	} else {
		if state.podIP != "" {
			ips = append(ips, state.podIP)
		}
		if state.podIPv6 != "" {
			ips = append(ips, state.podIPv6)
		}
	}
	return portals.PodInfo{
		UID:         pod.Uid,
		Namespace:   pod.Namespace,
		Name:        pod.Name,
		IPs:         ips,
		Annotations: pod.Annotations,
		Labels:      pod.Labels,
	}
}

func (p *portalPlugin) resolvePodNetwork(ctx context.Context, pod *api.PodSandbox, hostLinks map[string]string) (podNetworkState, error) {
	log := klog.FromContext(ctx)
	runtimeClass := getRuntimeClass(pod)
	if err := p.validateRuntime(pod); err != nil {
		return podNetworkState{}, err
	}

	netnsPath, err := p.findNetnsPath(pod)
	if err != nil {
		return podNetworkState{}, fmt.Errorf("unable to determine netns path for pod %s: %w", podID(pod), err)
	}

	hostIface, err := networking.FindHostInterface(ctx, netnsPath, hostLinks)
	if err != nil {
		return podNetworkState{}, fmt.Errorf("unable to find host interface for pod %s: %w", podID(pod), err)
	}

	var ips []string
	if pod != nil {
		ips = pod.Ips
	}
	podIPv4, podIPv6, err := networking.DiscoverPodIPs(ctx, ips, netnsPath, p.cfg.proxyHostV6 != "")
	if err != nil {
		log.Error(err, "Failed to discover pod IPs", "pod", podID(pod))
		return podNetworkState{}, fmt.Errorf("discover pod IPs for %s: %w", podID(pod), err)
	}

	return podNetworkState{
		hostInterface: hostIface,
		podIP:         podIPv4,
		podIPv6:       podIPv6,
		isDualStack:   podIPv6 != "",
		runtimeClass:  runtimeClass,
	}, nil
}

func (p *portalPlugin) configurePod(ctx context.Context, pod *api.PodSandbox) error {
	log := klog.FromContext(ctx)
	log.Info("Configuring pod sandbox", "pod", podID(pod), "id", pod.Id)

	state, err := p.resolvePodNetwork(ctx, pod, nil)
	if err != nil {
		return err
	}

	if err := p.installHostIptablesRules(state.hostInterface); err != nil {
		return fmt.Errorf("install host iptables rules on %s for pod %s: %w", state.hostInterface, podID(pod), err)
	}

	if state.isDualStack {
		if err := p.installHostIp6tablesRules(state.hostInterface); err != nil {
			log.Error(err, "Failed to install host ip6tables rules", "pod", podID(pod), "hostIface", state.hostInterface)
			return fmt.Errorf("install host ip6tables rules on %s for pod %s: %w", state.hostInterface, podID(pod), err)
		}
	}

	p.mu.Lock()
	p.pods[pod.Id] = state
	p.mu.Unlock()

	log.Info("Successfully installed host-side netfilter rules for pod", "pod", podID(pod), "hostIface", state.hostInterface, "podIPv4", state.podIP, "podIPv6", state.podIPv6, "dualStack", state.isDualStack, "runtimeClass", state.runtimeClass)
	return nil
}

func (p *portalPlugin) cleanupPod(ctx context.Context, pod *api.PodSandbox) error {
	log := klog.FromContext(ctx)
	if pod == nil {
		return nil
	}

	p.mu.Lock()
	state, found := p.pods[pod.Id]
	if found {
		delete(p.pods, pod.Id)
	}
	delete(p.activePods, pod.Uid)
	p.mu.Unlock()

	var hostIface string
	if found {
		hostIface = state.hostInterface
	} else {
		netnsPath, err := p.findNetnsPath(pod)
		if err != nil {
			log.Error(err, "Could not resolve netns path during cleanup", "pod", podID(pod))
		} else {
			iface, err := networking.FindHostInterface(ctx, netnsPath, nil)
			if err != nil {
				log.Error(err, "Could not find host interface during cleanup", "pod", podID(pod))
			} else {
				hostIface = iface
			}
		}
	}

	if hostIface != "" {
		log.Info("Cleaning up host-side netfilter rules for pod", "pod", podID(pod), "hostIface", hostIface)
		if err := p.removeHostIptablesRules(hostIface); err != nil {
			return fmt.Errorf("clean up host netfilter rules on %s for pod %s: %w", hostIface, podID(pod), err)
		}
	}

	if pod.Uid != "" {
		if err := p.notifyPodUpdate(ctx, http.MethodDelete, "/api/v1/pods/"+pod.Uid, nil); err != nil {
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

func (p *portalPlugin) getHostLinks(ctx context.Context) (map[string]string, error) {
	if p.hostLinksFn != nil {
		return p.hostLinksFn(ctx)
	}
	return networking.ListHostLinks(ctx)
}

func (p *portalPlugin) Synchronize(ctx context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	log := klog.FromContext(ctx)
	log.Info("Synchronize called", "pods", len(pods), "containers", len(containers))

	type resolvedPod struct {
		pod   *api.PodSandbox
		state podNetworkState
	}

	runningContainers := make(map[string]int, len(containers))
	for _, ctr := range containers {
		if ctr != nil && (ctr.State == api.ContainerState_CONTAINER_RUNNING || ctr.State == api.ContainerState_CONTAINER_PAUSED) {
			runningContainers[ctr.PodSandboxId]++
		}
	}

	var syncErrors []error
	var resolved []resolvedPod
	var v4Ifaces []string
	var v6Ifaces []string
	var hostLinks map[string]string

	p.mu.Lock()
	p.activePods = make(map[string]portals.PodInfo)
	p.mu.Unlock()

	for _, pod := range pods {
		if !p.matchesPod(pod) {
			continue
		}
		// Snapshot host "ip -o link show" once per Synchronize batch so all
		// matched pods resolve their veth interface from a single host link query.
		if hostLinks == nil {
			var err error
			hostLinks, err = p.getHostLinks(ctx)
			if err != nil {
				log.Error(err, "Failed to list host network interfaces during Synchronize")
				return nil, fmt.Errorf("list host network interfaces: %w", err)
			}
		}
		log.Info("Synchronizing existing intercepted pod sandbox", "pod", podID(pod), "id", pod.Id)
		state, err := p.resolvePodNetwork(ctx, pod, hostLinks)
		if err != nil {
			runningCtrs := runningContainers[pod.Id]
			logFields := []any{
				"pod", podID(pod), "id", pod.Id, "pid", pod.Pid, "ipCount", len(pod.Ips),
				"hasNetns", networkNamespacePath(pod) != "", "runtimeHandler", getRuntimeClass(pod),
				"runningContainers", runningCtrs,
			}
			if shouldSkipStaleSandbox(pod, runningCtrs, err) {
				log.Info("Skipping stopped or stale pod sandbox without live network namespace during Synchronize",
					append(logFields, "reason", err.Error())...)
				continue
			}
			log.Error(err, "Error synchronizing rules for pod", logFields...)
			syncErrors = append(syncErrors, fmt.Errorf("pod %s: %w", podID(pod), err))
			continue
		}
		resolved = append(resolved, resolvedPod{pod: pod, state: state})
		v4Ifaces = append(v4Ifaces, state.hostInterface)
		if state.isDualStack {
			v6Ifaces = append(v6Ifaces, state.hostInterface)
		}
	}

	// Apply all matched pods in a single iptables-restore (and ip6tables-restore) commit
	// so Synchronize stays O(1) forks and completes synchronously within containerd's 2s timeout.
	if len(v4Ifaces) > 0 {
		if err := p.installHostIptablesRules(v4Ifaces...); err != nil {
			log.Error(err, "Failed to install host iptables rules batch", "pods", len(v4Ifaces))
			return nil, fmt.Errorf("install host iptables rules batch: %w", err)
		}
	}
	if len(v6Ifaces) > 0 {
		if err := p.installHostIp6tablesRules(v6Ifaces...); err != nil {
			log.Error(err, "Failed to install host ip6tables rules batch", "pods", len(v6Ifaces))
			return nil, fmt.Errorf("install host ip6tables rules batch: %w", err)
		}
	}

	var syncedPods []portals.PodInfo
	p.mu.Lock()
	for _, rp := range resolved {
		p.pods[rp.pod.Id] = rp.state
		info := buildPodInfo(rp.pod, rp.state)
		p.activePods[rp.pod.Uid] = info
		syncedPods = append(syncedPods, info)
	}
	p.mu.Unlock()

	if len(syncedPods) > 0 {
		if err := p.notifyPodUpdate(ctx, http.MethodPut, "/api/v1/pods", syncedPods); err != nil {
			log.Error(err, "Failed to synchronize pods with proxy")
			return nil, fmt.Errorf("synchronize pods with proxy: %w", err)
		}
	}

	if len(syncErrors) > 0 {
		return nil, errors.Join(syncErrors...)
	}
	return nil, nil
}

func (p *portalPlugin) RunPodSandbox(ctx context.Context, pod *api.PodSandbox) error {
	log := klog.FromContext(ctx)
	if !p.matchesPod(pod) {
		return nil
	}
	if err := p.validateRuntime(pod); err != nil {
		return err
	}
	if err := p.configurePod(ctx, pod); err != nil {
		return err
	}

	p.mu.Lock()
	state := p.pods[pod.Id]
	p.mu.Unlock()

	info := buildPodInfo(pod, state)

	if err := p.notifyPodUpdate(ctx, http.MethodPost, "/api/v1/pods", info); err != nil {
		log.Error(err, "Failed to register pod with proxy", "pod", podID(pod))
		if cErr := p.cleanupPod(ctx, pod); cErr != nil {
			log.Error(cErr, "Failed to cleanup pod after registration failure", "pod", podID(pod))
		}
		return fmt.Errorf("register pod %s with proxy: %w", podID(pod), err)
	}

	p.mu.Lock()
	p.activePods[pod.Uid] = info
	p.mu.Unlock()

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

	p.startProxySyncLoop(ctx)

	klog.Infof("Starting service-portal-nri-plugin (name=%s, index=%s, socket=%s, proxyHost=%s, adminURL=%s)...", cfg.pluginName, cfg.pluginIndex, cfg.socketPath, cfg.proxyHost, cfg.adminURL)
	if err := s.Run(ctx); err != nil {
		klog.Fatalf("NRI stub run failed: %v", err)
	}
}
