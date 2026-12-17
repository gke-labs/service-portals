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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
	"github.com/gke-labs/service-portals/pkg/networking"
	"github.com/gke-labs/service-portals/pkg/portals"
)

func TestMatchesPod(t *testing.T) {
	p := &portalPlugin{}

	tests := []struct {
		name     string
		pod      *api.PodSandbox
		expected bool
	}{
		{
			name:     "nil pod",
			pod:      nil,
			expected: false,
		},
		{
			name: "matching label",
			pod: &api.PodSandbox{
				Labels: map[string]string{
					"service-portal.gke.io/intercept": "true",
				},
			},
			expected: true,
		},
		{
			name: "annotation only is rejected (only label supported for opt-in)",
			pod: &api.PodSandbox{
				Annotations: map[string]string{
					"service-portal.gke.io/intercept": "true",
				},
			},
			expected: false,
		},
		{
			name: "undocumented shorthand label value 1 rejected",
			pod: &api.PodSandbox{
				Labels: map[string]string{
					"service-portal.gke.io/intercept": "1",
				},
			},
			expected: false,
		},
		{
			name: "unmatched pod with portal label",
			pod: &api.PodSandbox{
				Labels: map[string]string{
					"portal": "true",
				},
			},
			expected: false,
		},
		{
			name: "unmatched pod",
			pod: &api.PodSandbox{
				Labels: map[string]string{
					"app": "unrelated",
				},
			},
			expected: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.matchesPod(tc.pod); got != tc.expected {
				t.Errorf("matchesPod() = %v, expected %v", got, tc.expected)
			}
		})
	}
}

func TestFindNetnsPath(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("skipping network namespace test on non-linux OS")
	}

	p := &portalPlugin{}

	t.Run("nil pod", func(t *testing.T) {
		if _, err := p.findNetnsPath(nil); err == nil {
			t.Fatalf("expected error for nil pod, got nil")
		}
	})

	t.Run("sandbox with no Linux configuration", func(t *testing.T) {
		pod := &api.PodSandbox{
			Namespace: "default",
			Name:      "test-pod",
			Linux:     nil,
		}
		if _, err := p.findNetnsPath(pod); err == nil {
			t.Fatalf("expected error for sandbox with no Linux config, got nil")
		}
	})

	t.Run("sandbox with no network namespace entry (hostNetwork)", func(t *testing.T) {
		pod := &api.PodSandbox{
			Namespace: "default",
			Name:      "host-network-pod",
			Linux: &api.LinuxPodSandbox{
				Namespaces: []*api.LinuxNamespace{
					{Type: "ipc", Path: "/proc/1/ns/ipc"},
					{Type: "pid", Path: "/proc/1/ns/pid"},
				},
			},
		}
		path, err := p.findNetnsPath(pod)
		if err == nil {
			t.Fatalf("expected error for hostNetwork pod with no netns entry, got path: %s", path)
		}
		if !strings.Contains(err.Error(), "no network namespace entry") {
			t.Errorf("unexpected error message: %v", err)
		}
	})

	t.Run("sandbox whose netns matches plugin host network namespace", func(t *testing.T) {
		pod := &api.PodSandbox{
			Namespace: "default",
			Name:      "same-netns-pod",
			Linux: &api.LinuxPodSandbox{
				Namespaces: []*api.LinuxNamespace{
					{Type: "network", Path: "/proc/self/ns/net"},
				},
			},
		}
		path, err := p.findNetnsPath(pod)
		if err == nil {
			t.Fatalf("expected error when netns matches plugin host netns, got path: %s", path)
		}
		if !strings.Contains(err.Error(), "matches plugin host network namespace") {
			t.Errorf("unexpected error message: %v", err)
		}
	})

	t.Run("sandbox with non-existent netns path", func(t *testing.T) {
		pod := &api.PodSandbox{
			Namespace: "default",
			Name:      "missing-netns-pod",
			Linux: &api.LinuxPodSandbox{
				Namespaces: []*api.LinuxNamespace{
					{Type: "network", Path: "/nonexistent/netns/path"},
				},
			},
		}
		if _, err := p.findNetnsPath(pod); err == nil {
			t.Fatalf("expected error for non-existent netns path, got nil")
		}
	})
}

func TestGetRuntimeClass(t *testing.T) {
	tests := []struct {
		name     string
		pod      *api.PodSandbox
		expected string
	}{
		{
			name:     "nil pod",
			pod:      nil,
			expected: "",
		},
		{
			name: "pod with RuntimeHandler",
			pod: &api.PodSandbox{
				RuntimeHandler: "kata",
			},
			expected: "kata",
		},
		{
			name: "pod with annotation",
			pod: &api.PodSandbox{
				Annotations: map[string]string{
					"io.kubernetes.cri.runtime-handler": "gvisor",
				},
			},
			expected: "gvisor",
		},
		{
			name: "pod with neither",
			pod: &api.PodSandbox{
				Namespace: "default",
				Name:      "standard-pod",
			},
			expected: "",
		},
		{
			name: "RuntimeHandler takes precedence over annotation",
			pod: &api.PodSandbox{
				RuntimeHandler: "kata-qemu",
				Annotations: map[string]string{
					"io.kubernetes.cri.runtime-handler": "gvisor",
				},
			},
			expected: "kata-qemu",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := getRuntimeClass(tc.pod); got != tc.expected {
				t.Errorf("getRuntimeClass() = %q, expected %q", got, tc.expected)
			}
		})
	}
}

func TestIsSupportedRuntime(t *testing.T) {
	tests := []struct {
		runtime  string
		expected bool
	}{
		{"", true},
		{"runc", true},
		{"RUNC", true},
		{"gvisor", true},
		{"runsc", true},
		{"kata", true},
		{"kata-qemu", true},
		{"kata-clh", true},
		{"kata-fc", true},
		{"kata-containers", true},
		{"kata-qemu-runtime-rs", true},
		{"kata-clh-runtime-rs", true},
		{"kata-dragonball", true},
		{"kata-unknown", false},
		{"unknown-runtime", false},
		{"custom-microvm", false},
		{"unsupported", false},
	}

	for _, tc := range tests {
		t.Run(tc.runtime, func(t *testing.T) {
			if got := isSupportedRuntime(tc.runtime); got != tc.expected {
				t.Errorf("isSupportedRuntime(%q) = %v, expected %v", tc.runtime, got, tc.expected)
			}
		})
	}
}

func TestRuntimeClassValidation(t *testing.T) {
	p := &portalPlugin{
		cfg: pluginConfig{
			proxyHost:      "127.0.0.1",
			proxyPort:      "8080",
			proxyHTTPSPort: "8443",
			caCertPath:     "/etc/service-portal/ca/tls.crt",
		},
		pods: make(map[string]podNetworkState),
	}

	t.Run("opted-in pod with unknown runtime class fails RunPodSandbox", func(t *testing.T) {
		pod := &api.PodSandbox{
			Id:        "pod-unknown-1",
			Namespace: "default",
			Name:      "pod-unknown",
			Labels: map[string]string{
				"service-portal.gke.io/intercept": "true",
			},
			RuntimeHandler: "unknown-sandbox-runtime",
		}
		ctx := t.Context()
		err := p.RunPodSandbox(ctx, pod)
		if err == nil {
			t.Fatalf("expected RunPodSandbox to fail for unknown runtime class, got nil")
		}
		if !strings.Contains(err.Error(), "unsupported runtime class") {
			t.Errorf("expected error message to mention 'unsupported runtime class', got: %v", err)
		}
		if !strings.Contains(err.Error(), "refusing to start unprotected pod") {
			t.Errorf("expected error message to mention 'refusing to start unprotected pod', got: %v", err)
		}
	})

	t.Run("opted-in pod with unknown runtime class fails CreateContainer", func(t *testing.T) {
		ctx := t.Context()
		pod := &api.PodSandbox{
			Id:        "pod-unknown-2",
			Namespace: "default",
			Name:      "pod-unknown-ctr",
			Labels: map[string]string{
				"service-portal.gke.io/intercept": "true",
			},
			RuntimeHandler: "unsupported-runtime",
		}
		ctr := &api.Container{Name: "workload"}
		_, _, err := p.CreateContainer(ctx, pod, ctr)
		if err == nil {
			t.Fatalf("expected CreateContainer to fail for unknown runtime class, got nil")
		}
		if !strings.Contains(err.Error(), "unsupported runtime class") {
			t.Errorf("expected error message to mention 'unsupported runtime class', got: %v", err)
		}
	})

	t.Run("non-opted-in pod with unknown runtime class is ignored", func(t *testing.T) {
		ctx := t.Context()
		pod := &api.PodSandbox{
			Id:        "pod-unknown-3",
			Namespace: "default",
			Name:      "pod-unknown-unmatched",
			Labels: map[string]string{
				"app": "unrelated",
			},
			RuntimeHandler: "unknown-runtime",
		}
		if err := p.RunPodSandbox(ctx, pod); err != nil {
			t.Fatalf("expected RunPodSandbox to return nil for non-opted-in pod, got %v", err)
		}
		adj, updates, err := p.CreateContainer(ctx, pod, &api.Container{Name: "workload"})
		if err != nil || adj != nil || updates != nil {
			t.Fatalf("expected CreateContainer to return nil for non-opted-in pod, got adj=%v updates=%v err=%v", adj, updates, err)
		}
	})
}

func TestBuildHostIptablesRules(t *testing.T) {
	hostIface := "veth12345"
	proxyHost := "192.168.1.10"
	proxyPort := "8080"
	proxyHTTPSPort := "8443"
	proxyDNSPort := "53"

	rules := buildHostIptablesRules(hostIface, proxyHost, proxyPort, proxyHTTPSPort, proxyDNSPort)

	// Verify required chains and jumps
	prChain := "PORTAL_PR_" + hostIface
	egChain := "PORTAL_EG_" + hostIface

	hasPrJump := false
	hasInputJump := false
	hasForwardJump := false
	hasDNAT80 := false
	hasDNAT443 := false
	hasDNAT53UDP := false
	hasDNAT53TCP := false
	hasAcceptProxyDNSUDP := false
	hasAcceptProxyDNSTCP := false
	hasReject := false

	for _, r := range rules {
		ruleStr := strings.Join(r, " ")
		if strings.Contains(ruleStr, "PREROUTING 1 -i "+hostIface+" -j "+prChain) {
			hasPrJump = true
		}
		if strings.Contains(ruleStr, "INPUT 1 -i "+hostIface+" -j "+egChain) {
			hasInputJump = true
		}
		if strings.Contains(ruleStr, "FORWARD 1 -i "+hostIface+" -j "+egChain) {
			hasForwardJump = true
		}
		if strings.Contains(ruleStr, "--dport 80 -j DNAT --to-destination 192.168.1.10:8080") {
			hasDNAT80 = true
		}
		if strings.Contains(ruleStr, "--dport 443 -j DNAT --to-destination 192.168.1.10:8443") {
			hasDNAT443 = true
		}
		if strings.Contains(ruleStr, "-p udp --dport 53 -j DNAT --to-destination 192.168.1.10:53") {
			hasDNAT53UDP = true
		}
		if strings.Contains(ruleStr, "-p tcp --dport 53 -j DNAT --to-destination 192.168.1.10:53") {
			hasDNAT53TCP = true
		}
		if strings.Contains(ruleStr, "-d 192.168.1.10 -p udp --dport 53 -j ACCEPT") {
			hasAcceptProxyDNSUDP = true
		}
		if strings.Contains(ruleStr, "-d 192.168.1.10 -p tcp --dport 53 -j ACCEPT") {
			hasAcceptProxyDNSTCP = true
		}
		if strings.Contains(ruleStr, "-j REJECT --reject-with icmp-port-unreachable") {
			hasReject = true
		}
	}

	if !hasPrJump {
		t.Errorf("missing PREROUTING jump to %s", prChain)
	}
	if !hasInputJump {
		t.Errorf("missing INPUT jump to %s", egChain)
	}
	if !hasForwardJump {
		t.Errorf("missing FORWARD jump to %s", egChain)
	}
	if !hasDNAT80 {
		t.Errorf("missing DNAT rule for port 80")
	}
	if !hasDNAT443 {
		t.Errorf("missing DNAT rule for port 443")
	}
	if !hasDNAT53UDP {
		t.Errorf("missing DNAT rule for port 53 UDP")
	}
	if !hasDNAT53TCP {
		t.Errorf("missing DNAT rule for port 53 TCP")
	}
	if !hasAcceptProxyDNSUDP {
		t.Errorf("missing accept rule for proxy DNS UDP")
	}
	if !hasAcceptProxyDNSTCP {
		t.Errorf("missing accept rule for proxy DNS TCP")
	}
	if !hasReject {
		t.Errorf("missing default-deny REJECT rule")
	}
}

func TestBuildHostIp6tablesRules(t *testing.T) {
	hostIface := "veth12345"
	proxyHostV6 := "fd00:10:244::1"
	proxyPort := "8080"
	proxyHTTPSPort := "8443"
	proxyDNSPort := "53"

	rules := buildHostIp6tablesRules(hostIface, proxyHostV6, proxyPort, proxyHTTPSPort, proxyDNSPort)

	prChain := "PORTAL_PR_" + hostIface
	egChain := "PORTAL_EG_" + hostIface

	hasPrJump := false
	hasInputJump := false
	hasForwardJump := false
	hasDNAT80 := false
	hasDNAT443 := false
	hasDNAT53UDP := false
	hasDNAT53TCP := false
	hasNDP := false
	hasAcceptProxyDNS := false
	hasRejectV6 := false

	for _, r := range rules {
		ruleStr := strings.Join(r, " ")
		if strings.Contains(ruleStr, "PREROUTING 1 -i "+hostIface+" -j "+prChain) {
			hasPrJump = true
		}
		if strings.Contains(ruleStr, "INPUT 1 -i "+hostIface+" -j "+egChain) {
			hasInputJump = true
		}
		if strings.Contains(ruleStr, "FORWARD 1 -i "+hostIface+" -j "+egChain) {
			hasForwardJump = true
		}
		if strings.Contains(ruleStr, "--dport 80 -j DNAT --to-destination [fd00:10:244::1]:8080") {
			hasDNAT80 = true
		}
		if strings.Contains(ruleStr, "--dport 443 -j DNAT --to-destination [fd00:10:244::1]:8443") {
			hasDNAT443 = true
		}
		if strings.Contains(ruleStr, "-p udp --dport 53 -j DNAT --to-destination [fd00:10:244::1]:53") {
			hasDNAT53UDP = true
		}
		if strings.Contains(ruleStr, "-p tcp --dport 53 -j DNAT --to-destination [fd00:10:244::1]:53") {
			hasDNAT53TCP = true
		}
		if strings.Contains(ruleStr, "-p ipv6-icmp --icmpv6-type 135 -j ACCEPT") {
			hasNDP = true
		}
		if strings.Contains(ruleStr, "-d fd00:10:244::1 -p udp --dport 53 -j ACCEPT") {
			hasAcceptProxyDNS = true
		}
		if strings.Contains(ruleStr, "-j REJECT --reject-with icmp6-port-unreachable") {
			hasRejectV6 = true
		}
	}

	if !hasPrJump {
		t.Errorf("missing PREROUTING jump to %s", prChain)
	}
	if !hasInputJump {
		t.Errorf("missing INPUT jump to %s", egChain)
	}
	if !hasForwardJump {
		t.Errorf("missing FORWARD jump to %s", egChain)
	}
	if !hasDNAT80 {
		t.Errorf("missing IPv6 DNAT rule for port 80")
	}
	if !hasDNAT443 {
		t.Errorf("missing IPv6 DNAT rule for port 443")
	}
	if !hasDNAT53UDP {
		t.Errorf("missing IPv6 DNAT rule for port 53 UDP")
	}
	if !hasDNAT53TCP {
		t.Errorf("missing IPv6 DNAT rule for port 53 TCP")
	}
	if !hasNDP {
		t.Errorf("missing IPv6 NDP accept rule (icmpv6 135)")
	}
	if !hasAcceptProxyDNS {
		t.Errorf("missing accept rule for proxy DNS")
	}
	if !hasRejectV6 {
		t.Errorf("missing IPv6 default-deny REJECT rule with icmp6-port-unreachable")
	}
}

func TestBuildHostIptablesRules_DefaultPort(t *testing.T) {
	hostIface := "veth12345"
	proxyHost := "192.168.1.10"
	proxyPort := "8080"
	proxyHTTPSPort := "8443"

	// Passing empty proxyDNSPort must default to portals.DefaultProxyDNSPort ("1053")
	rules := buildHostIptablesRules(hostIface, proxyHost, proxyPort, proxyHTTPSPort, "")

	expectedDNATUDP := "-p udp --dport 53 -j DNAT --to-destination 192.168.1.10:" + portals.DefaultProxyDNSPort
	expectedDNATTCP := "-p tcp --dport 53 -j DNAT --to-destination 192.168.1.10:" + portals.DefaultProxyDNSPort
	expectedAcceptUDP := "-d 192.168.1.10 -p udp --dport " + portals.DefaultProxyDNSPort + " -j ACCEPT"
	expectedAcceptTCP := "-d 192.168.1.10 -p tcp --dport " + portals.DefaultProxyDNSPort + " -j ACCEPT"

	hasDNATUDP := false
	hasDNATTCP := false
	hasAcceptUDP := false
	hasAcceptTCP := false

	for _, r := range rules {
		ruleStr := strings.Join(r, " ")
		if strings.Contains(ruleStr, expectedDNATUDP) {
			hasDNATUDP = true
		}
		if strings.Contains(ruleStr, expectedDNATTCP) {
			hasDNATTCP = true
		}
		if strings.Contains(ruleStr, expectedAcceptUDP) {
			hasAcceptUDP = true
		}
		if strings.Contains(ruleStr, expectedAcceptTCP) {
			hasAcceptTCP = true
		}
	}

	if !hasDNATUDP {
		t.Errorf("missing default DNAT rule for port 53 UDP redirecting to %s", expectedDNATUDP)
	}
	if !hasDNATTCP {
		t.Errorf("missing default DNAT rule for port 53 TCP redirecting to %s", expectedDNATTCP)
	}
	if !hasAcceptUDP {
		t.Errorf("missing default accept rule for proxy DNS UDP on %s", expectedAcceptUDP)
	}
	if !hasAcceptTCP {
		t.Errorf("missing default accept rule for proxy DNS TCP on %s", expectedAcceptTCP)
	}
}

func TestBuildHostIp6tablesRules_DefaultPort(t *testing.T) {
	hostIface := "veth12345"
	proxyHostV6 := "fd00:10:244::1"
	proxyPort := "8080"
	proxyHTTPSPort := "8443"

	// Passing empty proxyDNSPort must default to portals.DefaultProxyDNSPort ("1053")
	rules := buildHostIp6tablesRules(hostIface, proxyHostV6, proxyPort, proxyHTTPSPort, "")

	dest := net.JoinHostPort(proxyHostV6, portals.DefaultProxyDNSPort)
	expectedDNATUDP := "-p udp --dport 53 -j DNAT --to-destination " + dest
	expectedDNATTCP := "-p tcp --dport 53 -j DNAT --to-destination " + dest
	expectedAcceptUDP := "-d " + proxyHostV6 + " -p udp --dport " + portals.DefaultProxyDNSPort + " -j ACCEPT"
	expectedAcceptTCP := "-d " + proxyHostV6 + " -p tcp --dport " + portals.DefaultProxyDNSPort + " -j ACCEPT"

	hasDNATUDP := false
	hasDNATTCP := false
	hasAcceptUDP := false
	hasAcceptTCP := false

	for _, r := range rules {
		ruleStr := strings.Join(r, " ")
		if strings.Contains(ruleStr, expectedDNATUDP) {
			hasDNATUDP = true
		}
		if strings.Contains(ruleStr, expectedDNATTCP) {
			hasDNATTCP = true
		}
		if strings.Contains(ruleStr, expectedAcceptUDP) {
			hasAcceptUDP = true
		}
		if strings.Contains(ruleStr, expectedAcceptTCP) {
			hasAcceptTCP = true
		}
	}

	if !hasDNATUDP {
		t.Errorf("missing default IPv6 DNAT rule for port 53 UDP redirecting to %s", expectedDNATUDP)
	}
	if !hasDNATTCP {
		t.Errorf("missing default IPv6 DNAT rule for port 53 TCP redirecting to %s", expectedDNATTCP)
	}
	if !hasAcceptUDP {
		t.Errorf("missing default IPv6 accept rule for proxy DNS UDP on %s", expectedAcceptUDP)
	}
	if !hasAcceptTCP {
		t.Errorf("missing default IPv6 accept rule for proxy DNS TCP on %s", expectedAcceptTCP)
	}
}

func TestBuildHostCleanupRules(t *testing.T) {
	hostIface := "vethtest"
	rules := buildHostCleanupRules(hostIface)

	prChain := "PORTAL_PR_" + hostIface
	egChain := "PORTAL_EG_" + hostIface

	expectedRules := []string{
		"-t nat -D PREROUTING -i " + hostIface + " -j " + prChain,
		"-t nat -F " + prChain,
		"-t nat -X " + prChain,
		"-t filter -D INPUT -i " + hostIface + " -j " + egChain,
		"-t filter -D FORWARD -i " + hostIface + " -j " + egChain,
		"-t filter -F " + egChain,
		"-t filter -X " + egChain,
	}

	if len(rules) != len(expectedRules) {
		t.Fatalf("expected %d cleanup rules, got %d", len(expectedRules), len(rules))
	}

	for i, expected := range expectedRules {
		got := strings.Join(rules[i], " ")
		if got != expected {
			t.Errorf("rule %d mismatch: got %q, expected %q", i, got, expected)
		}
	}
}

func TestPodCleanupIdempotent(t *testing.T) {
	var executedRules [][]string
	p := &portalPlugin{
		pods: map[string]podNetworkState{
			"pod-1": {
				hostInterface: "vethnonexistent",
				podIP:         "10.244.0.99",
				runtimeClass:  "runc",
			},
		},
		runIptables: func(rules [][]string) error {
			executedRules = append(executedRules, rules...)
			return nil
		},
	}

	pod := &api.PodSandbox{
		Id:        "pod-1",
		Namespace: "default",
		Name:      "test-pod",
		Labels: map[string]string{
			"service-portal.gke.io/intercept": "true",
		},
	}

	ctx := t.Context()

	// First cleanup removes from map and executes cleanup rules
	if err := p.StopPodSandbox(ctx, pod); err != nil {
		t.Fatalf("first StopPodSandbox failed: %v", err)
	}

	p.mu.Lock()
	_, found := p.pods["pod-1"]
	p.mu.Unlock()
	if found {
		t.Fatalf("expected pod-1 to be removed from map after StopPodSandbox")
	}

	// Second cleanup (RemovePodSandbox) is a safe no-op
	if err := p.RemovePodSandbox(ctx, pod); err != nil {
		t.Fatalf("second RemovePodSandbox failed: %v", err)
	}
}

func TestNotifyPodUpdate(t *testing.T) {
	var receivedMethod, receivedPath string
	var receivedBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedMethod = r.Method
		receivedPath = r.URL.Path
		receivedBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	p := &portalPlugin{
		cfg: pluginConfig{
			adminURL: server.URL,
		},
		pods:       make(map[string]podNetworkState),
		activePods: make(map[string]portals.PodInfo),
	}

	ctx := t.Context()
	info := portals.PodInfo{
		UID:       "test-uid",
		Namespace: "default",
		Name:      "test-pod",
		IPs:       []string{"10.244.0.5"},
	}

	if err := p.notifyPodUpdate(ctx, http.MethodPost, "/api/v1/pods", info); err != nil {
		t.Fatalf("notifyPodUpdate failed: %v", err)
	}

	if receivedMethod != http.MethodPost || receivedPath != "/api/v1/pods" {
		t.Errorf("unexpected method %s or path %s", receivedMethod, receivedPath)
	}
	var decoded portals.PodInfo
	if err := json.Unmarshal(receivedBody, &decoded); err != nil || decoded.UID != "test-uid" {
		t.Errorf("unexpected payload: %s", string(receivedBody))
	}

	// Test non-2xx status code returns error
	errorServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal failure", http.StatusInternalServerError)
	}))
	defer errorServer.Close()
	p.cfg.adminURL = errorServer.URL
	if err := p.notifyPodUpdate(ctx, http.MethodPost, "/api/v1/pods", info); err == nil {
		t.Errorf("expected notifyPodUpdate to fail when admin server returns 500, got nil")
	}

	// Test Unix domain socket
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "test.sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("failed to listen on unix socket: %v", err)
	}
	defer l.Close()
	udsServer := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = udsServer.Serve(l) }()
	defer udsServer.Close()

	p.cfg.adminURL = "unix://" + sockPath
	if err := p.notifyPodUpdate(ctx, http.MethodPost, "/api/v1/pods", info); err != nil {
		t.Errorf("expected notifyPodUpdate over UDS to succeed, got %v", err)
	}
}

func TestConfigurePodDualStack(t *testing.T) {
	var v4Rules [][]string
	var v6Rules [][]string

	p := &portalPlugin{
		cfg: pluginConfig{
			proxyHost:      "192.168.1.10",
			proxyHostV6:    "fd00:10:244::1",
			proxyPort:      "8080",
			proxyHTTPSPort: "8443",
			proxyDNSPort:   "53",
		},
		pods:       make(map[string]podNetworkState),
		activePods: make(map[string]portals.PodInfo),
		runIptables: func(rules [][]string) error {
			v4Rules = append(v4Rules, rules...)
			return nil
		},
		runIp6tables: func(rules [][]string) error {
			v6Rules = append(v6Rules, rules...)
			return nil
		},
	}

	pod := &api.PodSandbox{
		Id:        "dual-pod-1",
		Uid:       "uid-dual-1",
		Namespace: "default",
		Name:      "dual-pod",
		Labels: map[string]string{
			interceptLabelKey: interceptLabelVal,
		},
		Ips: []string{"10.244.0.5", "fd00:10:244::5"},
		Linux: &api.LinuxPodSandbox{
			Namespaces: []*api.LinuxNamespace{
				{
					Type: "network",
					Path: "/proc/1/ns/net",
				},
			},
		},
	}

	hostIface := "veth-dual"
	podIPv4, podIPv6, err := networking.DiscoverPodIPs(t.Context(), pod.Ips, "", true)
	if err != nil {
		t.Fatalf("unexpected DiscoverPodIPs error: %v", err)
	}
	if podIPv4 != "10.244.0.5" || podIPv6 != "fd00:10:244::5" {
		t.Fatalf("unexpected DiscoverPodIPs result: v4=%q v6=%q", podIPv4, podIPv6)
	}

	if err := p.installHostIptablesRules(hostIface); err != nil {
		t.Fatalf("installHostIptablesRules failed: %v", err)
	}
	if err := p.installHostIp6tablesRules(hostIface); err != nil {
		t.Fatalf("installHostIp6tablesRules failed: %v", err)
	}

	// Verify missing proxyHostV6 returns explicit error
	pNoV6 := &portalPlugin{
		cfg: pluginConfig{
			proxyHost: "192.168.1.10",
		},
	}
	if err := pNoV6.installHostIp6tablesRules(hostIface); err == nil || !strings.Contains(err.Error(), "set PROXY_HOST_V6") {
		t.Errorf("expected error containing 'set PROXY_HOST_V6', got: %v", err)
	}

	if len(v4Rules) == 0 {
		t.Errorf("expected IPv4 rules to be installed, got none")
	}
	if len(v6Rules) == 0 {
		t.Errorf("expected IPv6 rules to be installed, got none")
	}

	// Verify cleanup rules
	var cleanupV4 [][]string
	var cleanupV6 [][]string
	p.runIptables = func(rules [][]string) error {
		cleanupV4 = append(cleanupV4, rules...)
		return nil
	}
	p.runIp6tables = func(rules [][]string) error {
		cleanupV6 = append(cleanupV6, rules...)
		return nil
	}

	if err := p.removeHostIptablesRules(hostIface); err != nil {
		t.Fatalf("removeHostIptablesRules failed: %v", err)
	}
	if len(cleanupV4) == 0 {
		t.Errorf("expected IPv4 cleanup rules, got none")
	}
	if len(cleanupV6) == 0 {
		t.Errorf("expected IPv6 cleanup rules, got none")
	}
}

func TestRunNetfilter_CleanupMissingChainsIdempotent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test requires unix")
	}
	script := filepath.Join(t.TempDir(), "fake-ip6tables")
	body := "#!/bin/sh\necho 'ip6tables: No chain/target/match by that name.' >&2\nexit 1\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatalf("failed to write fake ip6tables script: %v", err)
	}
	if err := runNetfilter(script, buildHostCleanupRules("veth12345")); err != nil {
		t.Fatalf("expected cleanup on missing chains to be idempotent, got: %v", err)
	}
}

func TestBuildNetfilterRestoreInput(t *testing.T) {
	snapshot := strings.Join([]string{
		"# Generated by iptables-save",
		"*nat",
		":PREROUTING ACCEPT [0:0]",
		"-A PREROUTING -i veth1 -j PORTAL_PR_veth1",
		"-A PREROUTING -i veth1 -j PORTAL_PR_veth1",
		"COMMIT",
		"*filter",
		":INPUT ACCEPT [0:0]",
		"-A INPUT -i veth1 -j PORTAL_EG_veth1",
		"-A FORWARD -i veth1 -j PORTAL_EG_veth1",
		"COMMIT",
		"",
	}, "\n")

	existing := parseIptablesSaveRules(snapshot)
	rules := append(
		buildHostIptablesRules("veth1", "192.168.1.10", "8080", "8443", "1053"),
		buildHostIptablesRules("veth2", "192.168.1.10", "8080", "8443", "1053")...,
	)

	got, err := buildNetfilterRestoreInput(rules, existing)
	if err != nil {
		t.Fatalf("buildNetfilterRestoreInput failed: %v", err)
	}

	want := strings.Join([]string{
		"*nat",
		":PORTAL_PR_veth1 - [0:0]",
		":PORTAL_PR_veth2 - [0:0]",
		"-D PREROUTING -i veth1 -j PORTAL_PR_veth1",
		"-D PREROUTING -i veth1 -j PORTAL_PR_veth1",
		"-I PREROUTING 1 -i veth1 -j PORTAL_PR_veth1",
		"-I PREROUTING 1 -i veth2 -j PORTAL_PR_veth2",
		"-A PORTAL_PR_veth1 -p tcp --dport 80 -j DNAT --to-destination 192.168.1.10:8080",
		"-A PORTAL_PR_veth1 -p tcp --dport 443 -j DNAT --to-destination 192.168.1.10:8443",
		"-A PORTAL_PR_veth1 -p udp --dport 53 -j DNAT --to-destination 192.168.1.10:1053",
		"-A PORTAL_PR_veth1 -p tcp --dport 53 -j DNAT --to-destination 192.168.1.10:1053",
		"-A PORTAL_PR_veth2 -p tcp --dport 80 -j DNAT --to-destination 192.168.1.10:8080",
		"-A PORTAL_PR_veth2 -p tcp --dport 443 -j DNAT --to-destination 192.168.1.10:8443",
		"-A PORTAL_PR_veth2 -p udp --dport 53 -j DNAT --to-destination 192.168.1.10:1053",
		"-A PORTAL_PR_veth2 -p tcp --dport 53 -j DNAT --to-destination 192.168.1.10:1053",
		"COMMIT",
		"*filter",
		":PORTAL_EG_veth1 - [0:0]",
		":PORTAL_EG_veth2 - [0:0]",
		"-D INPUT -i veth1 -j PORTAL_EG_veth1",
		"-I INPUT 1 -i veth1 -j PORTAL_EG_veth1",
		"-D FORWARD -i veth1 -j PORTAL_EG_veth1",
		"-I FORWARD 1 -i veth1 -j PORTAL_EG_veth1",
		"-I INPUT 1 -i veth2 -j PORTAL_EG_veth2",
		"-I FORWARD 1 -i veth2 -j PORTAL_EG_veth2",
		"-A PORTAL_EG_veth1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-A PORTAL_EG_veth1 -d 192.168.1.10 -p tcp --dport 8080 -j ACCEPT",
		"-A PORTAL_EG_veth1 -d 192.168.1.10 -p tcp --dport 8443 -j ACCEPT",
		"-A PORTAL_EG_veth1 -d 192.168.1.10 -p udp --dport 1053 -j ACCEPT",
		"-A PORTAL_EG_veth1 -d 192.168.1.10 -p tcp --dport 1053 -j ACCEPT",
		"-A PORTAL_EG_veth1 -p tcp -j REJECT --reject-with icmp-port-unreachable",
		"-A PORTAL_EG_veth1 -p udp -j REJECT --reject-with icmp-port-unreachable",
		"-A PORTAL_EG_veth1 -j REJECT --reject-with icmp-port-unreachable",
		"-A PORTAL_EG_veth2 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-A PORTAL_EG_veth2 -d 192.168.1.10 -p tcp --dport 8080 -j ACCEPT",
		"-A PORTAL_EG_veth2 -d 192.168.1.10 -p tcp --dport 8443 -j ACCEPT",
		"-A PORTAL_EG_veth2 -d 192.168.1.10 -p udp --dport 1053 -j ACCEPT",
		"-A PORTAL_EG_veth2 -d 192.168.1.10 -p tcp --dport 1053 -j ACCEPT",
		"-A PORTAL_EG_veth2 -p tcp -j REJECT --reject-with icmp-port-unreachable",
		"-A PORTAL_EG_veth2 -p udp -j REJECT --reject-with icmp-port-unreachable",
		"-A PORTAL_EG_veth2 -j REJECT --reject-with icmp-port-unreachable",
		"COMMIT",
		"",
	}, "\n")
	if got != want {
		t.Fatalf("restore script mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	v6Got, err := buildNetfilterRestoreInput(buildHostIp6tablesRules("veth1", "fd00:10:244::1", "8080", "8443", "1053"), nil)
	if err != nil {
		t.Fatalf("IPv6 buildNetfilterRestoreInput failed: %v", err)
	}
	for _, line := range []string{
		"-A PORTAL_PR_veth1 -p tcp --dport 443 -j DNAT --to-destination [fd00:10:244::1]:8443\n",
		"-A PORTAL_EG_veth1 -p ipv6-icmp --icmpv6-type 135 -j ACCEPT\n",
		"-A PORTAL_EG_veth1 -j REJECT --reject-with icmp6-port-unreachable\n",
	} {
		if !strings.Contains(v6Got, line) {
			t.Errorf("missing %q in IPv6 restore script:\n%s", line, v6Got)
		}
	}
}

func TestRunNetfilterRestore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test requires unix")
	}

	dir := t.TempDir()
	saveCount := filepath.Join(dir, "save.count")
	restoreCount := filepath.Join(dir, "restore.count")
	restoreArgs := filepath.Join(dir, "restore.args")
	restoreStdin := filepath.Join(dir, "restore.stdin")

	writeScript := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	saveBin := writeScript("fake-iptables-save", fmt.Sprintf(`#!/bin/sh
echo x >> %q
cat <<'EOF'
*nat
-A PREROUTING -i veth1 -j PORTAL_PR_veth1
COMMIT
*filter
-A INPUT -i veth1 -j PORTAL_EG_veth1
-A FORWARD -i veth1 -j PORTAL_EG_veth1
COMMIT
EOF
`, saveCount))
	restoreBin := writeScript("fake-iptables-restore", fmt.Sprintf("#!/bin/sh\necho x >> %q\necho \"$*\" > %q\ncat > %q\n", restoreCount, restoreArgs, restoreStdin))

	rules := append(
		buildHostIptablesRules("veth1", "192.168.1.10", "8080", "8443", "1053"),
		buildHostIptablesRules("veth2", "192.168.1.10", "8080", "8443", "1053")...,
	)
	if err := runNetfilterRestore(saveBin, restoreBin, rules); err != nil {
		t.Fatalf("runNetfilterRestore failed: %v", err)
	}

	for name, path := range map[string]string{"save": saveCount, "restore": restoreCount} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s count: %v", name, err)
		}
		if n := len(strings.Split(strings.TrimSpace(string(b)), "\n")); n != 1 {
			t.Fatalf("expected 1 %s invocation for 2-pod batch, got %d", name, n)
		}
	}
	gotArgs, err := os.ReadFile(restoreArgs)
	if err != nil {
		t.Fatalf("read restore args: %v", err)
	}
	if strings.TrimSpace(string(gotArgs)) != "--noflush -w" {
		t.Fatalf("restore args = %q, want %q", strings.TrimSpace(string(gotArgs)), "--noflush -w")
	}
	gotStdin, err := os.ReadFile(restoreStdin)
	if err != nil {
		t.Fatalf("read restore stdin: %v", err)
	}
	if !strings.Contains(string(gotStdin), "-D PREROUTING -i veth1 -j PORTAL_PR_veth1\n") || strings.Contains(string(gotStdin), "-D PREROUTING -i veth2") {
		t.Errorf("unexpected jump deletions in restore stdin:\n%s", string(gotStdin))
	}

	// Fail closed when save or restore fails or is missing.
	failBin := writeScript("fail", "#!/bin/sh\necho 'boom' >&2\nexit 1\n")
	if err := runNetfilterRestore(failBin, restoreBin, rules); err == nil {
		t.Errorf("expected error when save fails")
	}
	if err := runNetfilterRestore(saveBin, failBin, rules); err == nil {
		t.Errorf("expected error when restore fails")
	}
	if err := runNetfilterRestore(saveBin, "nonexistent-iptables-restore", rules); err == nil {
		t.Errorf("expected error when restore binary is missing")
	}
}

func TestResolvePodNetwork(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("skipping network namespace test on non-linux OS")
	}

	netnsPath := filepath.Join(t.TempDir(), "cni-pod-1")
	if err := os.WriteFile(netnsPath, nil, 0o600); err != nil {
		t.Fatalf("write fake netns file: %v", err)
	}
	hostLinks := map[string]string{"cni-pod-1": "veth-pod-1"}

	makePod := func(ips []string) *api.PodSandbox {
		return &api.PodSandbox{
			Id:        "pod-1",
			Namespace: "default",
			Name:      "pod-1",
			Ips:       ips,
			Linux: &api.LinuxPodSandbox{
				Namespaces: []*api.LinuxNamespace{{Type: "network", Path: netnsPath}},
			},
		}
	}

	t.Run("ipv4-only node resolves without nsenter", func(t *testing.T) {
		p := &portalPlugin{cfg: pluginConfig{proxyHost: "192.168.1.10"}}
		state, err := p.resolvePodNetwork(t.Context(), makePod([]string{"10.244.0.5"}), hostLinks)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if state.hostInterface != "veth-pod-1" || state.podIP != "10.244.0.5" || state.isDualStack {
			t.Errorf("unexpected state: %+v", state)
		}
	})

	t.Run("dual-stack node with both IPs resolves without nsenter", func(t *testing.T) {
		p := &portalPlugin{cfg: pluginConfig{proxyHost: "192.168.1.10", proxyHostV6: "fd00:10:244::1"}}
		state, err := p.resolvePodNetwork(t.Context(), makePod([]string{"10.244.0.5", "fd00:10:244::5"}), hostLinks)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if state.hostInterface != "veth-pod-1" || state.podIP != "10.244.0.5" || state.podIPv6 != "fd00:10:244::5" || !state.isDualStack {
			t.Errorf("unexpected state: %+v", state)
		}
	})

	t.Run("dual-stack node with missing pod IPv6 falls back to nsenter and fails closed", func(t *testing.T) {
		p := &portalPlugin{cfg: pluginConfig{proxyHost: "192.168.1.10", proxyHostV6: "fd00:10:244::1"}}
		if _, err := p.resolvePodNetwork(t.Context(), makePod([]string{"10.244.0.5"}), hostLinks); err == nil {
			t.Fatalf("expected error when IPv6 nsenter discovery runs on non-netns file")
		}
	})
}

func TestSynchronize_StaleAndHostNetworkSandboxes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("skipping network namespace test on non-linux OS")
	}

	netnsDir := t.TempDir()
	liveNetns := filepath.Join(netnsDir, "cni-live")
	if err := os.WriteFile(liveNetns, nil, 0o600); err != nil {
		t.Fatalf("write fake netns file: %v", err)
	}
	missingNetns := filepath.Join(netnsDir, "cni-gone")

	makePod := func(id, runtimeHandler string, pid uint32, netns string, ips ...string) *api.PodSandbox {
		pod := &api.PodSandbox{
			Id: id, Uid: "uid-" + id, Namespace: "default", Name: id,
			Pid: pid, Ips: ips, RuntimeHandler: runtimeHandler,
			Labels: map[string]string{interceptLabelKey: interceptLabelVal},
		}
		if netns != "" {
			pod.Linux = &api.LinuxPodSandbox{Namespaces: []*api.LinuxNamespace{{Type: "network", Path: netns}}}
		}
		return pod
	}
	livePod := makePod("pod-live", "runc", 100, liveNetns, "10.244.0.10")

	newPlugin := func(adminURL string, linksErr, iptablesErr error) (*portalPlugin, *[][]string) {
		var installed [][]string
		return &portalPlugin{
			cfg:        pluginConfig{proxyHost: "192.168.1.10", proxyPort: "8080", proxyHTTPSPort: "8443", proxyDNSPort: "1053", adminURL: adminURL},
			pods:       make(map[string]podNetworkState),
			activePods: make(map[string]portals.PodInfo),
			hostLinksFn: func(context.Context) (map[string]string, error) {
				return map[string]string{"cni-live": "veth-live"}, linksErr
			},
			runIptables: func(rules [][]string) error {
				installed = append(installed, rules...)
				return iptablesErr
			},
		}, &installed
	}

	t.Run("skips stopped, failed, and tearing-down sandboxes while syncing live pods", func(t *testing.T) {
		var synced []portals.PodInfo
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := json.NewDecoder(r.Body).Decode(&synced); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		exitedRunc := makePod("pod-exited-runc", "runc", 0, "")
		exitedRunc.Linux = &api.LinuxPodSandbox{}
		pods := []*api.PodSandbox{
			livePod,
			exitedRunc,
			makePod("pod-failed-kata", "kata-clh", 0, "", "10.244.0.11"),
			makePod("pod-teardown", "runc", 0, missingNetns),
		}
		containers := []*api.Container{
			{Id: "c-live", PodSandboxId: "pod-live", State: api.ContainerState_CONTAINER_RUNNING},
			{Id: "c-exited", PodSandboxId: "pod-exited-runc", State: api.ContainerState_CONTAINER_STOPPED},
			{Id: "c-teardown", PodSandboxId: "pod-teardown", State: api.ContainerState_CONTAINER_STOPPED},
		}

		p, installed := newPlugin(srv.URL, nil, nil)
		if _, err := p.Synchronize(t.Context(), pods, containers); err != nil {
			t.Fatalf("Synchronize failed with stale sandboxes: %v", err)
		}
		if len(*installed) == 0 || len(synced) != 1 || synced[0].UID != "uid-pod-live" || len(p.pods) != 1 {
			t.Fatalf("expected only pod-live installed and synced: rules=%d synced=%+v pods=%+v", len(*installed), synced, p.pods)
		}
	})

	t.Run("fails closed on live hostNetwork pods and live pods with missing netns", func(t *testing.T) {
		cases := []struct {
			name       string
			pod        *api.PodSandbox
			containers []*api.Container
		}{
			{name: "hostNetwork Pid>0", pod: makePod("hostnet-pid", "", 42, "", "192.168.1.10")},
			{name: "hostNetwork running container", pod: makePod("hostnet-ctr", "", 0, ""), containers: []*api.Container{{Id: "c-1", PodSandboxId: "hostnet-ctr", State: api.ContainerState_CONTAINER_RUNNING}}},
			{name: "same host netns", pod: makePod("same-netns", "", 0, "/proc/self/ns/net")},
			{name: "missing netns Pid>0", pod: makePod("live-missing-pid", "", 42, missingNetns)},
			{name: "missing netns running container", pod: makePod("live-missing-ctr", "", 0, missingNetns), containers: []*api.Container{{Id: "c-2", PodSandboxId: "live-missing-ctr", State: api.ContainerState_CONTAINER_RUNNING}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p, _ := newPlugin("", nil, nil)
				if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{tc.pod}, tc.containers); err == nil {
					t.Fatalf("expected Synchronize to fail closed for %s", tc.name)
				}
			})
		}
		if shouldSkipStaleSandbox(makePod("stale", "", 0, ""), 0, os.ErrNotExist) {
			t.Fatalf("expected bare os.ErrNotExist not to be skipped")
		}
	})

	t.Run("fails closed on node-wide failures", func(t *testing.T) {
		errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer errSrv.Close()

		for name, cfg := range map[string]*portalPlugin{
			"listHostLinks": func() *portalPlugin { p, _ := newPlugin("", errors.New("ip link failed"), nil); return p }(),
			"iptables":      func() *portalPlugin { p, _ := newPlugin("", nil, errors.New("iptables-restore failed")); return p }(),
			"proxySync":     func() *portalPlugin { p, _ := newPlugin(errSrv.URL, nil, nil); return p }(),
		} {
			if _, err := cfg.Synchronize(t.Context(), []*api.PodSandbox{livePod}, nil); err == nil {
				t.Errorf("expected Synchronize to fail on %s error", name)
			}
		}
	})

	t.Run("RunPodSandbox stays fail-closed on missing or host netns", func(t *testing.T) {
		p, _ := newPlugin("", nil, nil)
		for _, pod := range []*api.PodSandbox{
			makePod("run-no-netns", "", 0, ""),
			makePod("run-missing-netns", "", 0, missingNetns),
			makePod("run-host-netns", "", 42, "/proc/self/ns/net"),
		} {
			if err := p.RunPodSandbox(t.Context(), pod); err == nil {
				t.Errorf("expected RunPodSandbox to fail closed for %s", pod.Name)
			}
		}
	})
}
