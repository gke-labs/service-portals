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
	"sync"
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

	// Mock findHostInterface
	hostIface := "veth-dual"
	podIPv4, podIPv6, err := networking.DiscoverPodIPs(t.Context(), pod.Ips, "")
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

func waitForSync(t *testing.T, p *portalPlugin) {
	t.Helper()
	p.mu.Lock()
	done := p.lastSyncDone
	p.mu.Unlock()
	if done != nil {
		<-done
	}
}

func makeInterceptedPod(i int) *api.PodSandbox {
	return &api.PodSandbox{
		Id:        fmt.Sprintf("sandbox-%d", i),
		Uid:       fmt.Sprintf("uid-%d", i),
		Namespace: "default",
		Name:      fmt.Sprintf("pod-%d", i),
		Labels:    map[string]string{interceptLabelKey: interceptLabelVal},
		Ips:       []string{fmt.Sprintf("10.244.0.%d", i+10)},
	}
}

func TestSynchronize_HighPodDensityReturnsImmediately(t *testing.T) {
	pm := portals.NewPodMap()
	srv := httptest.NewServer(pm.AdminHandler())
	defer srv.Close()

	const numPods = 30
	var pods []*api.PodSandbox
	for i := 0; i < numPods; i++ {
		pods = append(pods, makeInterceptedPod(i))
	}
	// Mix in non-intercepted pods to verify they are skipped.
	for i := 0; i < 5; i++ {
		pods = append(pods, &api.PodSandbox{
			Id:        fmt.Sprintf("unmatched-%d", i),
			Uid:       fmt.Sprintf("unmatched-uid-%d", i),
			Namespace: "default",
			Name:      fmt.Sprintf("other-%d", i),
			Ips:       []string{fmt.Sprintf("10.244.1.%d", i+10)},
		})
	}

	firstEntered := make(chan struct{})
	releaseIptables := make(chan struct{})
	var enterOnce sync.Once
	var configuredCount int
	var countMu sync.Mutex

	p := &portalPlugin{
		cfg: pluginConfig{
			proxyHost:      "192.168.1.10",
			proxyPort:      "8080",
			proxyHTTPSPort: "8443",
			proxyDNSPort:   "1053",
			adminURL:       srv.URL,
		},
		pods:       make(map[string]podNetworkState),
		activePods: make(map[string]portals.PodInfo),
		resolveNet: func(_ context.Context, pod *api.PodSandbox) (string, string, string, error) {
			return "veth-" + pod.Id, pod.Ips[0], "", nil
		},
		runIptables: func(rules [][]string) error {
			// Gate netfilter setup until after Synchronize returns to deterministically
			// prove Synchronize does not block on per-pod netfilter setup.
			enterOnce.Do(func() { close(firstEntered) })
			<-releaseIptables
			countMu.Lock()
			configuredCount++
			countMu.Unlock()
			return nil
		},
	}
	p.startReconcileLoop(t.Context())

	// Simulate containerd cancelling the short Synchronize RPC context once it returns.
	rpcCtx, rpcCancel := context.WithCancel(t.Context())
	updates, err := p.Synchronize(rpcCtx, pods, nil)
	rpcCancel()

	if err != nil {
		t.Fatalf("Synchronize failed: %v", err)
	}
	if updates != nil {
		t.Fatalf("expected nil container updates, got %v", updates)
	}

	// Wait until background reconciliation has entered runIptables, then unblock it.
	<-firstEntered
	close(releaseIptables)
	waitForSync(t, p)

	countMu.Lock()
	gotConfigured := configuredCount
	countMu.Unlock()
	if gotConfigured != numPods {
		t.Fatalf("expected %d pods configured in background, got %d", numPods, gotConfigured)
	}

	p.mu.Lock()
	gotPods := len(p.pods)
	p.mu.Unlock()
	if gotPods != numPods {
		t.Fatalf("expected %d tracked pods, got %d", numPods, gotPods)
	}

	for i := 0; i < numPods; i++ {
		ip := fmt.Sprintf("10.244.0.%d", i+10)
		if info, ok := pm.GetPodByIP(ip); !ok || info.UID != fmt.Sprintf("uid-%d", i) {
			t.Errorf("expected proxy PodMap to contain pod uid-%d at IP %s", i, ip)
		}
	}
}

func TestSynchronize_StopPodSandboxRace(t *testing.T) {
	pm := portals.NewPodMap()
	srv := httptest.NewServer(pm.AdminHandler())
	defer srv.Close()

	pod1 := makeInterceptedPod(1)
	pod2 := makeInterceptedPod(2)

	pod1Started := make(chan struct{})
	releasePod1 := make(chan struct{})

	var mu sync.Mutex
	installed := map[string]int{}
	cleaned := map[string]int{}

	p := &portalPlugin{
		cfg: pluginConfig{
			proxyHost:      "192.168.1.10",
			proxyPort:      "8080",
			proxyHTTPSPort: "8443",
			proxyDNSPort:   "1053",
			adminURL:       srv.URL,
		},
		pods:       make(map[string]podNetworkState),
		activePods: make(map[string]portals.PodInfo),
		resolveNet: func(_ context.Context, pod *api.PodSandbox) (string, string, string, error) {
			if pod.Id == pod1.Id {
				close(pod1Started)
				<-releasePod1
			}
			return "veth-" + pod.Id, pod.Ips[0], "", nil
		},
		runIptables: func(rules [][]string) error {
			if len(rules) == 0 {
				return nil
			}
			first := strings.Join(rules[0], " ")
			if strings.Contains(first, "-N PORTAL_PR_") {
				iface := strings.TrimPrefix(rules[0][3], "PORTAL_PR_")
				mu.Lock()
				installed[iface]++
				mu.Unlock()
			} else if strings.Contains(first, "-D PREROUTING -i ") {
				iface := rules[0][5]
				mu.Lock()
				cleaned[iface]++
				mu.Unlock()
			}
			return nil
		},
		runIp6tables: func(rules [][]string) error { return nil },
	}
	p.startReconcileLoop(t.Context())

	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod1, pod2}, nil); err != nil {
		t.Fatalf("Synchronize failed: %v", err)
	}

	<-pod1Started
	if err := p.StopPodSandbox(t.Context(), pod2); err != nil {
		t.Fatalf("StopPodSandbox(pod2) failed: %v", err)
	}
	close(releasePod1)
	waitForSync(t, p)

	mu.Lock()
	defer mu.Unlock()
	if installed["veth-sandbox-1"] != 1 {
		t.Errorf("expected pod1 rules installed once, got %d", installed["veth-sandbox-1"])
	}
	if installed["veth-sandbox-2"] != 0 {
		t.Errorf("expected stopped pod2 NOT to have rules installed after StopPodSandbox, got %d", installed["veth-sandbox-2"])
	}
	if cleaned["veth-sandbox-2"] != 1 {
		t.Errorf("expected pod2 rules cleaned up once, got %d", cleaned["veth-sandbox-2"])
	}
	if _, ok := pm.GetPodByIP(pod2.Ips[0]); ok {
		t.Errorf("expected stopped pod2 to be absent from proxy PodMap")
	}
	if _, ok := pm.GetPodByIP(pod1.Ips[0]); !ok {
		t.Errorf("expected running pod1 to remain in proxy PodMap")
	}
}

func TestSynchronize_ConcurrentRunPodSandboxAndFailClosed(t *testing.T) {
	t.Run("RunPodSandbox preserved across background Synchronize PUT", func(t *testing.T) {
		pm := portals.NewPodMap()
		srv := httptest.NewServer(pm.AdminHandler())
		defer srv.Close()

		// Pod without pre-reported IPs forces a final PUT after background reconciliation finishes.
		syncPod := makeInterceptedPod(1)
		syncPod.Ips = nil
		newPod := makeInterceptedPod(2)

		syncStarted := make(chan struct{})
		releaseSync := make(chan struct{})

		p := &portalPlugin{
			cfg: pluginConfig{
				proxyHost:      "192.168.1.10",
				proxyPort:      "8080",
				proxyHTTPSPort: "8443",
				proxyDNSPort:   "1053",
				adminURL:       srv.URL,
			},
			pods:       make(map[string]podNetworkState),
			activePods: make(map[string]portals.PodInfo),
			resolveNet: func(_ context.Context, pod *api.PodSandbox) (string, string, string, error) {
				if pod.Id == syncPod.Id {
					close(syncStarted)
					<-releaseSync
					return "veth-sync-1", "10.244.0.11", "", nil
				}
				return "veth-new-2", pod.Ips[0], "", nil
			},
			runIptables: func(rules [][]string) error { return nil },
		}
		p.startReconcileLoop(t.Context())

		if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{syncPod}, nil); err != nil {
			t.Fatalf("Synchronize failed: %v", err)
		}
		<-syncStarted

		// Start a brand-new pod concurrently while Synchronize background reconcile is in flight.
		if err := p.RunPodSandbox(t.Context(), newPod); err != nil {
			t.Fatalf("RunPodSandbox(newPod) failed: %v", err)
		}

		close(releaseSync)
		waitForSync(t, p)

		if _, ok := pm.GetPodByIP("10.244.0.11"); !ok {
			t.Errorf("expected synchronized pod to be in proxy PodMap")
		}
		if _, ok := pm.GetPodByIP(newPod.Ips[0]); !ok {
			t.Errorf("expected concurrently started newPod to remain in proxy PodMap after Synchronize PUT")
		}
	})

	t.Run("RunPodSandbox fails closed and rolls back netfilter rules on proxy error", func(t *testing.T) {
		errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "proxy unavailable", http.StatusInternalServerError)
		}))
		defer errSrv.Close()

		pod := makeInterceptedPod(3)
		cleanedUp := false
		p := &portalPlugin{
			cfg: pluginConfig{
				proxyHost:      "192.168.1.10",
				proxyPort:      "8080",
				proxyHTTPSPort: "8443",
				proxyDNSPort:   "1053",
				adminURL:       errSrv.URL,
			},
			pods:       make(map[string]podNetworkState),
			activePods: make(map[string]portals.PodInfo),
			resolveNet: func(_ context.Context, pod *api.PodSandbox) (string, string, string, error) {
				return "veth-fail-3", pod.Ips[0], "", nil
			},
			runIptables: func(rules [][]string) error {
				if len(rules) > 0 && strings.Contains(strings.Join(rules[0], " "), "-D PREROUTING -i veth-fail-3") {
					cleanedUp = true
				}
				return nil
			},
			runIp6tables: func(rules [][]string) error { return nil },
		}

		if err := p.RunPodSandbox(t.Context(), pod); err == nil {
			t.Fatalf("expected RunPodSandbox to fail closed when proxy registration fails")
		}
		if !cleanedUp {
			t.Errorf("expected RunPodSandbox rollback to clean up host netfilter rules")
		}
		if len(p.pods) != 0 || len(p.activePods) != 0 {
			t.Errorf("expected empty pod tracking after rollback, got pods=%d activePods=%d", len(p.pods), len(p.activePods))
		}
	})

	t.Run("Synchronize evicts failed pod from activePods and proxy PodMap", func(t *testing.T) {
		pm := portals.NewPodMap()
		srv := httptest.NewServer(pm.AdminHandler())
		defer srv.Close()

		badPod := makeInterceptedPod(10)
		goodPod := makeInterceptedPod(11)

		p := &portalPlugin{
			cfg: pluginConfig{
				proxyHost:      "192.168.1.10",
				proxyPort:      "8080",
				proxyHTTPSPort: "8443",
				proxyDNSPort:   "1053",
				adminURL:       srv.URL,
			},
			pods:       make(map[string]podNetworkState),
			activePods: make(map[string]portals.PodInfo),
			resolveNet: func(_ context.Context, pod *api.PodSandbox) (string, string, string, error) {
				if pod.Id == badPod.Id {
					return "", "", "", errors.New("netns vanished")
				}
				return "veth-good-11", pod.Ips[0], "", nil
			},
			runIptables: func(rules [][]string) error { return nil },
		}
		p.startReconcileLoop(t.Context())

		if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{badPod, goodPod}, nil); err != nil {
			t.Fatalf("expected Synchronize to succeed without disconnecting plugin, got %v", err)
		}
		waitForSync(t, p)

		p.mu.Lock()
		_, hasGood := p.pods[goodPod.Id]
		_, hasBad := p.pods[badPod.Id]
		_, activeGood := p.activePods[goodPod.Uid]
		_, activeBad := p.activePods[badPod.Uid]
		p.mu.Unlock()
		if !hasGood || !activeGood {
			t.Errorf("expected healthy pod to be tracked in pods (%v) and activePods (%v)", hasGood, activeGood)
		}
		if hasBad || activeBad {
			t.Errorf("expected failed pod to be absent from pods (%v) and activePods (%v)", hasBad, activeBad)
		}
		if _, ok := pm.GetPodByIP(goodPod.Ips[0]); !ok {
			t.Errorf("expected healthy pod to be present in proxy PodMap")
		}
		if _, ok := pm.GetPodByIP(badPod.Ips[0]); ok {
			t.Errorf("expected failed pod to be evicted from proxy PodMap")
		}

		// Also verify when the only pod in Synchronize fails, the proxy PodMap is cleared.
		if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{badPod}, nil); err != nil {
			t.Fatalf("Synchronize(only badPod) failed: %v", err)
		}
		waitForSync(t, p)

		p.mu.Lock()
		activeLen := len(p.activePods)
		p.mu.Unlock()
		if activeLen != 0 {
			t.Errorf("expected empty activePods when only pod fails, got %d", activeLen)
		}
		if _, ok := pm.GetPodByIP(badPod.Ips[0]); ok {
			t.Errorf("expected proxy PodMap to drop failed sole pod")
		}
	})

	t.Run("Second Synchronize supersedes in-flight reconciliation cleanly", func(t *testing.T) {
		pm := portals.NewPodMap()
		srv := httptest.NewServer(pm.AdminHandler())
		defer srv.Close()

		gen1Pod1 := makeInterceptedPod(20)
		gen1Pod2 := makeInterceptedPod(21)
		gen2Pod := makeInterceptedPod(22)

		gen1Started := make(chan struct{})
		releaseGen1 := make(chan struct{})
		var mu sync.Mutex
		configured := map[string]int{}

		p := &portalPlugin{
			cfg: pluginConfig{
				proxyHost:      "192.168.1.10",
				proxyPort:      "8080",
				proxyHTTPSPort: "8443",
				proxyDNSPort:   "1053",
				adminURL:       srv.URL,
			},
			pods:       make(map[string]podNetworkState),
			activePods: make(map[string]portals.PodInfo),
			resolveNet: func(_ context.Context, pod *api.PodSandbox) (string, string, string, error) {
				if pod.Id == gen1Pod1.Id {
					close(gen1Started)
					<-releaseGen1
				}
				mu.Lock()
				configured[pod.Id]++
				mu.Unlock()
				return "veth-" + pod.Id, pod.Ips[0], "", nil
			},
			runIptables: func(rules [][]string) error { return nil },
		}
		p.startReconcileLoop(t.Context())

		if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{gen1Pod1, gen1Pod2}, nil); err != nil {
			t.Fatalf("Synchronize(gen1) failed: %v", err)
		}
		<-gen1Started

		if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{gen2Pod}, nil); err != nil {
			t.Fatalf("Synchronize(gen2) failed: %v", err)
		}
		close(releaseGen1)
		waitForSync(t, p)

		mu.Lock()
		gotGen1Pod2 := configured[gen1Pod2.Id]
		gotGen2Pod := configured[gen2Pod.Id]
		mu.Unlock()
		if gotGen1Pod2 != 0 {
			t.Errorf("expected stale gen1Pod2 not to be configured after gen2 superseded gen1, got %d", gotGen1Pod2)
		}
		if gotGen2Pod != 1 {
			t.Errorf("expected gen2Pod to be configured once, got %d", gotGen2Pod)
		}
		if _, ok := pm.GetPodByIP(gen2Pod.Ips[0]); !ok {
			t.Errorf("expected gen2Pod in proxy PodMap")
		}
		if _, ok := pm.GetPodByIP(gen1Pod1.Ips[0]); ok {
			t.Errorf("expected superseded gen1Pod1 to be absent from proxy PodMap")
		}
	})
}
