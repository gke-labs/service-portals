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

package networking

import (
	"testing"
)

func TestParsePodIPv4(t *testing.T) {
	tests := []struct {
		name       string
		output     string
		expectedIP string
	}{
		{
			name: "standard ip addr output",
			output: `1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
2: eth0    inet 10.244.0.6/24 brd 10.244.0.255 scope global eth0\       valid_lft forever preferred_lft forever`,
			expectedIP: "10.244.0.6",
		},
		{
			name:       "empty output",
			output:     "",
			expectedIP: "",
		},
		{
			name: "no inet address on eth0",
			output: `1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
2: eth0    inet6 fe80::42:aff:fef4:6/64 scope link \       valid_lft forever preferred_lft forever`,
			expectedIP: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ip := ParsePodIPv4(tc.output)
			if ip != tc.expectedIP {
				t.Errorf("expected pod IP %q, got %q", tc.expectedIP, ip)
			}
		})
	}
}

func TestParsePodIPv6(t *testing.T) {
	tests := []struct {
		name       string
		output     string
		expectedIP string
	}{
		{
			name: "standard ip -6 addr output with global and link-local",
			output: `1: lo    inet6 ::1/128 scope host \       valid_lft forever preferred_lft forever
2: eth0    inet6 fd00:10:244::6/64 scope global dynamic mngtmpaddr \       valid_lft 86395sec preferred_lft 14395sec
2: eth0    inet6 fe80::42:aff:fef4:6/64 scope link \       valid_lft forever preferred_lft forever`,
			expectedIP: "fd00:10:244::6",
		},
		{
			name:       "empty output",
			output:     "",
			expectedIP: "",
		},
		{
			name: "only link-local on eth0",
			output: `1: lo    inet6 ::1/128 scope host
2: eth0    inet6 fe80::42:aff:fef4:6/64 scope link`,
			expectedIP: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ip := ParsePodIPv6(tc.output)
			if ip != tc.expectedIP {
				t.Errorf("expected pod IPv6 %q, got %q", tc.expectedIP, ip)
			}
		})
	}
}

func TestDiscoverPodIPs(t *testing.T) {
	t.Run("dual-stack IPs from slice avoids nsenter", func(t *testing.T) {
		ips := []string{"10.244.0.5", "fd00:10:244::5"}
		v4, v6, err := DiscoverPodIPs(t.Context(), ips, "/nonexistent/netns", true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if v4 != "10.244.0.5" || v6 != "fd00:10:244::5" {
			t.Errorf("got v4=%q v6=%q, want 10.244.0.5 and fd00:10:244::5", v4, v6)
		}
	})

	t.Run("ipv4 only skips IPv6 nsenter when discoverIPv6 is false", func(t *testing.T) {
		ips := []string{"10.244.0.5"}
		v4, v6, err := DiscoverPodIPs(t.Context(), ips, "/nonexistent/netns", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if v4 != "10.244.0.5" || v6 != "" {
			t.Errorf("got v4=%q v6=%q, want 10.244.0.5 and empty", v4, v6)
		}
	})

	t.Run("dual-stack IPs from slice still reported when discoverIPv6 is false", func(t *testing.T) {
		ips := []string{"10.244.0.5", "fd00:10:244::5"}
		v4, v6, err := DiscoverPodIPs(t.Context(), ips, "/nonexistent/netns", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if v4 != "10.244.0.5" || v6 != "fd00:10:244::5" {
			t.Errorf("got v4=%q v6=%q, want 10.244.0.5 and fd00:10:244::5", v4, v6)
		}
	})

	t.Run("ipv4 only with discoverIPv6 true falls back to nsenter and fails closed", func(t *testing.T) {
		if _, _, err := DiscoverPodIPs(t.Context(), []string{"10.244.0.5"}, "/nonexistent/netns", true); err == nil {
			t.Fatalf("expected error from nsenter IPv6 discovery on nonexistent netns")
		}
	})

	t.Run("missing IPv4 falls back to nsenter and fails closed", func(t *testing.T) {
		if _, _, err := DiscoverPodIPs(t.Context(), nil, "/nonexistent/netns", false); err == nil {
			t.Fatalf("expected error from nsenter IPv4 discovery on nonexistent netns")
		}
	})
}

func TestParseHostLinks(t *testing.T) {
	hostLinkOutput := `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
11: veth04ae4f5@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master cbr0 state UP mode DEFAULT group default \    link/ether 8e:7b:42:01:23:45 brd ff:ff:ff:ff:ff:ff link-netns cni-12345
12: vethb9c6f2a@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master cbr0 state UP mode DEFAULT group default \    link/ether 9a:8b:7c:6d:5e:4f brd ff:ff:ff:ff:ff:ff link-netns 2408b066-51d1-44fe-9892-0b2a74cbf5e9
13: veth999@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master cbr0 state UP mode DEFAULT group default \    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff link-netnsid 0`

	links := parseHostLinks(hostLinkOutput)
	tests := []struct {
		name          string
		netnsBasename string
		expectedIface string
	}{
		{
			name:          "matching netns basename",
			netnsBasename: "2408b066-51d1-44fe-9892-0b2a74cbf5e9",
			expectedIface: "vethb9c6f2a",
		},
		{
			name:          "prefix does not match longer basename",
			netnsBasename: "cni-123",
			expectedIface: "",
		},
		{
			name:          "unmatched netns basename",
			netnsBasename: "nonexistent-netns",
			expectedIface: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if iface := links[tc.netnsBasename]; iface != tc.expectedIface {
				t.Errorf("expected host interface %q, got %q", tc.expectedIface, iface)
			}
		})
	}
	if len(links) != 2 {
		t.Errorf("expected 2 parsed host links (ignoring lo and link-netnsid), got %d: %v", len(links), links)
	}
}

func TestFindHostInterface(t *testing.T) {
	snapshot := map[string]string{
		"cni-12345": "veth04ae4f5",
	}

	t.Run("resolves from host link snapshot", func(t *testing.T) {
		iface, err := FindHostInterface(t.Context(), "/var/run/netns/cni-12345", snapshot)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if iface != "veth04ae4f5" {
			t.Errorf("got %q, want %q", iface, "veth04ae4f5")
		}
	})

	t.Run("fails closed when netns is missing from snapshot", func(t *testing.T) {
		if _, err := FindHostInterface(t.Context(), "/var/run/netns/cni-missing", snapshot); err == nil {
			t.Fatalf("expected error on missing netns")
		}
	})
}
