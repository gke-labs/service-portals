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
	"context"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"

	"k8s.io/klog/v2"
)

// ParsePodIPv4 extracts the first non-loopback IPv4 address from "ip -o -4 addr show" output.
func ParsePodIPv4(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			nameField := strings.TrimSuffix(fields[1], ":")
			if nameField == "lo" || strings.HasPrefix(nameField, "lo@") {
				continue
			}
		}
		for i, f := range fields {
			if f == "inet" && i+1 < len(fields) {
				cidr := fields[i+1]
				if ip, _, err := net.ParseCIDR(cidr); err == nil && !ip.IsLoopback() {
					return ip.String()
				}
			}
		}
	}
	return ""
}

// ParsePodIPv6 extracts the first non-loopback, non-link-local IPv6 address from "ip -o -6 addr show" output.
func ParsePodIPv6(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "inet6" && i+1 < len(fields) {
				if ip, _, err := net.ParseCIDR(fields[i+1]); err == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
					return ip.String()
				}
			}
		}
	}
	return ""
}

// DiscoverPodIPs extracts pod IPv4 and IPv6 addresses from podIPs, falling back
// to nsenter only for missing address families (and skipping IPv6 nsenter when
// discoverIPv6 is false).
func DiscoverPodIPs(ctx context.Context, podIPs []string, netnsPath string, discoverIPv6 bool) (string, string, error) {
	log := klog.FromContext(ctx)
	var podIPv4, podIPv6 string
	for _, s := range podIPs {
		if ip := net.ParseIP(s); ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			if ip.To4() != nil && podIPv4 == "" {
				podIPv4 = s
			} else if ip.To4() == nil && podIPv6 == "" {
				podIPv6 = s
			}
		}
	}

	needV4 := podIPv4 == ""
	needV6 := discoverIPv6 && podIPv6 == ""
	if (!needV4 && !needV6) || netnsPath == "" {
		return podIPv4, podIPv6, nil
	}

	args := []string{"--net=" + netnsPath, "ip", "-o"}
	switch {
	case needV4 && !needV6:
		args = append(args, "-4")
	case !needV4 && needV6:
		args = append(args, "-6")
	}
	args = append(args, "addr", "show")

	ipOut, err := exec.CommandContext(ctx, "nsenter", args...).CombinedOutput()
	if err != nil {
		log.Error(err, "Could not determine pod IPs via nsenter", "args", args, "output", string(ipOut))
		return "", "", fmt.Errorf("nsenter %s: %w (output: %s)", strings.Join(args[1:], " "), err, ipOut)
	}
	if needV4 {
		podIPv4 = ParsePodIPv4(string(ipOut))
	}
	if needV6 {
		podIPv6 = ParsePodIPv6(string(ipOut))
	}
	return podIPv4, podIPv6, nil
}

// DiscoverNodeIPv6 finds the first global, non-loopback, non-link-local IPv6 address on the node.
func DiscoverNodeIPv6() string {
	hCmd := exec.Command("ip", "-o", "-6", "addr", "show", "scope", "global")
	if out, err := hCmd.CombinedOutput(); err != nil {
		klog.V(2).Infof("Could not determine node IPv6 via ip command: %v", err)
	} else if ip := ParsePodIPv6(string(out)); ip != "" {
		return ip
	}

	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok {
			ip := ipNet.IP
			if ip.To4() == nil && ip.To16() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				return ip.String()
			}
		}
	}
	return ""
}

// parseHostLinks maps each "link-netns <name>" entry in "ip -o link show" output
// to its host-side interface name.
func parseHostLinks(output string) map[string]string {
	links := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		rawName := strings.TrimSuffix(fields[1], ":")
		if atIdx := strings.Index(rawName, "@"); atIdx != -1 {
			rawName = rawName[:atIdx]
		}
		if rawName == "" || rawName == "lo" {
			continue
		}
		for i := 2; i < len(fields)-1; i++ {
			if fields[i] == "link-netns" && fields[i+1] != "" {
				if _, exists := links[fields[i+1]]; !exists {
					links[fields[i+1]] = rawName
				}
				break
			}
		}
	}
	return links
}

// ListHostLinks snapshots host-side interfaces linked to named network namespaces
// via a single "ip -o link show" invocation, keyed by netns basename.
func ListHostLinks(ctx context.Context) (map[string]string, error) {
	out, err := exec.CommandContext(ctx, "ip", "-o", "link", "show").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("ip -o link show: %w (output: %s)", err, out)
	}
	return parseHostLinks(string(out)), nil
}

// FindHostInterface discovers the host-side peer interface for a container netns
// by matching "link-netns <netnsBasename>" in hostLinks (fetching a fresh
// "ip -o link show" snapshot via ListHostLinks when hostLinks is nil).
func FindHostInterface(ctx context.Context, netnsPath string, hostLinks map[string]string) (string, error) {
	if hostLinks == nil {
		var err error
		hostLinks, err = ListHostLinks(ctx)
		if err != nil {
			return "", err
		}
	}

	if base := filepath.Base(netnsPath); base != "" && base != "." && base != "/" {
		if hostIface := hostLinks[base]; hostIface != "" {
			return hostIface, nil
		}
	}

	return "", fmt.Errorf("could not identify host-side interface for netns %s", netnsPath)
}
