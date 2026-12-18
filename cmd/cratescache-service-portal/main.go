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
	"log"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/gke-labs/service-portals/pkg/httpcache"
)

const defaultUserAgent = "cratescache-service-portal (https://github.com/gke-labs/service-portals)"

func newConfig() httpcache.Config {
	var cfg httpcache.Config
	cfg.InitDefaults()
	cfg.MatchRule = matchCratesRule
	cfg.DefaultUserAgent = defaultUserAgent
	return cfg
}

func matchCratesRule(host, escapedPath, rawQuery string) httpcache.Rule {
	if rawQuery != "" || !strings.HasPrefix(escapedPath, "/") {
		return httpcache.Rule{Deny: true}
	}
	segs := strings.Split(escapedPath[1:], "/")
	switch host {
	case "static.crates.io":
		if len(segs) == 3 && segs[0] == "crates" && isCrateName(segs[1]) {
			if rest, ok := strings.CutPrefix(segs[2], segs[1]+"-"); ok {
				if ver, ok := strings.CutSuffix(rest, ".crate"); ok && isValidSegment(ver) {
					return httpcache.Rule{Immutable: true, CacheKey: "https://static.crates.io/crates/" + segs[1] + "/" + segs[1] + "-" + ver + ".crate"}
				}
			}
		}
	case "crates.io":
		if len(segs) == 6 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "crates" && segs[5] == "download" &&
			isCrateName(segs[3]) && isValidSegment(segs[4]) {
			return httpcache.Rule{
				Immutable:      true,
				RequireOffHost: "crates.io",
				CacheKey:       "https://static.crates.io/crates/" + segs[3] + "/" + segs[3] + "-" + segs[4] + ".crate",
			}
		}
	case "index.crates.io":
		if isSparseIndexPath(segs) {
			return httpcache.Rule{}
		}
	}
	return httpcache.Rule{Deny: true}
}

func isSparseIndexPath(segs []string) bool {
	switch len(segs) {
	case 1:
		return segs[0] == "config.json"
	case 2:
		return (segs[0] == "1" && len(segs[1]) == 1 || segs[0] == "2" && len(segs[1]) == 2) && isCrateName(segs[1])
	case 3:
		name := segs[2]
		if !isCrateName(name) {
			return false
		}
		if segs[0] == "3" {
			return len(name) == 3 && strings.EqualFold(segs[1], name[:1])
		}
		return len(name) >= 4 && strings.EqualFold(segs[0], name[:2]) && strings.EqualFold(segs[1], name[2:4])
	}
	return false
}

func isCrateName(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-')
	}) < 0
}

func isValidSegment(seg string) bool {
	u, err := url.PathUnescape(seg)
	return seg != "" && err == nil && u != "" && u != "." && u != ".." &&
		!strings.ContainsFunc(u, func(r rune) bool { return r == '/' || r == '\\' || r == 0 })
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := httpcache.Run(ctx, "cratescache-service-portal", os.Args[1:], newConfig())
	stop()
	if err != nil {
		log.Fatal(err)
	}
}
