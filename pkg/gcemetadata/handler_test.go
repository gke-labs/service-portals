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

package gcemetadata

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHandler(t *testing.T) {
	if _, err := NewHandler(Config{TokenTTL: time.Minute}); err == nil {
		t.Fatal("expected error for empty AccessToken")
	}
	if _, err := NewHandler(Config{AccessToken: "tok", TokenTTL: time.Millisecond}); err == nil {
		t.Fatal("expected error for sub-second TokenTTL")
	}

	mustNew := func(customize func(*Config)) *Handler {
		t.Helper()
		var cfg Config
		cfg.InitDefaults()
		if customize != nil {
			customize(&cfg)
		}
		h, err := NewHandler(cfg)
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		return h
	}

	defaultHandler := mustNew(nil)
	emptyEmailHandler := mustNew(func(cfg *Config) {
		cfg.ServiceAccountEmail = ""
	})
	configuredHandler := mustNew(func(cfg *Config) {
		cfg.AccessToken = "placeholder-token"
		cfg.TokenTTL = 10 * time.Minute
		cfg.ProjectID = "default-project"
		cfg.NumericProjectID = "111"
		cfg.ServiceAccountEmail = "default@default-project.iam.gserviceaccount.com"
		cfg.ProjectIDHeader = "X-GCE-Project-ID"
		cfg.NumericProjectIDHeader = "X-GCE-Numeric-Project-ID"
		cfg.ServiceAccountEmailHeader = "X-GCE-Service-Account-Email"
	})

	override := map[string]string{
		"X-GCE-Project-ID":            "pod-project",
		"X-GCE-Numeric-Project-ID":    "222",
		"X-GCE-Service-Account-Email": "pod@pod-project.iam.gserviceaccount.com",
	}

	const (
		accountsPrefix   = v1Prefix + "/instance/service-accounts/"
		defaultEmail     = "service-portal@service-portal.invalid"
		podEmail         = "pod@pod-project.iam.gserviceaccount.com"
		defaultScope     = "https://www.googleapis.com/auth/cloud-platform"
		wantDefaultToken = `{"access_token":"service-portal-placeholder-token","expires_in":3600,"token_type":"Bearer"}`
		wantPodToken     = `{"access_token":"placeholder-token","expires_in":600,"token_type":"Bearer"}`
		wantDefaultInfo  = `{"aliases":["default"],"email":"` + defaultEmail + `","scopes":["` + defaultScope + `"]}`
		wantEmptyInfo    = `{"aliases":["default"],"scopes":["` + defaultScope + `"]}`
		wantPodInfo      = `{"aliases":["default"],"email":"` + podEmail + `","scopes":["` + defaultScope + `"]}`
		wantPodAccounts  = `{"default":` + wantPodInfo + `,"` + podEmail + `":` + wantPodInfo + `}`
	)

	// Unset fields default to: handler=defaultHandler, method=GET, wantCode=200,
	// and Metadata-Flavor: Google unless noFlavor is true.
	for _, tc := range []struct {
		handler         http.Handler
		method          string
		path            string
		headers         map[string]string
		noFlavor        bool
		wantCode        int
		wantContentType string
		wantBody        string
	}{
		// Read-only method enforcement and Metadata-Flavor gating.
		{path: "/", noFlavor: true, wantBody: "computeMetadata/\n"},
		{method: http.MethodHead, path: "/", noFlavor: true},
		{method: http.MethodPost, path: v1Prefix + "/project/project-id", wantCode: http.StatusMethodNotAllowed},
		{path: v1Prefix + "/project/project-id", noFlavor: true, wantCode: http.StatusForbidden},
		{path: "/a/.." + v1Prefix + "/project/project-id", noFlavor: true, wantCode: http.StatusForbidden},

		// Out-of-the-box defaults: opt-in headers disabled, synthetic attributes and default email active.
		{path: v1Prefix + "/project/project-id", headers: override, wantCode: http.StatusNotFound},
		{path: v1Prefix + "/instance/zone", wantBody: "projects/0/zones/us-central1-a"},
		{path: v1Prefix + "/instance/id", wantBody: "1000000000000000001"},
		{path: accountsPrefix, wantBody: "default/\n" + defaultEmail + "/\n"},
		{path: accountsPrefix + "default/", wantBody: "aliases\nemail\nscopes\ntoken\n"},
		{path: accountsPrefix + "default/email", wantBody: defaultEmail},
		{path: accountsPrefix + "default/aliases", wantBody: "default\n"},
		{path: accountsPrefix + "default/scopes", wantBody: defaultScope + "\n"},
		{path: accountsPrefix + "default/?recursive=true", wantContentType: contentJSON, wantBody: wantDefaultInfo},
		{path: accountsPrefix + defaultEmail + "/token", wantContentType: contentJSON, wantBody: wantDefaultToken},
		{path: accountsPrefix + "other@example.com/token", wantCode: http.StatusNotFound},

		// Explicit empty ServiceAccountEmail omits email consistently from listings, JSON, and /email.
		{handler: emptyEmailHandler, path: accountsPrefix, wantBody: "default/\n"},
		{handler: emptyEmailHandler, path: accountsPrefix + "default/", wantBody: "aliases\nscopes\ntoken\n"},
		{
			handler:         emptyEmailHandler,
			path:            accountsPrefix + "default/?recursive=true",
			wantContentType: contentJSON,
			wantBody:        wantEmptyInfo,
		},
		{handler: emptyEmailHandler, path: accountsPrefix + "default/email", wantCode: http.StatusNotFound},

		// Configured defaults, opt-in header overrides, email-addressed token, and recursive account map.
		{handler: configuredHandler, path: v1Prefix + "/project/project-id", wantBody: "default-project"},
		{handler: configuredHandler, path: v1Prefix + "/project/project-id", headers: override, wantBody: "pod-project"},
		{handler: configuredHandler, path: v1Prefix + "/project/numeric-project-id", headers: override, wantBody: "222"},
		{
			handler:         configuredHandler,
			path:            accountsPrefix + podEmail + "/token?scopes=cloud-platform",
			headers:         override,
			wantContentType: contentJSON,
			wantBody:        wantPodToken,
		},
		{
			handler:         configuredHandler,
			path:            accountsPrefix + "?recursive=true",
			headers:         override,
			wantContentType: contentJSON,
			wantBody:        wantPodAccounts,
		},
	} {
		handler := tc.handler
		if handler == nil {
			handler = defaultHandler
		}
		method := tc.method
		if method == "" {
			method = http.MethodGet
		}
		wantCode := tc.wantCode
		if wantCode == 0 {
			wantCode = http.StatusOK
		}

		req := httptest.NewRequest(method, tc.path, nil)
		if !tc.noFlavor {
			req.Header.Set(flavorHeader, flavorGoogle)
		}
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Header().Get(flavorHeader) != flavorGoogle {
			t.Errorf("%s %s missing Metadata-Flavor header", method, tc.path)
		}
		if rec.Code != wantCode {
			t.Errorf("%s %s status = %d, want %d", method, tc.path, rec.Code, wantCode)
		}
		if wantCode == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s %s Allow = %q, want GET, HEAD", method, tc.path, rec.Header().Get("Allow"))
		}
		if tc.wantContentType != "" && rec.Header().Get("Content-Type") != tc.wantContentType {
			t.Errorf("%s %s Content-Type = %q, want %q", method, tc.path, rec.Header().Get("Content-Type"), tc.wantContentType)
		}
		if (tc.wantBody != "" || method == http.MethodHead) && rec.Body.String() != tc.wantBody {
			t.Errorf("%s %s body = %q, want %q", method, tc.path, rec.Body.String(), tc.wantBody)
		}
	}
}
