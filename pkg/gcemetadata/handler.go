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

// Package gcemetadata provides a read-only fake GCE metadata HTTP handler
// serving placeholder OAuth2 tokens and synthetic project/instance attributes.
package gcemetadata

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"k8s.io/klog/v2"
)

const (
	flavorHeader = "Metadata-Flavor"
	flavorGoogle = "Google"
	v1Prefix     = "/computeMetadata/v1"
	contentText  = "text/plain; charset=utf-8"
	contentJSON  = "application/json"
)

// Config configures the fake GCE metadata HTTP handler.
type Config struct {
	AccessToken               string        // Non-secret placeholder bearer token; real swap happens in the proxy.
	TokenTTL                  time.Duration // Lifetime reported as expires_in on token responses.
	ProjectID                 string        // Default project ID (404 if unset and header absent).
	NumericProjectID          string        // Default numeric project ID (404 if unset and header absent).
	ProjectIDHeader           string        // Opt-in request header overriding ProjectID.
	NumericProjectIDHeader    string        // Opt-in request header overriding NumericProjectID.
	ServiceAccountEmailHeader string        // Opt-in request header overriding ServiceAccountEmail.
	ServiceAccountEmail       string        // Default service account email exposed alongside "default".
	Scopes                    []string      // OAuth2 scopes reported for the service account.
	Zone                      string        // Synthetic instance zone (projects/<num>/zones/<zone>).
	InstanceID                string        // Synthetic instance ID.
}

// InitDefaults sets safe synthetic defaults with opt-in per-request headers disabled.
func (c *Config) InitDefaults() {
	c.AccessToken = "service-portal-placeholder-token"
	c.TokenTTL = time.Hour
	c.ServiceAccountEmail = "service-portal@service-portal.invalid"
	c.Scopes = []string{"https://www.googleapis.com/auth/cloud-platform"}
	c.Zone = "projects/0/zones/us-central1-a"
	c.InstanceID = "1000000000000000001"
}

type serviceAccountInfo struct {
	Aliases []string `json:"aliases"`
	Email   string   `json:"email,omitempty"`
	Scopes  []string `json:"scopes"`
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
	TokenType   string `json:"token_type"`
}

// Handler serves synthetic GCE Metadata v1 endpoints via http.ServeMux.
type Handler struct {
	cfg Config
	mux *http.ServeMux
}

// NewHandler creates a fake GCE metadata handler from cfg.
// Callers should call cfg.InitDefaults() before overriding fields.
func NewHandler(cfg Config) (*Handler, error) {
	cfg.AccessToken = strings.TrimSpace(cfg.AccessToken)
	cfg.ProjectID = strings.TrimSpace(cfg.ProjectID)
	cfg.NumericProjectID = strings.TrimSpace(cfg.NumericProjectID)
	cfg.ProjectIDHeader = strings.TrimSpace(cfg.ProjectIDHeader)
	cfg.NumericProjectIDHeader = strings.TrimSpace(cfg.NumericProjectIDHeader)
	cfg.ServiceAccountEmail = strings.TrimSpace(cfg.ServiceAccountEmail)
	cfg.ServiceAccountEmailHeader = strings.TrimSpace(cfg.ServiceAccountEmailHeader)
	cfg.Zone = strings.TrimSpace(cfg.Zone)
	cfg.InstanceID = strings.TrimSpace(cfg.InstanceID)

	if cfg.AccessToken == "" {
		return nil, fmt.Errorf("access token must not be empty")
	}
	if cfg.TokenTTL < time.Second {
		return nil, fmt.Errorf("token TTL must be at least 1s, got %v", cfg.TokenTTL)
	}
	// Clone into a non-nil slice so recursive JSON encodes [] rather than null.
	cfg.Scopes = append([]string{}, cfg.Scopes...)

	h := &Handler{cfg: cfg, mux: http.NewServeMux()}
	h.handleValue("/{$}", "", "computeMetadata/\n")
	h.handleValue(v1Prefix+"/{$}", "", "instance/\nproject/\n")
	h.handleValue(v1Prefix+"/instance/zone", "", cfg.Zone)
	h.handleValue(v1Prefix+"/instance/id", "", cfg.InstanceID)
	h.handleValue(v1Prefix+"/project/project-id", cfg.ProjectIDHeader, cfg.ProjectID)
	h.handleValue(v1Prefix+"/project/numeric-project-id", cfg.NumericProjectIDHeader, cfg.NumericProjectID)
	h.mux.HandleFunc(v1Prefix+"/instance/service-accounts/{$}", h.serveServiceAccountList)
	h.mux.HandleFunc(v1Prefix+"/instance/service-accounts/{account}/{$}", h.serveServiceAccount)
	h.mux.HandleFunc(v1Prefix+"/instance/service-accounts/{account}/{attr}", h.serveServiceAccount)
	return h, nil
}

// ServeHTTP enforces read-only methods and GCE Metadata-Flavor checks before
// dispatching to the metadata ServeMux.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(flavorHeader, flavorGoogle)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Check the cleaned path so traversal segments cannot bypass the v1 flavor gate.
	clean := path.Clean(r.URL.Path)
	if (clean == v1Prefix || strings.HasPrefix(clean, v1Prefix+"/")) && r.Header.Get(flavorHeader) != flavorGoogle {
		http.Error(w, "Missing Metadata-Flavor:Google header.", http.StatusForbidden)
		return
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleValue(pattern, header, fallback string) {
	h.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		serveValue(w, r, resolve(r, header, fallback))
	})
}

// serveServiceAccountList lists default and any resolved service account email.
func (h *Handler) serveServiceAccountList(w http.ResponseWriter, r *http.Request) {
	email := resolve(r, h.cfg.ServiceAccountEmailHeader, h.cfg.ServiceAccountEmail)
	if isRecursive(r) {
		info := serviceAccountInfo{Aliases: []string{"default"}, Email: email, Scopes: h.cfg.Scopes}
		accounts := map[string]serviceAccountInfo{"default": info}
		if email != "" {
			accounts[email] = info
		}
		writeJSON(w, r, accounts)
		return
	}

	body := "default/\n"
	if email != "" && email != "default" {
		body += email + "/\n"
	}
	writeBody(w, r, contentText, []byte(body))
}

// serveServiceAccount serves per-account directory listings, attributes, and tokens.
func (h *Handler) serveServiceAccount(w http.ResponseWriter, r *http.Request) {
	email := resolve(r, h.cfg.ServiceAccountEmailHeader, h.cfg.ServiceAccountEmail)
	account := r.PathValue("account")
	if account != "default" && (email == "" || account != email) {
		http.NotFound(w, r)
		return
	}

	switch r.PathValue("attr") {
	case "":
		if isRecursive(r) {
			info := serviceAccountInfo{Aliases: []string{"default"}, Email: email, Scopes: h.cfg.Scopes}
			writeJSON(w, r, info)
			return
		}
		listing := "aliases\nscopes\ntoken\n"
		if email != "" {
			listing = "aliases\nemail\nscopes\ntoken\n"
		}
		writeBody(w, r, contentText, []byte(listing))
	case "email":
		serveValue(w, r, email)
	case "aliases":
		writeBody(w, r, contentText, []byte("default\n"))
	case "scopes":
		var body []byte
		if len(h.cfg.Scopes) > 0 {
			body = []byte(strings.Join(h.cfg.Scopes, "\n") + "\n")
		}
		writeBody(w, r, contentText, body)
	case "token":
		writeJSON(w, r, tokenResponse{
			AccessToken: h.cfg.AccessToken,
			ExpiresIn:   int64(h.cfg.TokenTTL / time.Second),
			TokenType:   "Bearer",
		})
	default:
		http.NotFound(w, r)
	}
}

func isRecursive(r *http.Request) bool {
	return strings.EqualFold(r.URL.Query().Get("recursive"), "true")
}

func resolve(r *http.Request, header, fallback string) string {
	if header != "" {
		if value := strings.TrimSpace(r.Header.Get(header)); value != "" {
			return value
		}
	}
	return fallback
}

func serveValue(w http.ResponseWriter, r *http.Request, value string) {
	if value == "" {
		http.NotFound(w, r)
		return
	}
	writeBody(w, r, contentText, []byte(value))
}

func writeJSON(w http.ResponseWriter, r *http.Request, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		klog.FromContext(r.Context()).Error(err, "marshaling metadata response")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeBody(w, r, contentJSON, body)
}

func writeBody(w http.ResponseWriter, r *http.Request, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		if _, err := w.Write(body); err != nil {
			klog.FromContext(r.Context()).Error(err, "writing metadata response")
		}
	}
}
