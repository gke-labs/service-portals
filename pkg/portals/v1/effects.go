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

package portalsv1

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// SecretResolver resolves a secret name to its token bytes.
// If the secret cannot be resolved, it returns a non-nil error.
type SecretResolver func(name string) ([]byte, error)

func ruleEffects(r *EgressRule) *HttpRuleEffects {
	if r == nil {
		return nil
	}
	if r.Http != nil {
		return r.Http.Effects
	}
	if r.Https != nil {
		return r.Https.Effects
	}
	return nil
}

// BackendURL returns the parsed backend forwarding URL configured on the
// rule's effects, or (nil, nil) if no backend URL is configured.
func (r *EgressRule) BackendURL() (*url.URL, error) {
	effects := ruleEffects(r)
	if effects == nil || effects.BackendUrl == "" {
		return nil, nil
	}
	return parseBackendURL(effects.BackendUrl)
}

type pendingHeader struct {
	matchedKeys []string
	header      string
	value       string
}

// ApplyEffects applies the EgressRule's effects to the request headers.
// Credentials are retrieved using the provided SecretResolver.
// Headers listed in replace_headers are replaced only when already present in the request.
// Headers listed in set_headers are unconditionally set when backend_url is configured.
func (r *EgressRule) ApplyEffects(headers http.Header, resolve SecretResolver) error {
	effects := ruleEffects(r)
	if effects == nil || (len(effects.ReplaceHeaders) == 0 && len(effects.SetHeaders) == 0) {
		return nil
	}
	if headers == nil {
		if len(effects.SetHeaders) > 0 {
			return errors.New("cannot apply set_headers to nil headers")
		}
		return nil
	}

	var pending []pendingHeader

	for _, rh := range effects.ReplaceHeaders {
		if rh == nil || rh.Header == "" {
			continue
		}

		var matchedKeys []string
		for k := range headers {
			if strings.EqualFold(k, rh.Header) {
				matchedKeys = append(matchedKeys, k)
			}
		}
		if len(matchedKeys) == 0 {
			continue
		}

		if rh.ActorJwt != nil {
			return errors.New("actor_jwt credential source is not supported")
		}

		secretName, err := parseCredentialURI(rh.CredentialUri)
		if err != nil {
			return err
		}
		if resolve == nil {
			return fmt.Errorf("resolving secret %q: no secret resolver provided", secretName)
		}

		secretBytes, err := resolve(secretName)
		if err != nil {
			return fmt.Errorf("resolving secret %q: %w", secretName, err)
		}
		if secretBytes == nil {
			return fmt.Errorf("resolving secret %q: secret not found", secretName)
		}
		if !isValidHeaderValue(string(secretBytes)) {
			return fmt.Errorf("resolving secret %q: credential value cannot be a header value", secretName)
		}

		pending = append(pending, pendingHeader{
			matchedKeys: matchedKeys,
			header:      rh.Header,
			value:       rh.Prefix + string(secretBytes),
		})
	}

	staticPending, setNames, err := prepareStaticHeaders(effects, headers)
	if err != nil {
		return err
	}
	pending = append(pending, staticPending...)

	if len(setNames) > 0 {
		stripFromConnectionHeader(headers, setNames)
	}
	for _, p := range pending {
		// Delete every case-insensitive map key before Set so non-canonical
		// client-supplied keys cannot survive alongside the canonical key and
		// let a sandbox spoof policy-injected headers.
		for _, k := range p.matchedKeys {
			delete(headers, k)
		}
		headers.Set(p.header, p.value)
	}

	return nil
}

// prepareStaticHeaders validates and stages set_headers for atomic application.
// Checking backend_url and delegating to validateSetHeaders ensures static
// per-pod headers are never sent to arbitrary external upstreams and unvalidated
// rules fail closed identically to Validate().
func prepareStaticHeaders(effects *HttpRuleEffects, headers http.Header) ([]pendingHeader, map[string]struct{}, error) {
	if len(effects.SetHeaders) == 0 {
		return nil, nil, nil
	}
	if _, err := parseBackendURL(effects.BackendUrl); err != nil {
		return nil, nil, fmt.Errorf("set_headers requires valid backend_url: %w", err)
	}
	setNames, errs := validateSetHeaders("set_headers", effects, nil)
	if err := errors.Join(errs...); err != nil {
		return nil, nil, err
	}

	pending := make([]pendingHeader, 0, len(effects.SetHeaders))
	for _, sh := range effects.SetHeaders {
		// Collect every case-insensitive map key so ApplyEffects deletes any
		// non-canonical client-supplied keys before calling headers.Set.
		var matched []string
		for k := range headers {
			if strings.EqualFold(k, sh.Header) {
				matched = append(matched, k)
			}
		}
		pending = append(pending, pendingHeader{
			matchedKeys: matched,
			header:      sh.Header,
			value:       sh.Value,
		})
	}

	return pending, setNames, nil
}

// stripFromConnectionHeader removes policy-injected header names from any
// client-supplied Connection header. Otherwise a hostile sandbox could send
// "Connection: <header>" to trick proxy.Forward's RFC 7230 hop-by-hop removal
// into stripping a policy-injected header before forwarding to the backend.
func stripFromConnectionHeader(headers http.Header, names map[string]struct{}) {
	for k, vals := range headers {
		if !strings.EqualFold(k, "connection") {
			continue
		}
		var kept []string
		for _, v := range vals {
			var tokens []string
			for tok := range strings.SplitSeq(v, ",") {
				if t := strings.TrimSpace(tok); t != "" {
					if _, drop := names[strings.ToLower(t)]; !drop {
						tokens = append(tokens, t)
					}
				}
			}
			if len(tokens) > 0 {
				kept = append(kept, strings.Join(tokens, ", "))
			}
		}
		if len(kept) == 0 {
			delete(headers, k)
		} else {
			headers[k] = kept
		}
	}
}
