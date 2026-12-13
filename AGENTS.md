# Agent Guide: Service Portals

`service-portals` is a credential-swapping, layer-7 intercepting proxy designed to secure untrusted and semi-trusted sandboxes (such as AI agents, CI jobs, and code execution runners). It ensures that **real credentials never enter the sandbox container** ("tokens that aren't there can't leak"). Outbound traffic is transparently intercepted, decrypted using an ephemeral pod-local Root CA, matched against routing rules, and forwarded to external APIs with real authentication headers injected.

---

## Codebase Map

### Core Libraries (`pkg/`)
- **`pkg/proxy/`**: The foundational layer-7 proxy (`HTTPProxy`). Handles reverse proxying, request/response header sanitization (RFC 7230 hop-by-hop removal), explicit `HTTP CONNECT` hijacking, dynamic X.509 certificate generation signed by CA key pairs, and OpenTelemetry client transport wrapping.
- **`pkg/portals/`**: The multi-tenant routing engine. Implements `PortalRule` YAML unmarshaling, directory walking, lower-cased host routing, `SIGHUP` live rule reloading, dynamic SNI `GetCertificate` dispatch, and the unified server runner (`Run`).
- **`pkg/cache/`**: Caching infrastructure. Provides `InMemoryCache` and filesystem-backed `DiskCache` with SHA-256 key hashing, streaming file I/O, atomic temporary file replacement, and background janitor expiration sweeps.
- **`pkg/gitproxy/`**: Protocol-aware Git caching. Implements Git Smart HTTP protocols (v0, v1, v2), packfile and delta chain (`OFS_DELTA`, `REF_DELTA`) parsing, commit DAG reachability analysis, and dynamic packfile generation from cache based on client `have` lines.

### Applications (`cmd/` and service directories)
- **`cmd/service-portal-agent/`**: The primary sidecar proxy binary. Uses `pkg/portals` to load `PortalRule` secrets from `--rules-dir`, listening on `:8080` (HTTP) and `:8443` (HTTPS) with SNI-based dynamic TLS minting.
- **`cmd/init-service-portals/`**: Setup binary for the pod `initContainer`. Generates ephemeral pod-local 2048-bit RSA Root CA key pairs, writes public certs to `/etc/service-portal/ca`, and writes private keys to `/etc/service-portal/ca-private`; executed by `entrypoint.sh` before it sets up iptables redirection and egress filtering.
- **`cmd/gitproxy-server/`**: Standalone caching Git proxy binary supporting disk/memory caches and upstream token injection.
- **`cmd/service-portal/`**: Single-target reverse proxy and HTTP proxy binary.
- **`gemini-portal/`**: Specialized portal for Google Gemini API (`generativelanguage.googleapis.com`) with JSON and gRPC protobuf request/response payload parsing and logging.
- **`anthropic-portal/`**: Specialized portal for Anthropic Messages API (`api.anthropic.com`) with system prompt and message logging, and gzip decompression.
- **`github-portal/`**: Specialized portal for GitHub API (`api.github.com`) with token injection and header redaction.

### Deployments, Tests, & Tasks
- **`k8s/sidecar.yaml`**: Authoritative production manifest for the transparent sidecar pattern (init container + sidecar proxy + workload + Secret rules).
- **`k8s/manifests.yaml`**: Manifest for deploying standalone cluster-wide service mode.
- **`tests/e2e/`**: KinD-based integration tests verifying both standalone service and transparent sidecar TLS interception and credential injection.
- **`dev/ci/presubmits/`**: CI validation scripts: `ap-build`, `ap-test`, `ap-lint`, `ap-verify-generate`, and `ap-e2e`.
- **`dev/tasks/`**: Local development tasks: `deploy-to-kube`, `create-test-certificates`. (E2E tests are executed via `ap e2e .` or `RUN_E2E=1 go test -v ./tests/e2e/...` using ap's built-in Go e2e runner).

---

## Essential Conventions & Architecture Principles

1. **Defense in Depth**: Real tokens live exclusively in Secret volume mounts attached to the proxy UID (`1337`). Workload containers run as non-root (e.g. UID `1000`) with `allowPrivilegeEscalation: false` to ensure they cannot run as UID `1337` and bypass iptables.
2. **Deterministic Interception**: Port 80 traffic redirects to 8080 (HTTP); port 443 redirects to 8443 (HTTPS). Egress filter blocks all other outbound TCP and UDP except DNS (port 53) and proxy UID 1337.
3. **No Code Changes to Applications**: Workloads use standard hostnames (via `hostAliases`) and standard client libraries, trusting only the pod-local public CA certificate.
4. **Verification**: Run `go test ./...` to verify all Go packages. Ensure code passes `dev/ci/presubmits/ap-lint` and `dev/ci/presubmits/ap-test`. Reviewers will read the commit messages, so each commit should explain *why*, and behaviour changes (e.g. fail-closed defaults) must be called out in the commit body.

### Commit messages and PR descriptions

The git history is the permanent record; the GitHub PR description is not. It is not part of the merged artifact and is effectively lost after merge. The PR description is just `Fixes #<issue>`; the commit message carries the why.

- **Put anything worth keeping in the code or the commits**: design decisions and non-obvious behaviour belong in code comments; the reasoning behind a change belongs in the commit message.
- **Keep the PR description to bookkeeping**: normally just `Fixes #<issue>`. Don't summarize or "sell" the change; the code and commits should stand on their own.
- When you revise a PR in response to review, don't maintain a changelog in the PR description.

---

## Scope

- **One idea, one issue, one PR.** If a PR can be split into two ideas, split it; problems found during review that are outside the PR's idea become new issues.
- **A good PR changes at most 200 lines, including tests.** The time to review and understand a PR grows roughly with the square of the lines in the diff, so two 100-line PRs cost a quarter of one 200-line PR. If the one idea needs more than 200 lines, say so on the issue before pushing and propose where to cut or how to order the parts.
- **Issues carry a line budget** for the same reason; an issue without one should be given one before it is assigned.
- **Do not stack unmerged PRs.** Open the next part after the previous one merges; a PR that carries another PR's commits cannot be reviewed on its own.

---

## One name per thing

- **One exported name per operation and per type.** New code gets one exported name per operation and per type; no aliases, forwarding wrappers, or convenience variants until a caller needs them (such as a method plus a package function plus a forwarding wrapper, type aliases, or `GetX` next to `X`).
- **No unused exported identifiers.** Exported identifiers with no caller in the PR are not added. Reviewers and future readers have to work out that the names are the same thing, and unused exported API is surface we then have to keep.

---

## Tests

**Catch integration failures with real code in `tests/e2e`.** The CI suites (`ap-e2e`, `ap-e2e-dual`, `ap-e2e-gvisor`) exercise real components together. Do not rebuild components out of mocks or fakes to prove what those suites already cover.

- **Test the outcome, not the implementation.** Verify real behavior and realistic failure modes instead of checking static constants, mirroring internal call sequences, mocking every collaborator, or duplicating the same wiring check across multiple layers.
- **Keep tests in proportion to the change.** Write focused input-and-output unit tests for tricky logic—such as parsers, netfilter rule generation, cache keying/framing, or security boundaries. Do not add test-only constructor seams or hundreds of lines of fake scaffolding for a small change; every future change has to carry that test code.
- **Prefer fault-tolerant design over testing every failure.** Do not write a dedicated mocked test for every individual failure path. Instead, return errors cleanly (failing closed on security boundaries) and let callers or Kubernetes reconciliation retry until the system converges.
- **Extend existing suites first.** When `tests/e2e` does not reach a failure, extend the existing suite with the fault, workload, or assertion instead of writing a large mocked unit-test scenario.
- **Ask which existing suite catches the regression.** For a bug fix, name the existing suite that catches the regression in the commit message. Skip adding a new unit test when an existing suite already covers the failure, and add one only when the test is small.
- **Rely on the Go compiler, vet, and `ap-lint`.** Compiling, vetting, and linting already catch structural errors, so a unit test must verify real behavior to earn its place.
- **Keep test code simple.** Keep `*_test.go` files correct and readable at a lower bar than production code. Skip input validation beyond what catches real mistakes, keep the structure simple, and never write tests for test code.
