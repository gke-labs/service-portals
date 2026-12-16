# Service Portal CA Injection for Docker-in-Docker and BuildKit

When a Service Portal–intercepted pod runs Docker-in-Docker (DinD) or BuildKit builds, nested containers spawned during `docker build` or `docker run` need to trust the Service Portal CA without modifying upstream Dockerfiles or baking the ephemeral CA into built image layers.

---

## Why Nested Containers Miss the Service Portal CA

Both [NRI mode](nri-mode.md#5-opting-in-workload-pods) and [sidecar mode](sidecar-container.md#workload-ca-trust-configuration) mount the Service Portal CA certificate at `/etc/service-portal/ca/tls.crt` on the pod's containers (including a `dind` sidecar), and NRI mode also injects `SSL_CERT_FILE=/etc/service-portal/ca/tls.crt`.

However, when `docker build` / BuildKit or `docker run` spawns nested containers inside the `dind` container (for example, `RUN` steps executing `curl`, `apt-get`, `git`, `go`, `uv`, or `npm`):
- Each nested container starts from its own base image filesystem and environment, so it does not inherit the `dind` container's `/etc/service-portal/ca/tls.crt` mount or pod environment variables.
- In NRI mode (and for host-networked nested containers in sidecar mode), outbound HTTPS traffic from nested containers is still intercepted by Service Portal, causing TLS certificate verification failures.
- Editing every upstream Dockerfile to `COPY` `/etc/service-portal/ca/tls.crt` and run `update-ca-certificates` is invasive, breaks builds of unmodified Dockerfiles, and leaks the ephemeral Service Portal CA into the resulting image layers.

---

## The `runc` Wrapper Pattern

Instead of modifying Dockerfiles, install a lightweight `runc` wrapper ahead of the real `runc` on the `dind` container's `PATH`. For a working reference implementation, see [`cmd/dind-runc/main.go`](https://github.com/gke-labs/eval-runner/blob/main/cmd/dind-runc/main.go) in `gke-labs/eval-runner`.

On every `runc` invocation, the wrapper:

1. **Passes through non-container-creation calls**: If the subcommand is not `create` or `run` (or if `/etc/service-portal/ca/tls.crt` is not present), it immediately `exec`s the real `runc` (located via an explicit override variable or the next `runc` on `PATH`).
2. **Builds runtime files under `/run/service-portal/`** inside the `dind` container:
   - A **combined CA bundle** concatenating the `dind` container's system bundle (`/etc/ssl/certs/ca-certificates.crt`) and `/etc/service-portal/ca/tls.crt`.
   - A **minimal `apt.conf`** pointing APT's HTTPS transport at the injected bundle:
     ```text
     Acquire::https::CaInfo "/dev/shm/service-portal-ca-certificates.crt";
     ```
3. **Mutates the OCI bundle `config.json`**: Locates the bundle directory (`-b`/`--bundle`, defaulting to `.`) and, unless the container matches a skip rule below, updates `config.json` to:
   - Add read-only recursive bind mounts (`type: "bind"`, `options: ["rbind", "ro"]`) for both files under `/dev/shm/`:
     - `/dev/shm/service-portal-ca-certificates.crt`
     - `/dev/shm/service-portal-apt.conf`
   - Set standard CA and APT environment variables in `process.env` **only if not already set**:
     - `SSL_CERT_FILE=/dev/shm/service-portal-ca-certificates.crt`
     - `REQUESTS_CA_BUNDLE=/dev/shm/service-portal-ca-certificates.crt`
     - `NODE_EXTRA_CA_CERTS=/dev/shm/service-portal-ca-certificates.crt`
     - `CURL_CA_BUNDLE=/dev/shm/service-portal-ca-certificates.crt`
     - `GIT_SSL_CAINFO=/dev/shm/service-portal-ca-certificates.crt`
     - `APT_CONFIG=/dev/shm/service-portal-apt.conf`
4. **`exec`s the real `runc`** with the original arguments.

---

## Why These Design Choices Matter

- **Combining the system bundle and Service Portal CA**: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, and `Acquire::https::CaInfo` replace (rather than append to) the default trust store. Concatenating `/etc/ssl/certs/ca-certificates.crt` with `/etc/service-portal/ca/tls.crt` keeps public root CAs trusted alongside the Service Portal CA.
- **Supplying a minimal `apt.conf` via `APT_CONFIG`**: `apt-get` over HTTPS ignores `SSL_CERT_FILE`; injecting `Acquire::https::CaInfo` via `APT_CONFIG` enables HTTPS APT repositories without touching `/etc/apt/` in the container rootfs.
- **Bind-mounting read-only under `/dev/shm/`**:
  - **Zero layer leaks**: `/dev/shm` is an existing `tmpfs` mount outside the container's overlay rootfs, so BuildKit never commits the injected CA or `apt.conf` into built image layers.
  - **No `update-ca-certificates` `EBUSY` errors**: Bind-mounting directly over `/etc/ssl/certs/ca-certificates.crt` causes `update-ca-certificates` in Dockerfile `RUN` steps to fail with `EBUSY` when it tries to atomically rename over that path. Mounting under `/dev/shm/` leaves `/etc/ssl/certs/` writable and intact.
- **Setting environment variables only when unset**: Preserves explicit `ENV` directives or `docker run -e` overrides rather than silently clobbering custom CA or APT settings.

---

## When Injection Is Skipped

Not every nested container is an eligible build step or application container. Full-OS containers—such as `kind` node containers—run an init system or manage their own mounts and nested runtimes, where injecting build-oriented `/dev/shm` mounts or CA/APT environment variables can interfere with startup. Likewise, bind-mounting under `/dev/shm/` stays off the container's overlay rootfs only when `/dev/shm` is already mounted; otherwise it would create empty mountpoint stubs inside the overlay rootfs.

Before mutating `config.json`, the wrapper skips injection and delegates straight to the real `runc` when:
- `config.json` lacks a `process` or `mounts` section, or does not already mount `/dev/shm` (so containers without an existing `/dev/shm` mount will not receive the CA),
- `process.args[0]` is `/sbin/init`, `/lib/systemd/systemd`, or `/usr/local/bin/entrypoint`, or
- any entry in `mounts` targets `/lib/modules`.

---

## Trade-Offs, Edge Cases, and Security

- **Tools that hardcode `/etc/ssl/certs/ca-certificates.crt`**: Binaries or libraries that read the system bundle path directly instead of consulting `SSL_CERT_FILE` will not see the `/dev/shm/` bundle.
- **Scripts that override `APT_CONFIG`**: Because APT reads a single file from `APT_CONFIG`, a Dockerfile or script that sets its own `APT_CONFIG` (or resets the environment with `env -i` or `sudo`) loses the injected `Acquire::https::CaInfo` directive.
- **Clients that ignore these environment variables**: Tools with separate trust stores or non-standard lookups—such as the JVM `cacerts` keystore, Rust binaries using bundled `webpki-roots`, Go binaries with custom root pools, or `wget` builds that ignore `SSL_CERT_FILE`—still require tool-specific configuration.
- **Privileged `dind` containers and interception isolation**: Running a `dind` container typically requires `privileged: true`. In [NRI mode](nri-mode.md), Service Portal installs netfilter redirection and egress rules in the host network namespace rather than the pod's own network namespace, so `iptables` changes inside the pod (such as `dockerd` bridge setup or a `CAP_NET_ADMIN` process) cannot modify them. However, on a standard Linux container runtime, `privileged: true` itself grants `CAP_SYS_ADMIN` and access to host devices, weakening container-to-host isolation against a hostile workload unless the pod is bounded by a stronger isolation layer (such as a VM or sandboxed runtime) or DinD runs rootless. In [sidecar mode](sidecar-container.md), `init-service-portals` attaches `PORTAL_OUTPUT` and `PORTAL_EGRESS` only to the pod's `OUTPUT` chain (leaving `PREROUTING` and `FORWARD` set to `ACCEPT`), so bridged `docker0` traffic from nested containers bypasses `OUTPUT` interception without touching `iptables` (only host-networked nested containers hit `OUTPUT`), in addition to a privileged `dind` container being able to modify the pod's rules or run as UID `1337`.
