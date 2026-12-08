# Core Platform Implementation Plan

Scope: Core platform from `DESIGN.md` (cluster creation, Tailscale overlay + ACLs, cloud-init join, `groupcloudd` + OpenSSH gateway + `groupcloud` CLI, `groupcloud-agent` + dev/admin leases, member K8s isolation, host hardening, node lifecycle, and 3-tier local + GitHub CI test harness).

Deferred cleanly behind extension hooks for Phase 2+: Garage + JuiceFS storage, Kueue queueing, Traefik ACME public ingress, Prometheus metering, NVIDIA GPU Operator.

## Architectural Decisions

- **State store:** Kubernetes CRDs (`groupcloud.io/v1alpha1`: `Member`, `JoinToken`, `ManagedNode`, `Lease`) in k3s embedded etcd via `kube-rs`.
- **SSH gateway & K8s access:** Host OpenSSH (`sshd` port 22 on CP nodes) with `AuthorizedKeysCommand` + `restrict` + `ForceCommand` -> `groupcloudd ssh-bridge <member>` -> Unix socket (`/run/groupcloudd/gateway.sock`). `groupcloud` CLI multiplexes RPCs and `kubectl`/Helm HTTP/WebSocket/SPDY streams (`yamux`) over SSH stdio; `groupcloudd` proxies to k3s with Kubernetes user impersonation (`Impersonate-User`/`Impersonate-Group`) for instant revocation.
- **Node enrollment:** 2-step cloud-init snippet (<4 KB). Hardens host, removes vendor credentials, disables SSH, joins Tailscale with single-use authkey, then redeems single-use `JoinToken` over the tailnet at `groupcloudd` `/enroll` to fetch k3s join token, node credentials, and pinned `groupcloud-agent` binary + SHA-256.
- **Per-node agent:** Native systemd service (`groupcloud-agent`) running as root on every worker and CP node. Polls `groupcloudd` over tailnet HTTPS with per-node bearer token, caches lease expiry timestamps in `/var/lib/groupcloud/leases.json`, enforces offline lease expiration + full user/SSH cleanup, syncs CP `gc-admin` static keys, and handles SHA-256 verified agent + k3s upgrades.
- **Standing admin SSH & leases:** Dedicated `gc-admin` sudo user on CP nodes backed by static synced `/etc/ssh/groupcloud_admin_keys` (survives k3s/etcd outages). Leased logins (dev or `--admin` privileged) use `Member.spec.uid` (10000–59999), root-owned `/etc/ssh/groupcloud_keys/<user>`, and default/max TTL (7d / 30d).
- **Tailscale:** `TailnetProvider` trait (`TailscaleSaas` OAuth v2, `Headscale` for E2E tests, `MockTailnet` for unit/Tier-2). Dedicated tailnet owned by `groupcloudd` (with `--unmanaged-tailnet` opt-out).
- **Testing pyramid:**
  - Tier 1: `cargo test`, `clippy -D warnings`, `fmt`, `shellcheck`, `ansible-lint`.
  - Tier 2: Containerized k3s + real OpenSSH `ForceCommand` + `groupcloudd` + `groupcloud` CLI + `kubectl` integration test.
  - Tier 3: Rootless QEMU/KVM multi-VM cluster (1 CP + 1–2 Debian 12 cloud-init workers) + ephemeral Headscale container, locally and in GitHub Actions `ubuntu-latest`.

## Phases & Commits (branch `updates`)

1. **Process & Workspace**: `AGENTS.md`, plan doc, Cargo workspace, `groupcloud-types` CRDs & RPC schemas.
2. **Tailnet Provider**: `groupcloud-tailnet` (`TailnetProvider`, ACL generator, `TailscaleSaas`, `Headscale`, `MockTailnet`).
3. **Control Plane Daemon (`groupcloudd`)**: CRD reconcilers (member isolation, node lifecycle, lease scheduling/expiry, tailnet ACL), internal HTTPS node enrollment/sync/binary server, Unix-socket gateway + `ssh-bridge` + `auth-keys` + multiplexed K8s impersonation proxy.
4. **Member & Admin CLI (`groupcloud`)**: Full command suite, SSH stdio RPC client, local `kubectl` proxy + kubeconfig management.
5. **Per-node Agent (`groupcloud-agent`)**: OS abstraction + real Linux backend (`useradd`/`userdel`/`sshd`/`sudoers`/process kill), local lease cache + offline watchdog, CP `gc-admin` key sync, verified self/k3s upgrade.
6. **Join Script & Ansible**: Cloud-init join template (`nftables`, `unattended-upgrades`, hardening, tailnet + `/enroll`, disk-prep hook), Ansible control-plane bootstrap & upgrade playbooks (1-or-3 k3s servers).
7. **Test Harnesses & CI**: Tier 2 k3s+SSH integration suite, Tier 3 rootless QEMU/KVM + Headscale E2E suite (`tests/e2e/run_e2e.py`), `.github/workflows/ci.yml`, `README.md` update.
8. **Self-Review & Cleanup**: Fresh-eyes review of `main..updates`, clean tree, green validation.
