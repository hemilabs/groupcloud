# groupcloud

groupcloud lets a mostly-trusted group — a company or a circle of friends —
pool their machines into one global Kubernetes cluster. Members contribute
rented dedicated servers, idle cloud instances, and home GPU boxes, and
everyone runs jobs, services, and dev logins on the combined capacity.

Idle hardware is common: a server rented for a year and used occasionally, a
GPU workstation busy only during work hours. groupcloud turns that capacity
into shared compute and storage without asking the owner to give it up: an
owner's workloads take priority on the owner's machines, and the group
borrows whatever is idle.

**Status:** Core platform implemented and validated across 3 test tiers (unit/lint,
k3s+OpenSSH integration, and rootless QEMU/KVM + Headscale multi-VM E2E). Phase 2+
components (Garage + JuiceFS storage, Kueue, Traefik ACME ingress, Prometheus
metering, NVIDIA GPU Operator) plug into the existing architecture next.

## How it works

1. An admin creates the cluster on 1 or 3 stable datacenter machines using
   `ansible/playbooks/bootstrap-control-plane.yml`.
2. A member requests a single-use join snippet (`groupcloud node join --site ...`)
   and pastes it into the cloud-init field of a fresh Debian/Ubuntu LTS install
   (or runs it by hand on a home box). The machine hardens itself, disables SSH,
   joins the WireGuard tailnet, enrolls with `groupcloudd`, and starts
   `groupcloud-agent` and `k3s-agent`.
3. Members join the cluster's Tailscale network and have their SSH public key
   registered by an admin. They run `kubectl` and `helm` through `groupcloud proxy`
   (an OpenSSH `ForceCommand` + `yamux` tunnel with Kubernetes user impersonation),
   and check out time-bounded dev logins they reach directly with plain `ssh` and `scp`.

## Repository layout

- `crates/groupcloud-types`: Kubernetes CRDs (`Member`, `JoinToken`, `ManagedNode`,
  `Lease`), wire protocol types, input validation, and token crypto.
- `crates/groupcloud-tailnet`: `TailnetProvider` trait (`TailscaleSaas`, `Headscale`,
  `MockTailnet`) and canonical ACL policy synthesizer with invariant checks.
- `crates/groupcloudd`: Control-plane daemon (CRD reconcilers, member namespace /
  RBAC / Pod Security `baseline` / `ResourceQuota` isolation, tailnet-only internal
  node enrollment & sync API, OpenSSH Unix-socket gateway, `auth-keys`, `ssh-bridge`,
  and Kubernetes user-impersonation proxy).
- `crates/groupcloud-agent`: Per-node systemd agent managing leased Linux accounts,
  `sshd` lifecycle, offline lease expiration watchdog, CP `gc-admin` static recovery
  keys, and SHA-256-verified self-upgrades.
- `crates/groupcloud`: Member and admin CLI + local `kubectl`/`helm` proxy.
- `scripts/join.sh.tmpl`: Single-use cloud-init / manual worker bootstrap script.
- `ansible/`: Control-plane bootstrap (1 or 3 k3s servers) and rolling upgrade playbooks.
- `tests/integration/`: Tier 2 ephemeral k3s + real OpenSSH `ForceCommand` integration test.
- `tests/e2e/`: Tier 3 rootless QEMU/KVM + Headscale multi-VM E2E test.

## Build & Test

```bash
# Tier 1: formatting, strict clippy, Rust unit tests, shellcheck, ansible-lint
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
shellcheck scripts/join.sh.tmpl
(cd ansible && ansible-lint playbooks/bootstrap-control-plane.yml playbooks/upgrade-control-plane.yml)

# Tier 2: real k3s + real OpenSSH ForceCommand + groupcloud CLI + kubectl (~15s, requires Docker & kubectl)
python3 tests/integration/run_k3s_integration.py

# Tier 3: rootless QEMU/KVM 2-VM cluster + ephemeral Headscale (~3m, requires /dev/kvm, qemu, xorriso, ansible, docker)
python3 tests/e2e/run_kvm_e2e.py
```

## Documentation

- [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md): day-to-day workflows for jobs, services,
  SSH leases, node contribution/retirement, and cluster admin operations.
- [`DESIGN.md`](DESIGN.md): high-level architecture, technology stack, security
  invariants, and accepted trade-offs.
- [`docs/CORE_PLATFORM_PLAN.md`](docs/CORE_PLATFORM_PLAN.md): locked Core Platform
  implementation decisions and phase breakdown.
- [`AGENTS.md`](AGENTS.md): Standard Development Process and contributor guardrails.
