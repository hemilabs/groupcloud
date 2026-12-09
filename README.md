# groupcloud

groupcloud pools machines contributed by a mostly-trusted group — a company or
a circle of friends — into one global Kubernetes cluster. Members contribute
rented dedicated servers, idle cloud instances, and home GPU boxes, and
everyone runs jobs, services, and dev logins on the combined capacity.

Idle hardware is common: a server rented for a year and used occasionally, or
a GPU workstation busy only during work hours. groupcloud turns that capacity
into shared compute without asking owners to give up priority on their own
machines.

## Goals and non-goals

- **Goals:** Pool WAN-separated datacenter, cloud, and NAT-bound home Debian
  or Ubuntu LTS machines using standard vendor installs over 100% native Linux
  kernel WireGuard (zero third-party SaaS VPN); isolate member workloads with
  namespaces, quotas, and Pod Security `baseline`; offer 1-string SSH invite
  onboarding and ephemeral direct-SSH dev logins while keeping workers
  SSH-closed by default.
- **Non-goals:** Multi-tenant isolation against hostile tenants (the trust
  model assumes a mostly-trusted group), custom immutable OS images, or
  credit-based billing enforcement.

## Quick start

### Create a cluster (zero Ansible, zero VPN required)

Local laptop requirements: `gcl` and OpenSSH (`ssh`).

```bash
# 1. Generate a secret-free Stage-1 cloud-init zipfile for server #1
gcl clu init

# 2. Reinstall Ubuntu LTS (24.04/26.04) or Debian 12 at your provider
#    (OVH, Hetzner, etc.) with your SSH pubkey + cloud-init.sh from the zip

# 3. Finish control-plane + worker #1 bootstrap over SSH (sets up kernel wg0 + k3s)
gcl clu finish ubuntu@<server-ip-or-hostname>

# 4. Invite members (1-string invite) and add worker or HA CP nodes
gcl member invite bob
gcl node init
```

See [`doc/admin-guide.md`](doc/admin-guide.md) for member invites, device and
WireGuard management, health checks, fleet upgrades, recovery, and HA
playbooks.

### Members

No VPN or Tailscale install is required. Ask a cluster admin for a single-use
invite string, then join, tunnel `kubectl`, and check out a dev login:

```bash
# 1-string onboarding: generates a device SSH key, pins CP host keys, writes ssh_config + kubeconfig
gcl join gc1_...

# Serve the Kubernetes API locally for unmodified kubectl and helm
gcl proxy &
export KUBECONFIG=~/.config/groupcloud/kubeconfig
kubectl get pods

# Check out a time-bounded dev SSH login on a datacenter box and connect directly
gcl lease create --days 3
ssh dev.gc

# Optional: enroll OS-level WireGuard to reach home/NAT boxes or cluster services directly
gcl wg enroll --output ~/groupcloud-wg0.conf
```

See [`doc/user-guide.md`](doc/user-guide.md) for batch jobs, services, quotas,
SSH leases, optional WireGuard, `gcl self-update`, and contributing nodes.

### Developers

Run the Rust linters, unit tests, shell/Ansible linters, and end-to-end test
suites:

```bash
# Tier 1: formatting, strict clippy, unit tests, shellcheck, ansible-lint
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
shellcheck scripts/join.sh.tmpl scripts/cp-prep.sh.tmpl scripts/cp-finish.sh.tmpl
(cd ansible && ansible-lint --profile production \
  playbooks/bootstrap-control-plane.yml \
  playbooks/upgrade-control-plane.yml \
  playbooks/install-maintenance.yml \
  playbooks/restore-control-plane.yml)

# Tier 2: containerized k3s + OpenSSH ForceCommand + invites + WG + gcl CLI + kubectl
# Requires: Docker, kubectl
python3 tests/integration/run_k3s_integration.py

# Tier 3: rootless QEMU/KVM multi-VM cluster + native kernel WireGuard
# Requires: /dev/kvm, qemu, xorriso (no Docker or Headscale required)
python3 tests/e2e/run_kvm_e2e.py
```

## Documentation

- [`doc/user-guide.md`](doc/user-guide.md): member guide for 1-string invite
  onboarding, Kubernetes workloads, SSH dev leases, optional WireGuard, and
  node contribution.
- [`doc/admin-guide.md`](doc/admin-guide.md): admin guide for cluster
  creation, member/device/WG administration, HA control planes, upgrades,
  recovery, and maintenance.
- [`DESIGN.md`](DESIGN.md): system architecture, technology stack, security
  invariants, and accepted trade-offs.
- [`doc/roadmap.md`](doc/roadmap.md): planned Phase 2+ components and
  milestones.
- [`AGENTS.md`](AGENTS.md): development process, coding conventions, and
  security guardrails.
