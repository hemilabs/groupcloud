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
  or Ubuntu LTS machines using standard vendor installs; isolate member
  workloads with namespaces, quotas, and Pod Security `baseline`; offer
  ephemeral direct-SSH dev logins over a WireGuard tailnet while keeping
  workers port-free by default.
- **Non-goals:** Multi-tenant isolation against hostile tenants (the trust
  model assumes a mostly-trusted group), custom immutable OS images, or
  credit-based billing enforcement.

## Quick start

### Create a cluster (zero Ansible required)

Local laptop requirements: `gcl`, OpenSSH (`ssh`), and Tailscale.

```bash
# 1. Generate a secret-free Stage-1 cloud-init zipfile for server #1
gcl clu init

# 2. Reinstall Ubuntu LTS (24.04/26.04) or Debian 12 at your provider
#    (OVH, Hetzner, etc.) with your SSH pubkey + cloud-init.sh from the zip

# 3. Finish control-plane + worker #1 bootstrap over SSH
gcl clu finish ubuntu@<server-ip-or-hostname>

# 4. Add worker nodes #2+ (writes a single-use cloud-init zipfile)
gcl node init
```

See [`doc/admin-guide.md`](doc/admin-guide.md) for Tailscale setup, member
management, health checks, upgrades, recovery, and HA playbooks.

### Members

Ask a cluster admin to invite you to the tailnet and register your SSH public
key, then initialize `gcl`, tunnel the Kubernetes API, and check out a dev
login:

```bash
# Configure CLI and kubeconfig against a control-plane node
gcl init --gateway <cp-tailnet-ip> --identity ~/.ssh/id_ed25519

# Serve the Kubernetes API locally for unmodified kubectl and helm
gcl proxy &
export KUBECONFIG=~/.config/groupcloud/kubeconfig
kubectl get pods

# Check out a time-bounded dev SSH login (connect directly over WireGuard)
gcl lease create --days 3
```

See [`doc/user-guide.md`](doc/user-guide.md) for batch jobs, services, quotas,
SSH leases, and contributing nodes.

### Developers

Run the Rust linters, unit tests, shell/Ansible linters, and end-to-end test
suites:

```bash
# Tier 1: formatting, strict clippy, unit tests, shellcheck, ansible-lint
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
shellcheck scripts/join.sh.tmpl scripts/cp-prep.sh.tmpl scripts/cp-finish.sh.tmpl
(cd ansible && ansible-lint \
  playbooks/bootstrap-control-plane.yml \
  playbooks/upgrade-control-plane.yml)

# Tier 2: containerized k3s + OpenSSH ForceCommand + gcl CLI + kubectl
# Requires: Docker, kubectl
python3 tests/integration/run_k3s_integration.py

# Tier 3: rootless QEMU/KVM multi-VM cluster + Headscale (`gcl clu init/finish` + `gcl node init`)
# Requires: /dev/kvm, qemu, xorriso, docker, kubectl
python3 tests/e2e/run_kvm_e2e.py
```

## Documentation

- [`doc/user-guide.md`](doc/user-guide.md): member guide for CLI setup,
  Kubernetes workloads, SSH dev leases, and node contribution.
- [`doc/admin-guide.md`](doc/admin-guide.md): admin guide for cluster
  creation, member and node administration, upgrades, recovery, and
  maintenance.
- [`DESIGN.md`](DESIGN.md): system architecture, technology stack, security
  invariants, and accepted trade-offs.
- [`doc/roadmap.md`](doc/roadmap.md): planned Phase 2+ components and
  milestones.
- [`AGENTS.md`](AGENTS.md): development process, coding conventions, and
  security guardrails.
