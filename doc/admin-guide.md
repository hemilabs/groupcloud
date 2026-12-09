# Admin guide

Cluster creation, member and node administration, WireGuard mesh operations,
upgrades, recovery, and maintenance for groupcloud admins (`admin: true` on
the `Member` CRD).

## Prerequisites

Install these tools on your local machine (no VPN, Tailscale, Ansible, Python,
or Rust toolchain is required for cluster bootstrap or day-to-day CLI
operations):

- OpenSSH (`ssh`).
- `gcl`: download a release binary from
  [GitHub Releases](https://github.com/hemilabs/groupcloud/releases/latest) or
  build from source with `cargo install --path crates/groupcloud`. Keep `gcl`
  up to date with `gcl self-update`.
- `kubectl` and `helm` for inspecting or deploying cluster-wide workloads.

Control-plane hosts must run a fresh Debian 12 or Ubuntu 22.04/24.04/26.04 LTS
install in a low-latency datacenter region — never at a home site, because
embedded etcd requires a stable quorum and holds cluster secrets.

## Create a cluster

### Bootstrap node #1 (zero Ansible, zero VPN)

Node #1 runs the control plane (`k3s` server, embedded etcd, native kernel
WireGuard `wg0` at `10.200.0.1/16`, `groupcloudd`) and also serves as a
schedulable worker by default.

```bash
# 1. Generate a secret-free Stage-1 cloud-init zipfile (interactive or via flags)
gcl clu init

# 2. Reinstall Debian 12 or Ubuntu 22.04/24.04/26.04 LTS at your provider,
#    pasting your SSH public key and `cloud-init.sh` from `groupcloud-clu-init.zip`.
#    (`cloud-init.sh` contains no secrets.)

# 3. Finish bootstrap over SSH (configures wg0, k3s, groupcloudd, verifies live
#    SSH gateway reachability before applying lockdown, and saves local CLI
#    config and kubeconfig)
gcl clu finish ubuntu@<server-ip-or-hostname>

# 4. Verify the 1-node cluster, invite members, and add nodes #2+
gcl status
gcl doctor
gcl member invite bob
gcl node init
```

`gcl clu init` stores non-secret bootstrap metadata in
`~/.config/groupcloud/pending-cluster.json` for `gcl clu finish`. If the live
gateway check fails before lockdown, `gcl clu finish` leaves bootstrap SSH
open and exits safely; once resolved, complete lockdown with:

```bash
gcl clu finish --lockdown-only ubuntu@<server-ip-or-hostname>
```

### Add HA control-plane nodes (CP-2 and CP-3)

Add additional datacenter control-plane nodes either via `gcl node init --role cp`
(which pre-allocates a `10.200.0.x` WireGuard IP and joins both `wg0` and
embedded `k3s` etcd) or via the Ansible HA playbooks below:

```bash
gcl node init --role cp --site ovh-gra --region eu --name cp-2
gcl node init --role cp --site ovh-gra --region eu --name cp-3
```

Members' `gcl` clients automatically discover all active control-plane
gateways for sequential failover.

## Add and retire nodes

Mint a single-use, 24-hour WireGuard worker join bundle (pass `--ttl-hours`
from 1 to 168, `--site home` for home NAT machines, or `--raw` to write
`cloud-init.sh` directly to stdout; `gcl node join` is an alias):

```bash
gcl node init --site ovh-gra --region eu --name worker-01
gcl node init --site home --region us --name gpu-box --raw > cloud-init.sh
```

`groupcloudd` pre-allocates the node's WireGuard keypair and `10.200.x.y` IP
and embeds them in `cloud-init.sh`; the server stores only the pending public
key and IP on the short-lived `JoinToken`. Paste `cloud-init.sh` into the
provider's User Data field on a fresh Debian/Ubuntu install, or run
`sudo bash cloud-init.sh` on a home host. The node brings up `wg0` and redeems
the token over WireGuard (no public HTTP enrollment endpoint).

Inspect and retire nodes across the cluster:

```bash
gcl node list
gcl node retire worker-01
```

Admins can retire any node; regular members can retire only their own. Retiring
a node releases its active leases, cordons and drains non-DaemonSet workloads,
deletes the Kubernetes `Node`, and removes its WireGuard peer from the cluster
mesh. `groupcloudd` removes a vanished node automatically after the grace
period (`GROUPCLOUD_VANISH_GRACE_SECS`, default 24 hours).

## Manage members, invites, devices, WireGuard peers, and quotas

### 1-string SSH invites (recommended)

Mint a single-use, time-bounded `gc1_...` invite string (default 24h TTL, max
168h) and send it to the member over chat. The invite embeds an ephemeral
enrollment key, CP gateway endpoints, and pinned CP SSH host public keys:

```bash
# Invite a regular member
gcl member invite bob

# Invite an admin (or add a second device for an existing member)
gcl member invite carol --admin --ttl-hours 48

# Inspect or revoke pending invites
gcl member invites
gcl member invite-revoke <invite-id>
```

### Direct SSH key registration and revocation

Admins can also register existing SSH public keys directly:

```bash
gcl member add bob --ssh-key-file ~/keys/bob.pub
gcl member add carol --ssh-key-file ~/keys/carol.pub --admin

# List members (UID, admin flag, namespace, key count, status)
gcl member list

# Revoke immediately (kills proxy sessions, SSH access, WG peers, leases, pods, nodes;
# refuses to remove the last active admin member)
gcl member remove bob
```

### Audit devices, optional WireGuard peers, and stale-credential reaping

`groupcloudd` tracks `last_seen` on every SSH device and optional member
WireGuard peer, and automatically reaps entries unseen for
`GROUPCLOUD_STALE_DEVICE_DAYS` (default `90` days) while refusing to reap the
last active admin SSH key:

```bash
gcl device list --all
gcl device revoke old-laptop --member bob

gcl wg list --all
gcl wg revoke old-laptop --member bob
```

### Per-member quotas

Every member receives an isolated namespace (`gc-<username>`) with Pod Security
Admission `baseline` and a `ResourceQuota` reconciled from their cluster-scoped
`Member` CRD (defaults: `16` CPU requests / `32` CPU limits, `64Gi` memory
requests / `128Gi` limits, `100` pods). To adjust a member's quota, run
`gcl proxy` and edit `spec.quota` on the `Member` resource:

```bash
export KUBECONFIG=~/.config/groupcloud/kubeconfig
kubectl edit member bob
```

## Cluster health and upgrades

### Health checks and alerts

Run `gcl doctor` to inspect node readiness, WireGuard mesh invariants
(disjoint node/member subnets, CP public endpoints, peer keys), stale
heartbeats, pending reboots (`/var/run/reboot-required`), agent and `k3s`
version drift, vanished nodes, and leases expiring within 24 hours:

```bash
gcl status
gcl doctor
gcl doctor --exit-code
```

`--exit-code` exits with status `2` when the cluster is degraded for cron or
monitoring checks. Configure `GROUPCLOUD_ALERT_WEBHOOK_URL`
(`control_plane_alert_webhook_url` in Ansible) to post deduplicated JSON alerts
whenever cluster health degrades.

### Fleet upgrades

Roll out `groupcloud-agent` or `k3s` updates across active workers without SSH
logins. Pass `--node` (repeatable) to canary specific nodes before rolling out
cluster-wide:

```bash
# Canary a single node first
gcl upgrade --agent-version 0.2.0 --k3s-version v1.32.1+k3s1 --node worker-01

# Roll out to all active nodes
gcl upgrade --agent-version 0.2.0 --k3s-version v1.32.1+k3s1
```

## Host access and recovery

### Control-plane recovery SSH

Control-plane nodes maintain a standing `gc-admin` sudo account backed by a
static synced keys file (`/etc/ssh/groupcloud_admin_keys`). Use it over the
CP's public SSH port (or `wg0` IP) to recover control-plane hosts when `k3s`,
etcd, or `groupcloudd` is down:

```bash
ssh gc-admin@<cp-public-ip>
sudo systemctl status k3s groupcloudd groupcloud-agent
sudo wg show wg0
```

### Privileged worker leases

Workers have no standing admin SSH (port 22 is closed by default). Inspect all
active leases and check out a short-lived privileged (`--admin`) lease for root
diagnostics or repairs:

```bash
gcl lease list --all
gcl lease create --node worker-01 --days 1 --admin

ssh worker-01.gc
sudo systemctl status k3s-agent

# Release immediately when finished
gcl lease release <lease-name>
```

If a worker's agent cannot apply a lease, recover it through its provider
console or reinstall it.

## Shared services and day-2 maintenance

### Shared infrastructure

Deploy cluster-wide services in dedicated namespaces (such as `shared-db`),
never inside a member's `gc-<username>` namespace — revoking a member deletes
their personal namespace's workloads immediately.

For stateful databases and shared storage:

- Keep live database volumes on datacenter node-local storage rather than home
  NAT boxes by setting node affinity `groupcloud.io/site NotIn ["home"]`, and
  archive WAL and base backups to external object storage.
- Inspect cluster-wide releases and workloads over `gcl proxy` with:
  ```bash
  export KUBECONFIG=~/.config/groupcloud/kubeconfig
  helm list -A
  kubectl get deployments,statefulsets,daemonsets,cronjobs -A
  kubectl get pods -A -o wide
  ```

### Optional Ansible playbooks

Use the playbooks under [`ansible/`](../ansible/) for 3-node HA control planes,
rolling control-plane upgrades, automated rolling reboots, and etcd snapshot
restores. Copy `ansible/inventory.example.yml` to `ansible/inventory.yml`;
upstream `k3s` and `kured` versions float on stable channels by default in
`ansible/versions.yml`. Re-running Ansible preserves live worker and member
WireGuard peers (`wg0.conf` is only templated on initial bootstrap, and
`groupcloud-agent` reconciles live kernel peers).

```bash
cd ansible

# Bootstrap a 1-node or 3-node HA control plane (native WireGuard wg0 + embedded etcd)
ansible-playbook -i inventory.yml playbooks/bootstrap-control-plane.yml

# Sequential rolling control-plane upgrade
ansible-playbook -i inventory.yml playbooks/upgrade-control-plane.yml

# Deploy kured to drain and reboot nodes after unattended-upgrades patches
ansible-playbook -i inventory.yml playbooks/install-maintenance.yml

# Restore a control-plane node from a scheduled etcd snapshot
ansible-playbook -i inventory.yml playbooks/restore-control-plane.yml \
  --extra-vars "restore_snapshot_path=/var/lib/rancher/k3s/server/db/snapshots/<file>"
```

All hosts apply OS security updates via `unattended-upgrades`, and
[kured](https://kured.dev/) cordons, drains, reboots, and uncordons nodes one
at a time when `/var/run/reboot-required` appears. `k3s` writes scheduled
embedded etcd snapshots every 6 hours by default (retaining 14 snapshots,
configurable via `control_plane_etcd_snapshot_cron` and optional S3 variables).
