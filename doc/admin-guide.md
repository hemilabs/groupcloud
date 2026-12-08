# Admin guide

Cluster creation, member and node administration, upgrades, recovery, and
maintenance for groupcloud admins (`admin: true` on the `Member` CRD).

## Prerequisites

Install these tools on your local machine (no Ansible, Python, or Rust
toolchain is required for single-node bootstrap or day-to-day CLI operations):

- [Tailscale](https://tailscale.com/download) connected to the cluster tailnet.
- OpenSSH (`ssh`).
- `gcl`: download a release binary from
  [GitHub Releases](https://github.com/hemilabs/groupcloud/releases/latest) or
  build from source with `cargo install --path crates/groupcloud`.
- `kubectl` and `helm` for inspecting or deploying cluster-wide workloads.

Control-plane hosts must run a fresh Debian 12 or Ubuntu 22.04/24.04/26.04 LTS
install in a low-latency datacenter region — never at a home site, because
embedded etcd requires a stable quorum and holds cluster secrets.

## Create a cluster

### Tailscale setup

Choose how `groupcloudd` interacts with your Tailscale tailnet:

- **Dedicated tailnet (recommended):** `groupcloudd` reconciles the tailnet ACL
  policy so member devices reach cluster nodes while nodes cannot open
  connections to laptops. Create a Tailscale OAuth client with write scopes for
  `auth_keys`, `devices:core`, and `policy_file`. `gcl clu finish` adds
  `tag:groupcloud-cp` and `tag:groupcloud-node` to `tagOwners` and mints a
  tagged auth key for node #1 automatically.
- **Personal tailnet (`--unmanaged-tailnet`):** Pass `--unmanaged-tailnet` and
  a Tailscale pre-auth key so `groupcloudd` leaves your existing tailnet ACLs
  untouched.

### Bootstrap node #1

Node #1 runs the control plane (`k3s` server, embedded etcd, `groupcloudd`) and
also serves as a schedulable worker by default.

```bash
# 1. Generate a secret-free Stage-1 cloud-init zipfile (interactive or via flags)
gcl clu init

# 2. Reinstall Debian 12 or Ubuntu 22.04/24.04/26.04 LTS at your provider,
#    pasting your SSH public key and `cloud-init.sh` from `groupcloud-clu-init.zip`.
#    (`cloud-init.sh` contains no secrets.)

# 3. Finish bootstrap over SSH (sends Tailscale secrets over SSH stdin,
#    verifies tailnet reachability before closing public port 22, and saves
#    local CLI config and kubeconfig)
gcl clu finish ubuntu@<server-ip-or-hostname>

# 4. Verify the 1-node cluster and add worker nodes #2+
gcl status
gcl node init
```

`gcl clu init` stores non-secret bootstrap metadata in
`~/.config/groupcloud/pending-cluster.json` for `gcl clu finish`. If
`gcl clu finish` cannot reach `groupcloud@<cp-tailnet-ip>` from your laptop
(for example, if Tailscale is not running locally), it leaves public SSH open
and exits safely. Once Tailscale is connected, complete lockdown with:

```bash
gcl clu finish --lockdown-only ubuntu@<server-ip-or-hostname>
```

## Add and retire nodes

Mint a single-use, 24-hour worker join bundle (pass `--ttl-hours` from 1 to
168, `--site home` for home NAT machines, or `--raw` to write `cloud-init.sh`
directly to stdout; `gcl node join` is an alias):

```bash
gcl node init --site ovh-gra --region eu --name worker-01
gcl node init --site hetzner-fsn1 --region eu --name worker-01 --raw > cloud-init.sh
```

Paste `cloud-init.sh` into the provider's User Data field on a fresh
Debian/Ubuntu install, or run `sudo bash cloud-init.sh` on a home host.

Inspect and retire nodes across the cluster:

```bash
gcl node list
gcl node retire worker-01
```

Admins can retire any node; regular members can retire only their own. Retiring
a node releases its active leases, cordons and drains non-DaemonSet workloads,
deletes the Kubernetes `Node`, and removes the device from the tailnet.
`groupcloudd` removes a vanished node automatically after the grace period
(`GROUPCLOUD_VANISH_GRACE_SECS`, default 24 hours).

## Manage members and quotas

Invite each new member to the Tailscale tailnet, then register their SSH public
key (use `--admin` to grant cluster admin privileges and `--email` for tailnet
ACL mapping):

```bash
# Register a regular member
gcl member add bob \
  --ssh-key-file ~/keys/bob.pub \
  --email bob@example.com

# Register an admin
gcl member add carol \
  --ssh-key-file ~/keys/carol.pub \
  --email carol@example.com \
  --admin

# List members (UID, admin flag, namespace, key count, status)
gcl member list

# Revoke immediately (kills proxy sessions, SSH access, leases, pods, nodes)
gcl member remove bob
```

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

Run `gcl doctor` to inspect node readiness, stale heartbeats, pending reboots
(`/var/run/reboot-required`), agent and `k3s` version drift, vanished nodes,
and leases expiring within 24 hours:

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
static synced keys file (`/etc/ssh/groupcloud_admin_keys`). Use it to recover
control-plane hosts when `k3s`, etcd, or `groupcloudd` is down:

```bash
ssh gc-admin@<cp-tailnet-ip>
sudo systemctl status k3s groupcloudd groupcloud-agent
```

### Privileged worker leases

Workers have no standing admin SSH. Inspect all active leases and check out a
short-lived privileged (`--admin`) lease for root diagnostics or repairs:

```bash
gcl lease list --all
gcl lease create --node worker-01 --days 1 --admin

ssh alice@100.64.0.12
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
`ansible/versions.yml`.

```bash
cd ansible

# Bootstrap a 1-node or 3-node HA control plane (embedded etcd)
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
