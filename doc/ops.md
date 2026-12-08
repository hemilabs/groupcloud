# Admin and operations guide

Cluster administration and day-2 operations for groupcloud admins (`admin: true`
on their `Member` CRD).

## Linux and Docker to Kubernetes cheat sheet

Treat a groupcloud cluster as one distributed Linux host whose kernel is the
Kubernetes API server and scheduler, and whose processes are containers across
contributed nodes:

| Linux / Docker concept | groupcloud / Kubernetes equivalent |
|---|---|
| Host CPU, RAM, disks | Pooled `k3s` workers and control-plane nodes |
| Linux user, `/home/<user>`, cgroups | Member namespace `gc-<user>`, RBAC, Pod Security `baseline`, `ResourceQuota` |
| Stateless `systemd` daemon | `Deployment` (keeps N replicas running with rolling restarts) |
| Stateful `systemd` daemon | `StatefulSet` (stable hostname and persistent volume per replica) |
| Per-host `systemd` daemon | `DaemonSet` (one instance per node) |
| `cron` / one-off batch script | `CronJob` / `Job` |
| `.deb` package (`apt`) | Helm chart (versioned manifests + `values.yaml`) |
| Automated DBA / ops daemon | Kubernetes operator (controller + Custom Resource Definitions) |
| `dpkg -l` | `helm list -A` + `kubectl get deployments,statefulsets,daemonsets,cronjobs -A` |
| `/etc/hosts` + local TCP ports | Cluster DNS (`<service>.<namespace>.svc.cluster.local`) |

## Cluster inventory

Inspect installed Helm releases, running workloads, and custom APIs across all
namespaces:

```bash
helm list -A
helm get values <release> -n <namespace>
helm history <release> -n <namespace>

kubectl get deployments,statefulsets,daemonsets,cronjobs -A
kubectl get pods -A -o wide
kubectl get crd
```

Install shared services via Helm with pinned versions and `values.yaml`
committed to a small ops repository so `helm list -A` stays an accurate package
inventory.

## Shared infrastructure

Deploy shared or company-wide services in dedicated namespaces (such as
`shared-db`), never inside a member's `gc-<member>` namespace. Revoking a
member deletes their personal namespace's workloads immediately.

For stateful databases such as PostgreSQL:

- Deploy an operator such as
  [CloudNativePG](https://cloudnative-pg.io/) to manage streaming replication,
  failover, rolling minor upgrades, and continuous WAL archiving:
  ```bash
  helm install cnpg cnpg/cloudnative-pg \
    --namespace cnpg-system --create-namespace
  ```
- Place live database volumes on datacenter node-local storage (`local-path`),
  excluding home NAT nodes with node affinity
  `groupcloud.io/site NotIn ["home"]`. Archive WAL and base backups to S3
  rather than running live database files over a WAN filesystem.
- Connect from pods via cluster DNS
  (`company-pg-rw.shared-db.svc.cluster.local:5432`) and from laptops over
  `groupcloud proxy` via:
  ```bash
  kubectl -n shared-db port-forward svc/company-pg-rw 5432:5432
  ```

## Managing members

Register regular members or admins, inspect membership, and revoke access:

```bash
# Add a regular member
groupcloud member add bob \
  --ssh-key-file ~/keys/bob.pub \
  --email bob@example.com

# Add an admin
groupcloud member add carol \
  --ssh-key-file ~/keys/carol.pub \
  --email carol@example.com \
  --admin

# List members (UID, admin flag, namespace, key count, status)
groupcloud member list

# Revoke immediately (kills proxy sessions, SSH access, leases, pods, nodes)
groupcloud member remove bob
```

## Control-plane bootstrap and upgrades

Copy `ansible/inventory.example.yml` to `ansible/inventory.yml`, fill in your
1 or 3 datacenter control-plane hosts and Tailscale credentials, build Linux
release binaries (`cargo build --release --workspace`), and run Ansible:

```bash
cd ansible

# Initial cluster creation (1 or 3 k3s servers with embedded etcd)
ansible-playbook -i inventory.yml playbooks/bootstrap-control-plane.yml

# Sequential rolling control-plane upgrade
ansible-playbook -i inventory.yml playbooks/upgrade-control-plane.yml
```

## Host recovery and admin leases

### Standing control-plane recovery SSH (`gc-admin`)

Control-plane nodes maintain a standing `gc-admin` sudo account backed by a
static synced keys file (`/etc/ssh/groupcloud_admin_keys`). Use it to recover
control-plane hosts even when `k3s`, `etcd`, or `groupcloudd` are down:

```bash
ssh gc-admin@<cp-tailnet-ip>
sudo systemctl status k3s groupcloudd groupcloud-agent
```

### Privileged worker leases (`--admin`)

Workers have no standing admin SSH. Inspect all active leases and check out a
short-lived privileged lease for root diagnostics or repairs:

```bash
groupcloud lease list --all
groupcloud lease create --node worker-01 --days 1 --admin

ssh alice@100.64.0.12
sudo systemctl status k3s-agent

# Release immediately when finished
groupcloud lease release <lease-name>
```

Recover a worker whose agent cannot apply a lease via its provider console or
reinstall it.

## Low-toil maintenance

Keep routine single-admin upkeep automated across every layer:

- **Cluster health checks (`groupcloud doctor`):** Run `groupcloud doctor` to
  verify control-plane services, node readiness, tailnet policy, leases, and
  agent health in one pass.
- **Node and agent upgrades (`groupcloud upgrade`):** Roll out `k3s` and
  SHA-256-verified `groupcloud-agent` upgrades across workers via
  `groupcloud upgrade` without SSH logins. Upgrade control-plane hosts
  sequentially with `ansible/playbooks/upgrade-control-plane.yml`.
- **OS security patches and rolling reboots (`unattended-upgrades` + `kured`):**
  All hosts install Debian/Ubuntu security updates automatically via
  `unattended-upgrades`. Run [`kured`](https://kured.dev/) to cordon, drain,
  and reboot nodes sequentially whenever `/var/run/reboot-required` appears.
- **etcd snapshots:** Configure scheduled `k3s` embedded etcd snapshots with
  local retention and off-node S3 copies for clean recovery from quorum loss.
- **Helm upgrades and version tracking:** Upgrade shared charts with pinned
  versions and roll back immediately if needed:
  ```bash
  helm repo update
  helm upgrade <release> <chart> --version <ver> -n <namespace> -f values.yaml
  helm rollback <release> -n <namespace>
  ```
  Enable [Renovate](https://docs.renovatebot.com/) on your ops repository for
  automated chart and image bump pull requests, or run
  [`nova`](https://github.com/FairwindsOps/nova)
  (`nova find --helm --containers`) for an ad-hoc audit.
