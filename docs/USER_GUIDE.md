# groupcloud User Guide

This guide covers day-to-day workflows for groupcloud members and admins:
setting up the CLI, creating and monitoring Kubernetes jobs and services,
checking out and managing SSH dev leases, contributing and retiring machines,
and administering the cluster.

---

## 1. First-Time Setup

Before using `groupcloud`, your cluster admin must:
1. Invite you to the cluster's Tailscale network (tailnet).
2. Register your username and SSH public key via `groupcloud member add`.

Once your laptop is connected to the tailnet, build or install the `groupcloud`
CLI binary and run `init` against a control-plane node's tailnet IP or hostname:

```bash
groupcloud init --gateway <cp-tailnet-ip> --identity ~/.ssh/id_ed25519
```

`groupcloud init`:
- Verifies your SSH key against the control-plane gateway (`groupcloud@<cp>`).
- Saves `~/.config/groupcloud/config.json`.
- Writes a ready-to-use kubeconfig to `~/.config/groupcloud/kubeconfig` with
  your personal namespace (`gc-<username>`) set as the default namespace.

Check your connection and cluster summary at any time:

```bash
groupcloud status
```

All commands also support `--json` for scripting with `jq`:

```bash
groupcloud --json status | jq .
```

---

## 2. Running & Monitoring Kubernetes Jobs and Services

The Kubernetes API server is never exposed to the public internet. Instead,
`groupcloud proxy` opens a multiplexed SSH tunnel to the control-plane gateway
and presents the Kubernetes API locally on `http://127.0.0.1:16443`, so
unmodified `kubectl` and `helm` work out of the box.

### Start the local Kubernetes proxy

In one terminal (or background session):

```bash
groupcloud proxy
```

In your working terminal, point `kubectl` (and `helm`) at the generated kubeconfig:

```bash
export KUBECONFIG=~/.config/groupcloud/kubeconfig
kubectl get pods
```

*(Need to regenerate the kubeconfig or use a custom local port? Run
`groupcloud kubeconfig --proxy-addr 127.0.0.1:16443 --output ~/.config/groupcloud/kubeconfig`.)*

### Create a batch job

Quick one-liner:

```bash
kubectl create job hello-batch --image=ubuntu:24.04 -- bash -c 'echo "Starting on $(hostname)"; sleep 10; echo "Done"'
```

Or apply a declarative `Job` manifest (`train-job.yaml`):

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: my-batch-job
spec:
  backoffLimit: 2
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: worker
          image: python:3.12-slim
          command: ["python3", "-c", "import time; print('working...'); time.sleep(5); print('finished')"]
          resources:
            requests:
              cpu: "500m"
              memory: "512Mi"
            limits:
              cpu: "2"
              memory: "2Gi"
```

```bash
kubectl apply -f train-job.yaml
```

> **Tip (targeting your own machines or a specific site):** Every node is labeled
> automatically with `groupcloud.io/owner=<member>` and `groupcloud.io/site=<site>`.
> Use `nodeSelector` in your Pod/Job spec to pin work to your own hardware or a
> specific site:
> ```yaml
> nodeSelector:
>   groupcloud.io/owner: bob
> ```

### Monitor your jobs and pods

```bash
# List your jobs and completion counts
kubectl get jobs

# Watch pods live as they schedule, run, and complete
kubectl get pods -w

# Stream stdout/stderr logs from a job
kubectl logs -f job/my-batch-job

# Inspect scheduling events, exit codes, or failure reasons
kubectl describe job my-batch-job
kubectl describe pod <pod-name>

# View recent namespace events sorted by time
kubectl get events --sort-by=.metadata.creationTimestamp
```

### Clean up completed or stuck jobs

```bash
kubectl delete job my-batch-job
```

### Run and monitor a long-running service

```bash
# Deploy a service
kubectl create deployment web --image=nginx:stable --replicas=2
kubectl expose deployment web --port=80 --target-port=80

# Check rollout status, pods, and logs
kubectl rollout status deployment/web
kubectl get deployments,pods,svc
kubectl logs -f deployment/web

# Scale or restart
kubectl scale deployment/web --replicas=3
kubectl rollout restart deployment/web

# Remove when done
kubectl delete deployment/web service/web
```

### Check your compute quota & Pod Security rules

Every member has a dedicated namespace (`gc-<username>`) with a `ResourceQuota`
and Kubernetes Pod Security Admission set to `baseline`:

```bash
# Check current usage vs limits in your namespace
kubectl describe resourcequota groupcloud-quota
```

Because `baseline` is enforced for non-admin members:
- Ordinary containers run freely.
- Pods requesting `privileged: true`, `hostNetwork: true`, `hostPID: true`,
  `hostIPC: true`, or `hostPath` volumes are rejected by the API server.
- Because a `ResourceQuota` is active, include `resources.requests` and
  `resources.limits` (CPU and memory) in your Pod/Job specs.

---

## 3. SSH Dev Leases (Checking Out Machines)

Dev logins work like checking out a library book: you request a non-root login
on a cluster box for a set number of days, SSH and SCP directly over WireGuard,
renew as needed, and release when finished.

Workers listen on **no SSH port at all** when no leases are active. Your leased
account always has the exact same numeric UID/GID on every cluster box.

### Create a new SSH lease

```bash
# Any available cluster box (default: 7 days)
groupcloud lease create

# Specify duration (1..=30 days)
groupcloud lease create --days 3

# Target one of your own contributed machines
groupcloud lease create --own --days 7

# Target a box in a specific region or site
groupcloud lease create --region us --days 5
groupcloud lease create --site hetzner-fsn1 --days 2

# Target a specific node by name
groupcloud lease create --node worker-gpu-01 --days 1
```

The command prints the lease name, node tailnet IP, consistent UID, expiration
timestamp, and ready-to-paste `ssh` command:

```text
Lease:      lease-bob-4f809094
Node:       worker-gpu-01 (100.64.0.12)
User:       bob (uid=10001)
Privileged: false
Expires:    2026-12-15T03:00:00Z
Connect:    ssh bob@100.64.0.12
```

Wait a few seconds for the node's `groupcloud-agent` to create the account and
open SSH on its tailnet IP, then connect with plain `ssh` or `scp` directly
over WireGuard (no jump host or wrapper):

```bash
ssh bob@100.64.0.12
scp ./dataset.tar.gz bob@100.64.0.12:~/
```

### Monitor your active leases

```bash
# List your leases (node, tailnet IP, status, expiration)
groupcloud lease list

# Machine-readable JSON (e.g. check active leases expiring soon)
groupcloud --json lease list | jq '.[] | {lease_name, node_name, tailnet_ip, phase, expires_at}'
```

### Renew an active lease

```bash
groupcloud lease renew lease-bob-4f809094 --days 7
```

### Release a lease early

```bash
groupcloud lease release lease-bob-4f809094
```

### What happens when a lease expires or is released?

Even if the machine is disconnected from the control plane, `groupcloud-agent`'s
local offline watchdog enforces the expiration deadline:
1. All processes owned by your UID are terminated.
2. Any sudoers rules and managed SSH keys are removed.
3. Your local Linux account, `/home/<username>`, and local `/tmp`/`/var/tmp`/`/dev/shm`
   files are wiped.
4. When the last lease on a worker ends, `sshd` is stopped and disabled so the
   box returns to listening on no SSH port at all.

*(Once the global shared filesystem from Phase 2 is mounted, files stored on the
global filesystem are never wiped and outlive leases.)*

---

## 4. Contributing & Managing Your Machines

Any member can contribute rented servers, cloud instances, or home machines
behind NAT (no inbound ports required).

### Join a new worker node

Request a single-use, short-lived cloud-init join snippet, declaring the node's
failure-domain `site` (use `--site home` for home machines):

```bash
# Print raw cloud-init script suitable for pasting into a cloud provider's User Data field
groupcloud node join --site hetzner-fsn1 --region eu --name eu-box-01 --raw > join.sh
```

- **Cloud / dedicated provider:** Paste the script into the provider's
  cloud-init / User Data field on a fresh Debian 12 or Ubuntu 22.04/24.04 LTS install.
- **Home machine (no cloud-init field):** Copy `join.sh` to the fresh OS install
  and run `sudo bash join.sh`.

The join script automatically:
- Removes vendor/contributor SSH keys and locks default vendor accounts.
- Disables SSH on the worker.
- Enables `unattended-upgrades` and configures a tailnet-only `nftables` firewall.
- Joins the tailnet with a single-use auth key.
- Redeems the single-use `JoinToken` over the tailnet to fetch the k3s token and
  SHA-256-verified `groupcloud-agent` binary.
- Starts `groupcloud-agent` and `k3s-agent`, and `groupcloudd` labels the node
  with your `owner` and `site`.

### Monitor cluster nodes

```bash
groupcloud node list
```

### Retire a node you contributed

```bash
groupcloud node retire eu-box-01
```

Retiring a node releases active leases on it, cordons and drains non-DaemonSet
workloads, removes the Kubernetes Node object, and removes the device from the
tailnet. A node that disappears unexpectedly is cleaned up automatically after
the configured vanish grace period (default 24 hours).

---

## 5. Admin Operations

Cluster admins (`admin: true` on their `Member` CRD) have additional commands
and recovery paths.

### Manage members

```bash
# Add a regular member
groupcloud member add bob \
  --ssh-key-file ~/keys/bob.pub \
  --email bob@example.com

# Add another admin
groupcloud member add carol \
  --ssh-key-file ~/keys/carol.pub \
  --email carol@example.com \
  --admin

# List all members (UID, admin flag, namespace, key count, revoked status)
groupcloud member list

# Immediately revoke a member (kills live kubectl proxy, SSH access, leases, pods, and retires their workers)
groupcloud member remove bob
```

### Inspect all cluster leases & check out a privileged worker lease

Workers have no standing admin SSH. To inspect or repair a worker with root
access, an admin checks out a short-lived privileged (`--admin`) lease:

```bash
# List leases across all members
groupcloud lease list --all

# Check out a privileged sudo lease on a worker
groupcloud lease create --node worker-01 --days 1 --admin

# SSH directly over WireGuard and use sudo
ssh alice@100.64.0.12
sudo systemctl status k3s-agent

# Release immediately when finished
groupcloud lease release <lease-name>
```

### Control-plane standing recovery SSH (`gc-admin`)

Control-plane nodes keep a standing `gc-admin` sudo account backed by a static
synced keys file (`/etc/ssh/groupcloud_admin_keys`), so admins can still log in
for recovery even when `k3s`, `etcd`, or `groupcloudd` are down:

```bash
ssh gc-admin@<cp-tailnet-ip>
sudo systemctl status k3s groupcloudd groupcloud-agent
```

### Bootstrap or upgrade the control plane (Ansible)

Copy `ansible/inventory.example.yml`, fill in your 1 or 3 datacenter
control-plane hosts and Tailscale credentials, build the Linux binaries
(`cargo build --release --workspace`), and run:

```bash
cd ansible

# Initial cluster creation (1 or 3 k3s servers with embedded etcd)
ansible-playbook -i inventory.yml playbooks/bootstrap-control-plane.yml

# Sequential rolling binary upgrade
ansible-playbook -i inventory.yml playbooks/upgrade-control-plane.yml
```

---

## 6. Linux/Docker Admin Mental Model & Day-2 Operations

If you come from managing Linux servers and Docker rather than Kubernetes,
think of a groupcloud cluster as one **distributed Linux machine** whose kernel
is the Kubernetes API server + scheduler and whose processes are containers
spread across contributed nodes:

| Single Linux Server | groupcloud / Kubernetes Equivalent |
|---|---|
| Host CPU / RAM / disks | Pooled `k3s` workers + CP nodes (local scratch + future Garage/JuiceFS pool) |
| Linux user + `/home/<user>` + cgroups | Member namespace `gc-<user>` + RBAC + Pod Security `baseline` + `ResourceQuota` |
| `systemd` service (stateless daemon) | `Deployment` (keeps N replicas alive, rolling restarts) |
| `systemd` service with local state | `StatefulSet` (stable hostname + persistent volume per replica) |
| `systemd` service on every box | `DaemonSet` (1 instance per node) |
| `cron` / one-off batch script | `CronJob` / `Job` |
| `.deb` package (`apt`) | **Helm chart** (versioned bundle of manifests + `values.yaml`) |
| Automated DBA/ops daemon | **Kubernetes Operator** (controller + Custom Resources, e.g., CloudNativePG) |
| `dpkg -l` | `helm list -A` + `kubectl get deployments,statefulsets,daemonsets,cronjobs -A` |
| `/etc/hosts` + local TCP ports | Cluster DNS (`<service>.<namespace>.svc.cluster.local`) |

### Inspecting what is installed on the cluster (`dpkg -l` / `ps aux` equivalent)

```bash
# Installed Helm "packages" across all namespaces (admin)
helm list -A
helm get values <release> -n <namespace>
helm history <release> -n <namespace>

# All running services, scheduled jobs, pods, and extended APIs (CRDs)
kubectl get deployments,statefulsets,daemonsets,cronjobs -A
kubectl get pods -A -o wide
kubectl get crd
```

> **Operational habit:** Install shared/company-wide services via Helm (checked
> into a small ops repo with pinned versions) rather than ad-hoc `kubectl apply`
> so `helm list -A` stays a clean, trustworthy package inventory.

### Running shared/company-wide services (e.g., PostgreSQL)

Always place shared infrastructure in a **dedicated shared namespace** (such as
`shared-db`), never inside an individual's `gc-<member>` namespace—revoking a
member immediately tears down their personal namespace's workloads.

For stateful databases like PostgreSQL:
- Use an Operator such as **CloudNativePG** (`helm install cnpg cnpg/cloudnative-pg --namespace cnpg-system --create-namespace`), which handles primary/replica streaming replication, automatic failover, rolling minor upgrades, and continuous S3 WAL backups.
- Schedule database instances on **node-local storage** (`local-path`) on stable
  datacenter nodes (excluding home NAT machines via node affinity
  `groupcloud.io/site NotIn ["home"]`), and archive WAL/backups to S3 rather
  than running live database files over a WAN shared filesystem.
- Pods connect over cluster DNS (`company-pg-rw.shared-db.svc.cluster.local:5432`);
  laptops can reach it over `groupcloud proxy` with
  `kubectl -n shared-db port-forward svc/company-pg-rw 5432:5432`.

### Patching & upgrades by layer (low-toil single-admin routine)

1. **Host OS security patches (automatic):** Both control-plane hosts and
   workers run `unattended-upgrades` automatically.
2. **groupcloud & cluster core:** Bump pinned versions in Ansible inventory and
   re-run `ansible/playbooks/upgrade-control-plane.yml`; worker binaries roll
   out via `groupcloud-agent` with SHA-256 verification and no SSH logins.
3. **Helm-installed shared apps:**
   ```bash
   helm repo update
   helm upgrade <release> <chart> --version <ver> -n <namespace> -f values.yaml
   # Instant rollback if anything breaks:
   helm rollback <release> -n <namespace>
   ```
4. **Spotting outdated charts/images (`apt list --upgradable` equivalent):**
   Keep your cluster Helm `values.yaml` and manifests in Git with **Renovate**
   enabled to open automated version-bump PRs, or run
   [`nova`](https://github.com/FairwindsOps/nova) (`nova find --helm --containers`)
   for an ad-hoc audit table.

