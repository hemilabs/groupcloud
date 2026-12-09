# User guide

Day-to-day workflows for groupcloud members: 1-string invite onboarding,
Kubernetes workloads, dev SSH leases, optional OS-level WireGuard, and
contributing nodes.

## Prerequisites and CLI setup

No VPN or Tailscale install is required. Install only these tools on your
laptop:

- OpenSSH (`ssh`).
- `gcl`: download a release binary from
  [GitHub Releases](https://github.com/hemilabs/groupcloud/releases/latest) or
  build from source with `cargo install --path crates/groupcloud`. Update
  anytime with `gcl self-update`.
- `kubectl` (and optionally `helm`) for Kubernetes workloads.

### Join with a 1-string invite (recommended)

Ask a cluster admin to run `gcl member invite <your-username>` and paste the
`gc1_...` invite string they send you:

```bash
gcl join gc1_...
```

`gcl join` connects over SSH using the single-use invite key, verifies the
control plane's pinned SSH host public key, generates a dedicated local Ed25519
device key (`~/.config/groupcloud/id_ed25519`), writes `config.json`,
`kubeconfig`, `ssh_config`, and `known_hosts`, and adds an idempotent
`Include ~/.config/groupcloud/ssh_config` line to `~/.ssh/config` (pass
`--no-ssh-config` to opt out, `--device <name>` to override the default
hostname, or `--force` to replace an existing local `id_ed25519` key).

### Manual setup (existing SSH key)

If an admin registered your existing SSH public key with `gcl member add`,
configure `gcl` directly against any control-plane public IP or hostname:

```bash
gcl init --gateway <cp-public-ip-or-host> --identity ~/.ssh/id_ed25519
```

Verify connectivity, inspect devices, and update `gcl`:

```bash
gcl status
gcl --json status | jq .
gcl device list
gcl device revoke old-laptop
gcl self-update
```

Every `gcl` command accepts `--json` for scripting.

## Kubernetes workloads

groupcloud never exposes the Kubernetes API server to the internet. `gcl proxy`
opens a multiplexed SSH tunnel to the control-plane gateway (automatically
failing over across HA control planes) and serves the API locally on
`http://127.0.0.1:16443` so unmodified `kubectl` and `helm` work directly.

### Connect kubectl and Helm

Start `gcl proxy` in a dedicated terminal or background session, then export
the generated kubeconfig:

```bash
gcl proxy
```

```bash
export KUBECONFIG=~/.config/groupcloud/kubeconfig
kubectl get pods
```

Regenerate the kubeconfig or bind a different local address with:

```bash
gcl kubeconfig --proxy-addr 127.0.0.1:16443 \
  --output ~/.config/groupcloud/kubeconfig
```

### Run batch jobs

Apply a `Job` manifest with explicit CPU and memory requests and limits (see
the
[Kubernetes Jobs](https://kubernetes.io/docs/concepts/workloads/controllers/job/)
documentation for full spec options):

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
      nodeSelector:
        groupcloud.io/owner: bob
      containers:
        - name: worker
          image: python:3.12-slim
          command: ["python3", "-c", "print('working')"]
          resources:
            requests:
              cpu: "500m"
              memory: "512Mi"
            limits:
              cpu: "2"
              memory: "2Gi"
```

Every node carries `groupcloud.io/owner=<member>` and
`groupcloud.io/site=<site>` labels. Use `nodeSelector` to pin a workload to
your own hardware or a specific site.

Apply, monitor, and clean up jobs with standard `kubectl` commands:

```bash
kubectl apply -f job.yaml
kubectl get jobs
kubectl get pods -w
kubectl logs -f job/my-batch-job
kubectl describe pod <pod-name>
kubectl delete job my-batch-job
```

### Run services

Deploy and manage long-running services with `Deployment` and `Service` objects
(see
[Kubernetes Deployments](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/)):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 2
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: nginx
          image: nginx:stable
          ports:
            - containerPort: 80
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"
```

```bash
kubectl apply -f web.yaml
kubectl expose deployment web --port=80 --target-port=80
kubectl rollout status deployment/web
kubectl logs -f deployment/web
kubectl scale deployment/web --replicas=3
kubectl delete deployment/web service/web
```

### Quotas and pod security

Each member owns an isolated namespace (`gc-<username>`) governed by a
`ResourceQuota` and
[Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
at the `baseline` level.

Inspect your current usage and limits:

```bash
kubectl describe resourcequota groupcloud-quota
```

Member workload constraints:

- Specify `resources.requests` and `resources.limits` (CPU and memory) on every
  container; pods without them fail `ResourceQuota` admission.
- Ordinary containers run freely, while `baseline` rejects `privileged: true`,
  `hostNetwork: true`, `hostPID: true`, `hostIPC: true`, and `hostPath`
  volumes. Only admins can run privileged or host-scoped pods.

## Dev SSH leases

A dev lease grants a time-bounded, non-root Linux login on a cluster node with
a consistent numeric UID/GID across every box. Workers listen on no SSH port
until an active lease exists.

### Check out and connect

Request a lease (default 7 days, maximum 30 days). By default (`Any` or
`--region`), groupcloud picks a public-IP datacenter worker so you can connect
directly without any VPN:

```bash
gcl lease create
gcl lease create --days 3
gcl lease create --region us --days 5
gcl lease create --site hetzner-fsn1 --days 2
gcl lease create --own --days 7
gcl lease create --node worker-gpu-01 --days 1
```

`gcl lease create` automatically updates `~/.config/groupcloud/ssh_config` and
`~/.config/groupcloud/known_hosts` with pinned host keys (`HostKeyAlias
<node>.gc` so `dev.gc` can move between boxes without host-key mismatch
warnings). Once `groupcloud-agent` applies the lease (a few seconds), connect
directly with plain `ssh` and `scp`:

```bash
ssh dev.gc
scp ./dataset.tar.gz dev.gc:~/

# Or target a specific leased node by name
ssh worker-01.gc
```

### List, renew, and release

```bash
gcl lease list
gcl --json lease list | jq '.[] | {lease_name, node_name, public_ip, phase, expires_at}'
gcl lease renew <lease-name> --days 7
gcl lease release <lease-name>
```

### Expiration and teardown

`groupcloud-agent` caches lease deadlines locally and enforces them even when
the node is disconnected from the control plane. When a lease expires or is
released, the agent:

1. Kills all processes owned by the leased UID.
2. Removes managed SSH keys and any sudoers rules.
3. Deletes the Linux account, `/home/<username>`, and local files in `/tmp`,
   `/var/tmp`, and `/dev/shm`.
4. Flushes the `nftables` `lease_ssh` chain and stops/disables `sshd` once the
   last lease on a worker ends.

## Optional OS-level WireGuard (`gcl wg`)

Most members never need WireGuard locally. Enroll optional OS-level WireGuard
if you want direct SSH access to a NAT-bound home worker (`--site home`) or
direct access to internal cluster services (`10.200.0.0/16`):

```bash
# Enroll this laptop (routes 10.200.0.0/16 via control planes by default)
gcl wg enroll --output ~/groupcloud-wg0.conf

# Optional: also peer directly with public datacenter workers (skip CP hairpin)
gcl wg enroll --direct --output ~/groupcloud-wg0.conf

# Bring up with wg-quick (or import into WireGuard macOS/Windows/Linux app)
sudo wg-quick up ~/groupcloud-wg0.conf

# Refresh peer list later, list enrolled WG devices, or revoke
gcl wg config --output ~/groupcloud-wg0.conf
gcl wg list
gcl wg revoke <device-name>
```

Member WireGuard peers receive an address in `10.201.0.0/16`. Cluster nodes
and pods are prevented by `nftables` from opening connections back to your
laptop. If you use `--direct`, re-run `gcl wg config --direct` after new
public datacenter workers join the cluster so your local WireGuard config
adds direct peer entries for them.

## Contributing and retiring nodes

Contribute rented servers, cloud instances, or home machines behind NAT (no
inbound ports required) running a fresh Debian 12 or Ubuntu 22.04/24.04/26.04
LTS install.

### Join a worker

Mint a single-use, 24-hour WireGuard cloud-init zipfile bundle (defaults to
`--site datacenter`; pass `--site home` for home NAT machines, `--ttl-hours` to
override expiration from 1 to 168 hours, or `--raw` to write `cloud-init.sh`
directly to stdout):

```bash
gcl node init --site ovh-gra --region eu --name eu-box-01
# Print the raw script directly (`node join` is accepted as an alias):
gcl node init --site home --region us --name home-gpu-01 --raw > cloud-init.sh
```

- **Cloud or dedicated server:** Unzip the bundle and paste `cloud-init.sh`
  into the provider's cloud-init User Data field on a fresh OS install.
- **Home machine:** Copy `cloud-init.sh` to the fresh host and run
  `sudo bash cloud-init.sh`.

The script removes vendor SSH keys and default accounts, stops and disables
SSH, enables `unattended-upgrades` and a drop-all `nftables` firewall, brings
up kernel WireGuard (`wg0`), redeems the single-use `JoinToken` over WireGuard
for `k3s` credentials and a SHA-256-verified `groupcloud-agent` binary, and
starts `groupcloud-agent` and `k3s-agent`. `groupcloudd` admits the node and
sets your `groupcloud.io/owner` and `groupcloud.io/site` labels automatically.

### Monitor and retire

```bash
gcl node list
gcl node retire eu-box-01
```

Retiring a node releases its active leases, cordons and drains non-DaemonSet
workloads, deletes the Kubernetes `Node`, and removes its WireGuard peer from
the cluster mesh. `groupcloudd` removes a vanished node automatically after the
grace period (default 24 hours).
