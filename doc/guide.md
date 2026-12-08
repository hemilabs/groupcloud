# Member guide

Day-to-day workflows for groupcloud members: CLI setup, Kubernetes jobs and
services, compute quotas, SSH dev leases, and node contribution.

## CLI setup

Ask a cluster admin to invite you to the cluster's Tailscale network (tailnet)
and register your SSH public key with `gcl member add`.

Connect your machine to the tailnet, install the `gcl` binary, and
initialize against a control-plane node's tailnet IP or hostname:

```bash
gcl init --gateway <cp-tailnet-ip> --identity ~/.ssh/id_ed25519
```

`gcl init` verifies your SSH key against `groupcloud@<cp>`, writes
`~/.config/groupcloud/config.json`, and generates
`~/.config/groupcloud/kubeconfig` with your personal namespace
(`gc-<username>`) set as default.

Verify connectivity and inspect cluster status:

```bash
gcl status
gcl --json status | jq .
```

Every `gcl` command accepts `--json` for scripting.

## Kubernetes jobs and services

groupcloud never exposes the Kubernetes API server to the public internet.
`gcl proxy` opens a multiplexed SSH tunnel to the control-plane gateway
and serves the API locally on `http://127.0.0.1:16443` so unmodified `kubectl`
and `helm` work directly.

### Start the local proxy

Run `gcl proxy` in a dedicated terminal or background session, then
point `kubectl` and `helm` at the generated kubeconfig:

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

### Run and monitor batch jobs

Create a quick one-off job or apply a declarative `Job` manifest (see the
[Kubernetes Jobs documentation](https://kubernetes.io/docs/concepts/workloads/controllers/job/)
for full manifest options):

```bash
kubectl create job hello-batch --image=ubuntu:24.04 -- \
  bash -c 'echo "host=$(hostname)"; sleep 5; echo "done"'
```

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
`groupcloud.io/site=<site>` labels. Use `nodeSelector` to target your own
hardware or a specific site.

Apply, inspect, and clean up jobs with standard `kubectl` commands:

```bash
kubectl apply -f job.yaml
kubectl get jobs
kubectl get pods -w
kubectl logs -f job/my-batch-job
kubectl describe pod <pod-name>
kubectl delete job my-batch-job
```

### Run and monitor services

Deploy and manage long-running services with `Deployment` and `Service`
objects (see the
[Kubernetes Deployments documentation](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/)):

```bash
kubectl create deployment web --image=nginx:stable --replicas=2
kubectl expose deployment web --port=80 --target-port=80
kubectl rollout status deployment/web
kubectl logs -f deployment/web
kubectl scale deployment/web --replicas=3
kubectl delete deployment/web service/web
```

## Quotas and pod security

Each member owns an isolated namespace (`gc-<username>`) enforced by a
`ResourceQuota` and Kubernetes
[Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
at the `baseline` level.

Inspect current usage and limits:

```bash
kubectl describe resourcequota groupcloud-quota
```

Key constraints for member workloads:

- Include `resources.requests` and `resources.limits` (CPU and memory) in
  every `Pod` or `Job` spec; pods without them fail `ResourceQuota` admission.
- Ordinary containers run freely, while `baseline` rejects `privileged: true`,
  `hostNetwork: true`, `hostPID: true`, `hostIPC: true`, and `hostPath`
  volumes. Only admins can run privileged or host-scoped pods.

## Dev SSH leases

A dev lease grants a time-bounded, non-root Linux login on a cluster node with
a consistent numeric UID/GID across every machine. Workers listen on no SSH
port until an active lease exists.

### Create and connect

Check out a lease (default 7 days, maximum 30 days) targeting any box, your
own hardware, a region, a site, or a specific node:

```bash
gcl lease create
gcl lease create --days 3
gcl lease create --own --days 7
gcl lease create --region us --days 5
gcl lease create --site hetzner-fsn1 --days 2
gcl lease create --node worker-gpu-01 --days 1
```

`gcl lease create` prints the lease name, node tailnet IP, UID,
expiration timestamp, and `ssh` command. Once `groupcloud-agent` applies the
lease (a few seconds), connect directly over WireGuard with plain `ssh` and
`scp`:

```bash
ssh bob@100.64.0.12
scp ./dataset.tar.gz bob@100.64.0.12:~/
```

### Monitor, renew, and release

```bash
gcl lease list
gcl --json lease list | jq '.[] | {lease_name, node_name, phase, expires_at}'
gcl lease renew <lease-name> --days 7
gcl lease release <lease-name>
```

### Expiration and teardown

`groupcloud-agent` caches lease expiration deadlines locally and enforces them
even when the node is offline from the control plane. When a lease expires or
is released, the agent:

1. Kills all processes owned by the leased UID.
2. Removes any sudoers rules and managed SSH keys.
3. Wipes the Linux account, `/home/<username>`, and local files in `/tmp`,
   `/var/tmp`, and `/dev/shm`.
4. Stops and disables `sshd` once the last lease on a worker ends.

## Contributing and retiring nodes

Contribute rented servers, cloud instances, or home machines behind NAT (no
inbound ports required).

### Join a worker

Generate a single-use, short-lived cloud-init zipfile bundle (defaults to
`--site datacenter`; use `--site home` for home machines, or pass `--raw` to
print `cloud-init.sh` directly to stdout):

```bash
gcl node init --site ovh-gra --region eu --name eu-box-01
# Or print the raw script directly (`node join` is also accepted as an alias):
gcl node init --site hetzner-fsn1 --region eu --name eu-box-01 --raw > cloud-init.sh
```

- **Cloud or dedicated server:** Unzip the bundle and paste `cloud-init.sh`
  into the provider's cloud-init User Data field on a fresh Debian 12 or
  Ubuntu 22.04/24.04/26.04 LTS install.
- **Home machine:** Copy `cloud-init.sh` to the fresh OS install and run
  `sudo bash cloud-init.sh`.

The script removes vendor SSH keys and default accounts, disables SSH, enables
`unattended-upgrades` and a tailnet-only `nftables` firewall, joins the
tailnet, redeems the single-use `JoinToken` for k3s credentials and a
SHA-256-verified `groupcloud-agent` binary, and starts `groupcloud-agent` and
`k3s-agent`. `groupcloudd` admits the node and applies your `owner` and `site`
labels automatically.

### Monitor and retire nodes

```bash
gcl node list
gcl node retire eu-box-01
```

Retiring a node releases its active leases, cordons and drains non-DaemonSet
workloads, deletes the Kubernetes `Node`, and removes the device from the
tailnet. `groupcloudd` removes a vanished node automatically after the grace
period (default 24 hours).
