# groupcloud design

groupcloud pools machines contributed by a mostly-trusted group into one
global Kubernetes cluster. This document records the high-level decisions:
technology stack, system boundaries, key flows, and accepted trade-offs.

## Design drivers

- **Trust model:** Members are trusted. The threats are a compromised member
  account, a runaway job, and a node that vanishes. The design limits blast
  radius; it does not defend against a malicious tenant.
- **Scale:** 10–20 users and up to ~250 nodes per cluster. Node count grows
  faster than user count, and nothing hard-codes either limit.
- **Topology:** Nodes are WAN-separated and heterogeneous: rented dedicated
  servers, cloud instances, and home machines behind NAT with no inbound
  ports.
- **Simplicity:** Use each vendor's standard OS install flow, off-the-shelf
  components, and as little custom code as possible.

## Architecture

```text
  laptop                         control plane (promoted datacenter nodes)
 +------------+                 +------------------------------------------+
 | groupcloud |                 | groupcloudd: SSH gateway + reconcilers   |
 | kubectl    |                 | k3s servers (etcd), JuiceFS metadata     |
 | ssh, scp   |                 +------------------------------------------+
 +------------+                                      |
       |                                             |
 ======================== tailnet (WireGuard) ========================
                |                    |                    |
         +-------------+      +-------------+      +-------------+
         | worker      |      | worker      |      | worker      |
         | datacenter  |      | public IP   |      | home, NAT   |
         | k3s agent   |      | + ingress   |      | + GPU       |
         | Garage disk |      | Garage disk |      | Garage disk |
         | dev logins  |      | dev logins  |      | dev logins  |
         +-------------+      +-------------+      +-------------+
                                     ^
                  internet, 80/443 --+
```

## Technology stack

| Concern | Choice | Why |
|---|---|---|
| Node OS | Stock Debian or Ubuntu LTS vendor image, configured by cloud-init | Identical flow at every provider; no reimaging |
| Kubernetes | k3s | Agents dial out, so NAT nodes need no inbound port; expiring join tokens |
| Overlay | Tailscale (SaaS) | Joins nodes and member devices; NAT traversal with relay fallback; no coordinator to operate |
| Pod network | flannel over the tailnet | k3s default; encryption comes from the overlay |
| Durable pool, S3 | Garage | Built for WAN links and node churn; zone-aware replication |
| Shared filesystem | JuiceFS on a Garage bucket | POSIX and shared volumes over the pool |
| Scratch storage | Node-local volumes | Fast I/O without WAN round trips |
| Queueing, quotas | Kueue | Models owner priority and lending of idle capacity |
| Ingress | Traefik with ACME certificates | Bundled with k3s |
| GPU | NVIDIA GPU Operator | Standard way to expose GPUs to pods |
| Metering | Prometheus | Usage and contribution reporting |
| Custom code | Rust | CLI and daemon |
| Cluster config | Ansible | Control-plane hosts and in-cluster components |

## Components we build

- **`groupcloud` CLI:** The single tool for members and admins. Opens an SSH
  tunnel to the gateway and presents the Kubernetes API locally, so `kubectl`
  and Helm work unchanged.
- **`groupcloudd`:** One in-cluster daemon. Hosts the SSH gateway and a few
  reconcile loops over custom resources for users, node ownership, and
  leases. Mints node join snippets. Its per-node agent applies leases to a
  box: it creates and removes accounts and opens and closes SSH.
- **Join script:** The cloud-init payload that turns a fresh vendor install
  into a worker.
- **Ansible playbooks:** Create the cluster, configure control-plane hosts,
  and install and upgrade the pinned set of upstream components.

## Key flows

### Cluster creation

An admin runs the playbooks against the first machines. The control plane is
one or three k3s servers with embedded etcd on nodes the admin promotes.
Control-plane nodes sit in one low-latency datacenter region, never at a home
site, because etcd needs a stable quorum and holds every cluster secret.

### Node join

A member requests a join snippet from the CLI. `groupcloudd` returns a
single-use, short-lived snippet bound to that member. The member pastes it
into the vendor's cloud-init field on a fresh OS install. The script hardens
the host, removes vendor and contributor credentials, closes SSH, joins the
tailnet, wipes and pools the data disks, and starts the k3s agent. The node
is admitted automatically and labeled with its owner and site.

### User access

An admin invites each member to the tailnet and registers the member's SSH
public key. Member devices join the tailnet, and all member access travels
over it. The CLI tunnels the standard Kubernetes API through the SSH gateway,
which maps the key to a Kubernetes user. The Kubernetes API server is never
exposed to the internet.

### Scheduling and quotas

Each member has a namespace with a resource quota. Kueue admits both batch
jobs and long-running services. Every owner's nodes form a capacity pool:
the owner's workloads prefer it and reclaim it by preemption, and idle
capacity is lent to the group. Usage and contribution are metered and
visible. There are no credits and no enforced give-and-take ratio.

### Storage

Every node runs Garage and exports its data disks, minus a slice kept for
local scratch. Garage keeps three replicas in distinct zones. Zones follow
sites, and all home nodes share one zone, so at most one replica rests on home
hardware. JuiceFS layers the global filesystem over a Garage bucket and
encrypts file data client-side, so a node operator with physical access
cannot read it. JuiceFS metadata lives on the control-plane nodes.

### Dev logins

A developer checks out a login the way a reader checks out a library book.
The member requests a lease for a number of days and says where: any box, a
box in a region, one of the member's own boxes, or a specific box. The
cluster picks a matching box and creates a non-root account for that member
on it, with the global filesystem mounted. Any box can hold leases,
control-plane nodes included. The member runs plain `ssh` and `scp` against
the box from a laptop, over WireGuard, with no jump host or wrapper.

A lease can be renewed. When a lease expires, the account and its data are
wiped from the box. Files on the global filesystem are never wiped; they
outlive the lease. Several members can hold leases on one box. When the last
lease on a box ends, the box stops listening for SSH.

### Admin host access

Admins are members flagged as admin, identified by the same SSH keys; a
cluster has one to three. A worker has no standing admin access: an admin
checks out a privileged login through the same lease mechanism. Control-plane
nodes keep standing admin SSH as the recovery anchor, because granting a
lease needs a working control plane. A worker too broken to apply a lease is
recovered through its provider's console or reinstalled; a home box may need
a physical reset.

### Public ingress

Admin-designated nodes with public IPs run the ingress. Members publish
services under a wildcard cluster domain with automatic TLS. Only an admin
attaches a custom domain.

## Security invariants

- The only internet-facing ports are 80/443 on ingress nodes. Everything
  else, including the SSH gateway and dev logins, is reachable only over the
  tailnet.
- By default a worker listens for no SSH at all. A control-plane node
  accepts only the restricted SSH that carries the CLI, plus admin logins.
- Otherwise a box accepts SSH logins only while it holds a lease, and only
  for the leased accounts. Member leases are non-root. An expired lease
  leaves no account or data on the box.
- Cluster secrets and etcd exist only on promoted control-plane nodes.
- Quotas and queue admission bound every member's resource use.

## Accepted trade-offs

- **Mutable node OS:** Hardening and patching a stock distribution is our
  job. An immutable OS is rejected because reimaging from cloud-init is
  brittle across providers.
- **Tailscale dependency:** A third party coordinates overlay keys, gates
  all member access, and charges per member and per device. Self-hosting a
  coordinator is rejected as more to operate.
- **Member devices on the overlay:** A compromised laptop sits on the cluster
  network, with SSH key authentication as the remaining gate. Direct `ssh`
  and `scp` are worth this.
- **No standing admin access to workers:** A worker whose agent is down
  cannot grant a lease, so some failures cost a console session, a reinstall
  with storage re-replication, or a trip to a home box. Nothing listening by
  default is worth this.
- **Logins on cluster nodes:** A leased login is a real account on a machine
  that also runs cluster workloads. Its processes run outside Kubernetes
  scheduling and quotas, and a local privilege escalation compromises the
  node. On a control-plane node, that means the cluster. This matches the
  trust model.
- **Two credentials per member:** A tailnet login and an SSH key. The tailnet
  login grants reachability; the SSH key grants access.
- **Auto-admitted nodes:** A compromised member account can add a hostile
  worker. Single-use snippets, owner attribution, the promoted-only control
  plane, and storage zoning limit the damage.
- **Replication cost:** The pool stores three copies and offers no erasure
  coding. Ceph and Longhorn are rejected because they require low-latency
  links.
- **Filesystem latency:** Each metadata operation costs a round trip to the
  control plane, so build trees and databases belong on local scratch.
- **Storage maturity:** Garage targets tens of terabytes per cluster, and
  the JuiceFS-on-Garage pairing has little field history. This is the
  highest-risk choice in the stack.
- **No workload sandboxing:** Containers run on the standard runtime, so a
  container escape compromises its node. This matches the trust model.
