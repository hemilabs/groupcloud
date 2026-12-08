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
 | gcl        |                 | groupcloudd: SSH gateway + reconcilers   |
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
| Custom code | Rust | CLI (`gcl`) and daemons (`groupcloudd`, `groupcloud-agent`) |
| Cluster config | `gcl clu` over SSH + optional Ansible | Zero-Ansible laptop bootstrap; optional Ansible for HA/ops |

## Components we build

- **`gcl` CLI:** The single zero-dependency Rust binary for members and admins
  (local deps: `gcl`, `ssh`, Tailscale). Bootstraps clusters (`gcl clu init` /
  `gcl clu finish`), mints worker bundles (`gcl node init`), opens an SSH
  tunnel to the gateway, and presents the Kubernetes API locally so `kubectl`
  and Helm work unchanged.
- **`groupcloudd`:** One in-cluster daemon with a per-node agent. The daemon
  hosts the SSH gateway, mints node join bundles, and reconciles users, node
  ownership, leases, storage pool membership, and tailnet policy. The agent
  applies leases and upgrades on its box.
- **Cloud-init scripts:** A secret-free Stage-1 control-plane prep script
  (`gcl clu init`) and a single-use worker join script (`gcl node init`) that
  turn fresh vendor installs into cluster nodes.
- **Optional Ansible playbooks:** Multi-node HA control-plane operations,
  upgrades, `kured` maintenance, and etcd snapshot restores. Upstream
  components float upward on stable channels by default rather than hard-pinning
  stale patch versions.

## Key flows

### Cluster creation

An admin runs `gcl clu init` to generate a secret-free Stage-1 cloud-init
zipfile, pastes `cloud-init.sh` + their SSH public key into the server
provider's fresh OS install (Ubuntu LTS or Debian), and finishes bootstrap over
SSH with `gcl clu finish ubuntu@<host>` (no Ansible required on the laptop).
`gcl clu finish` sends Tailscale credentials exclusively over encrypted SSH,
verifies tailnet gateway reachability from the laptop *before* closing public
port 22, locks down `sshd` and `nftables`, and writes local CLI config
automatically.

The control plane is one or three k3s servers with embedded etcd on nodes the
admin promotes. Control-plane nodes sit in one low-latency datacenter region,
never at a home site, because etcd needs a stable quorum and holds every
cluster secret. They are full members by default, with member workloads, pooled
storage, and leases; an admin can dedicate them to the control plane as the
cluster grows.

### Node join and leave

A member requests a join snippet from the CLI and declares the node's site.
`groupcloudd` returns a single-use, short-lived snippet bound to that member,
carrying the cluster and tailnet enrollment credentials. The member pastes it
into the vendor's cloud-init field on a fresh OS install, or runs it by hand
where no such field exists, as on a home machine. The script hardens the
host, removes vendor and contributor credentials, closes SSH, joins the
tailnet, wipes and pools the data disks, and starts the k3s agent. The node
is admitted automatically and labeled with its owner and site.

An owner or admin retires a node, which drains its workloads and moves its
storage off first. A node that vanishes is removed automatically after a
grace period, and its data is re-replicated elsewhere.

### Member access

An admin invites each member to the tailnet and registers the member's SSH
public key. Member devices join the tailnet, and all member access travels
over it. The CLI tunnels the standard Kubernetes API through the SSH gateway,
which maps the key to a Kubernetes user. The Kubernetes API server is never
exposed to the internet. Members run ordinary containers freely; only admins
run pods with host privileges, host filesystems, or host networking.

When a member leaves the group, access, leases, and workloads end at once and
the member's nodes are retired. The member's data on the global filesystem
is deleted after a retention period.

### Scheduling and quotas

Each member has a namespace with a resource quota. Kueue admits both batch
jobs and long-running services. Every owner's nodes form a capacity pool:
the owner's workloads prefer it and reclaim it by preemption, and idle
capacity is lent to the group. Usage and contribution are metered and
visible. Storage use is metered but not capped. There are no credits and no
enforced give-and-take ratio.

### Storage

Every node runs Garage and exports its data disks, minus a slice kept for
local scratch. Garage keeps three replicas on distinct nodes and spreads them
across sites. Once the cluster spans three sites, each replica sits in a
different one; all home nodes count as one site, so at most one replica
rests on home hardware. `groupcloudd` adds and removes nodes from the pool.

JuiceFS layers the global filesystem over a Garage bucket and encrypts file
data before it reaches the pool. Its metadata database lives on the
control-plane nodes, replicated when there are three. Metadata and etcd
snapshots are written regularly into the pool, so losing the control plane
does not lose the filesystem. The design fixes these requirements, not the
database engine.

### Dev logins

A developer checks out a login the way a reader checks out a library book.
The member requests a lease for a number of days and says where: any box, a
box in a region, one of the member's own boxes, or a specific box. The
cluster picks a matching box and creates a non-root account for that member
on it, with the global filesystem mounted. A member's account has the same
identity on every box, so file ownership stays consistent. Any box can hold
leases, control-plane nodes included. The member runs plain `ssh` and `scp`
against the box from a laptop, over WireGuard, with no jump host or wrapper.

A lease can be renewed. When a lease expires, the account and its data are
wiped from the box, even if the box is cut off from the control plane. Files
on the global filesystem are never wiped; they outlive the lease. Several
members can hold leases on one box. When the last lease on a box ends, the
box returns to its default SSH state.

### Admin host access

Admins are members flagged as admin, identified by the same SSH keys; a
cluster has one to three. A worker has no standing admin access: an admin
checks out a privileged login through the same lease mechanism. Control-plane
nodes keep standing admin SSH as the recovery anchor, because granting a
lease needs a working control plane. A worker too broken to apply a lease is
recovered through its provider's console or reinstalled; a home box may need
a physical reset.

### Upgrades

Routine upgrades need no logins. Workers apply OS security updates on their
own. k3s and groupcloud's node software roll out through Kubernetes and the
per-node agent. Ansible upgrades control-plane hosts and in-cluster
components.

### Public ingress

Admin-designated nodes with public IPs run the ingress. Members publish
services under a wildcard cluster domain with automatic TLS. Only an admin
attaches a custom domain.

## Security invariants

- The only internet-facing ports are 80/443 on ingress nodes. Everything
  else, including the SSH gateway and dev logins, is reachable only over the
  tailnet.
- Member devices reach everything on the tailnet. Nodes and pods cannot open
  connections to member devices.
- By default a worker listens for no SSH at all. A control-plane node
  accepts only the restricted SSH that carries the CLI, plus admin logins.
- Otherwise a box accepts SSH logins only while it holds a lease, and only
  for the leased accounts. An expired lease leaves no account or data on the
  box.
- No member has root on a box: member leases are non-root, and member pods
  get no host privileges.
- etcd and Kubernetes secrets exist only on control-plane nodes. The storage
  pool's keys exist on every node.
- Quotas and queue admission bound every member's Kubernetes compute. Admins
  set the quotas.

## Accepted trade-offs

- **Mutable node OS:** Hardening and patching a stock distribution is our
  job. An immutable OS is rejected because reimaging from cloud-init is
  brittle across providers.
- **Tailscale dependency:** A third party coordinates overlay keys, gates
  all member access, and charges per member and per device. Self-hosting a
  coordinator is rejected as more to operate.
- **Member devices on the overlay:** A compromised laptop reaches every
  node's network services and usually holds its member's SSH key. Direct
  `ssh` and `scp` are worth this.
- **No standing admin access to workers:** A worker whose agent is down
  cannot grant a lease, so some failures cost a console session, a reinstall
  with storage re-replication, or a trip to a home box. Nothing listening by
  default is worth this.
- **Shared machines, no sandboxing:** Leases and member containers run on
  the machines that hold the pool and, by default, etcd. Lease processes sit
  outside scheduling and quotas. A local privilege escalation or container
  escape compromises the node; on a control-plane node, that means the
  cluster. This matches the trust model.
- **Auto-admitted nodes:** A compromised member account can add a hostile
  worker. Every node holds the pool's keys, so that worker can read and
  damage pooled data, and a falsely declared site weakens replica spread.
- **Uncapped storage:** A runaway job can fill the pool for everyone.
  Metering shows who; people settle it.
- **Replication cost:** The pool stores three copies and offers no erasure
  coding, and below three sites some replicas share a site. Ceph and Longhorn
  are rejected because they require low-latency links.
- **Filesystem latency:** Each metadata operation costs a round trip to the
  control plane, so build trees and databases belong on local scratch.
- **Storage maturity:** Garage targets tens of terabytes per cluster, and
  the JuiceFS-on-Garage pairing has little field history. This is the
  highest-risk choice in the stack.
