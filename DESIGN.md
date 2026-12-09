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
  components, zero third-party SaaS VPN dependency, and as little custom code
  as possible. Members need only `gcl` and standard OpenSSH (`ssh`) on their
  laptops.

## Architecture

```text
  laptop (gcl + ssh; optional OS WireGuard)
 +------------------------------------------+
 | gcl, kubectl, ssh dev.gc, scp            |
 +------------------------------------------+
      |  public key-only SSH (port 22)     \  optional member WG
      |  (CLI, invites, kubectl tunnel,     \  (10.201.0.0/16 -> 10.200.0.0/16)
      v   and leased datacenter SSH)         v
 +------------------------------------------------+
 | control plane (promoted datacenter nodes)      |
 | groupcloudd: SSH gateway + reconcilers         |
 | k3s servers (etcd), WireGuard relay/mesh       |
 +------------------------------------------------+
                        |
 === native Linux kernel WireGuard mesh (wg0, 10.200.0.0/16) ===
           |                     |                     |
    +-------------+       +-------------+       +-------------+
    | worker      |       | worker      |       | worker      |
    | datacenter  |       | public IP   |       | home, NAT   |
    | k3s agent   |       | + ingress   |       | + GPU       |
    | public SSH  |       | public SSH  |       | wg0 SSH     |
    | (leased)    |       | (leased)    |       | (leased)    |
    +-------------+       +-------------+       +-------------+
                                 ^
              internet, 80/443 --+
```

## Technology stack

| Concern | Choice | Why |
|---|---|---|
| Node OS | Stock Debian or Ubuntu LTS vendor image, configured by cloud-init | Identical flow at every provider; no reimaging |
| Kubernetes | k3s | Agents dial out over `wg0`, so NAT nodes need no inbound port; expiring join tokens |
| Cluster overlay | Native Linux kernel WireGuard (`wg0`) | Zero external SaaS/coordinator; hybrid mesh (direct public P2P, CP kernel IP forwarding for NAT↔NAT with automatic CP failover) |
| Member access | Public key-only OpenSSH + optional OS-level WireGuard (`gcl wg`) | Zero client VPN required for CLI, `kubectl`, or datacenter dev leases; optional WireGuard for home/NAT boxes or direct cluster service access |
| Pod network | flannel over `wg0` | k3s default; encryption comes from kernel WireGuard |
| Durable pool, S3 | Garage (Phase 2+) | Built for WAN links and node churn; zone-aware replication |
| Shared filesystem | JuiceFS on a Garage bucket (Phase 2+) | POSIX and shared volumes over the pool |
| Scratch storage | Node-local volumes | Fast I/O without WAN round trips |
| Queueing, quotas | Kueue (Phase 2+) | Models owner priority and lending of idle capacity |
| Ingress | Traefik with ACME certificates (Phase 2+) | Bundled with k3s |
| GPU | NVIDIA GPU Operator (Phase 2+) | Standard way to expose GPUs to pods |
| Metering | Prometheus (Phase 2+) | Usage and contribution reporting |
| Custom code | Rust | CLI (`gcl`), daemons (`groupcloudd`, `groupcloud-agent`), shared types & WG planner (`groupcloud-types`, `groupcloud-wg`) |
| Cluster config | `gcl clu` over SSH + optional Ansible | Zero-Ansible laptop bootstrap; optional Ansible for multi-CP HA/ops |

## Components we build

- **`gcl` CLI:** The single zero-dependency Rust binary for members and admins
  (local deps: `gcl` and OpenSSH `ssh` — no VPN required). Bootstraps
  clusters (`gcl clu init` / `gcl clu finish`), redeems single-use `gc1_...`
  SSH invites (`gcl join`), manages `~/.config/groupcloud/ssh_config` +
  `known_hosts` (`ssh dev.gc`), mints worker/CP bundles (`gcl node init`),
  enrolls optional OS-level WireGuard configs (`gcl wg enroll`), opens a local
  Kubernetes API tunnel (`gcl proxy`) so `kubectl` and Helm work unchanged,
  and self-updates with SHA-256 verification (`gcl self-update`).
- **`groupcloudd`:** The in-cluster control-plane daemon. Hosts the restricted
  OpenSSH gateway (`AuthorizedKeysCommand` + `ForceCommand`), mints single-use
  member invites and pre-allocated WireGuard node join bundles, serves the
  internal node enrollment/sync API exclusively over `wg0`, reconciles members,
  devices, optional member WG peers, hybrid WG mesh peer configs, leases, and
  90-day stale device/WG-peer reaping.
- **`groupcloud-agent`:** Per-node daemon reconciling kernel `wg0` peers
  (including sticky CP relay failover when a relay handshake stalls >210s),
  time-bounded SSH leases, dynamic `nftables` `lease_ssh` rules and `sshd`
  lifecycle, offline lease expiry watchdog, standing `gc-admin` keys on control
  planes, and SHA-256-verified self/k3s upgrades.
- **`groupcloud-wg`:** Pure-Rust IPAM (`10.200.0.0/16` cluster nodes,
  `10.201.0.0/16` optional member WG peers), hybrid mesh planner, and
  `wg-quick` config renderer.
- **Cloud-init scripts:** Secret-free Stage-1 control-plane prep script
  (`gcl clu init`) and single-use WireGuard worker/CP join script
  (`gcl node init`) that turn fresh vendor installs into cluster nodes.
- **Optional Ansible playbooks:** Multi-node HA control-plane operations,
  upgrades, `kured` maintenance, and etcd snapshot restores.

## Key flows

### Cluster creation

An admin runs `gcl clu init` to generate a secret-free Stage-1 cloud-init
zipfile, pastes `cloud-init.sh` + their SSH public key into the server
provider's fresh OS install (Ubuntu LTS or Debian), and finishes bootstrap over
SSH with `gcl clu finish ubuntu@<host>` (no Ansible or VPN required on the
laptop). `gcl clu finish` configures kernel `wg0` (`10.200.0.1/16`), starts
`k3s` server and `groupcloudd`, verifies live SSH gateway reachability from
the laptop *before* locking down `sshd` and `nftables`, and writes local CLI
config and kubeconfig automatically.

The control plane is one or three `k3s` servers with embedded etcd on promoted
datacenter nodes. Additional control-plane nodes join the WireGuard mesh and
HA etcd quorum either via `gcl node init --role cp` or the Ansible HA
playbooks. Control-plane nodes sit in one low-latency datacenter region, never
at a home site, because etcd needs a stable quorum and holds every cluster
secret. They are full schedulable nodes by default; an admin can dedicate them
to the control plane as the cluster grows.

### Cluster WireGuard mesh topology

Cluster nodes form a **hybrid mesh** on `10.200.0.0/16` (`10.200.0.1..254` for
control planes, `10.200.1.1..254.254` for workers) over UDP port `51820`:

- **Public-IP nodes** (control planes and datacenter workers) peer directly
  with each other P2P.
- **Home/NAT nodes** peer directly with all control planes and all public
  datacenter workers using `PersistentKeepalive = 25` (zero inbound ports
  needed at home).
- **NAT↔NAT traffic** relays through an active control plane via kernel IP
  forwarding (`net.ipv4.ip_forward = 1`). `groupcloud-agent` monitors the
  active relay CP's WireGuard handshake age and shifts relay `AllowedIPs`
  automatically (with sticky selection) to the next healthy CP if a handshake
  stalls (>210s, above WireGuard's 180s `REJECT_AFTER_TIME`).

### Node join and leave

A member requests a join bundle via `gcl node init` and declares the node's
site (`--site home` for NAT-bound home boxes, or a datacenter site).
`groupcloudd` pre-allocates the node's `10.200.x.y` IP and WireGuard keypair,
stores only the pending public key and IP on the short-lived `JoinToken` CRD,
and embeds the private key and CP peer stanzas in the single-use
`cloud-init.sh`.

The script hardens the host, removes vendor and contributor credentials, stops
and disables `sshd` on workers, loads the `nftables` drop-all firewall, brings
up `wg0`, and redeems the `JoinToken` at `http://<cp-wg-ip>:8443/enroll` over
WireGuard (zero public HTTP enrollment endpoint). It verifies the SHA-256 of
`groupcloud-agent`, starts `groupcloud-agent`, and joins `k3s-agent` (or HA
`k3s server` for `--role cp`) over `wg0`. The node is admitted automatically
and labeled with its owner and site.

An owner or admin retires a node (`gcl node retire`), which releases its
leases, cordons and drains workloads, deletes the Kubernetes `Node`, and
removes its WireGuard peer from the mesh. A vanished node is removed
automatically after a grace period (`GROUPCLOUD_VANISH_GRACE_SECS`, default
24 hours).

### Member access, 1-string invites, and optional WireGuard

No VPN or third-party account is required to join or use a cluster.

- **1-string onboarding:** An admin runs `gcl member invite <username>` and
  sends the resulting single-use `gc1_...` CBOR invite string over chat. The
  string embeds an ephemeral Ed25519 enrollment key, CP gateway endpoint(s),
  and pinned CP SSH host public keys. The member runs `gcl join <gc1_...>`,
  which authenticates to the CP SSH gateway using the ephemeral key, verifies
  the pinned CP host key, generates a local device Ed25519 key, registers the
  device, consumes the invite atomically, and writes `~/.config/groupcloud/`
  (`config.json`, `kubeconfig`, `ssh_config`, `known_hosts`, plus an idempotent
  `Include` in `~/.ssh/config` unless `--no-ssh-config` is passed). Admins can
  also register existing keys directly via `gcl member add` + `gcl init`.
- **Kubernetes API access:** `gcl proxy` tunnels the Kubernetes API through
  the CP OpenSSH gateway (`AuthorizedKeysCommand` + `ForceCommand` + `restrict`)
  using yamux multiplexing and Kubernetes user impersonation. The Kubernetes
  API server is never exposed to the public internet. Members run ordinary
  containers freely under Pod Security `baseline` and per-member
  `ResourceQuota`; only admins run privileged or host-scoped pods.
- **Optional OS-level WireGuard (`gcl wg`):** Members who want direct access to
  home/NAT boxes or cluster network services can optionally run
  `gcl wg enroll` to allocate an IP in the disjoint `10.201.0.0/16` subnet and
  output a standard `wg-quick` config. By default traffic routes via the
  control planes (`AllowedIPs = 10.200.0.0/16`); `--direct` also adds direct
  peers to public datacenter workers (which register only `direct: true` member
  peers to avoid WireGuard cryptokey reverse-path drops). `nftables` on every
  cluster node drops traffic initiated toward `10.201.0.0/16`, preserving the
  unidirectional invariant (members → cluster only).
- **Stale credential reaping and instant revocation:** `groupcloudd` records
  `last_seen` on every SSH device and member WG peer and automatically reaps
  entries unseen for `GROUPCLOUD_STALE_DEVICE_DAYS` (default 90 days), never
  reaping the last active admin SSH key. `gcl member remove <user>` immediately
  kills live proxy sessions, removes SSH keys and WG peers, releases leases,
  deletes pods, and retires the member's nodes.

### Dev logins

A developer checks out a login the way a reader checks out a library book:
`gcl lease create --days 3` (defaulting to public-IP datacenter workers for
`Any`/`Region` requests, or targeting `--own`, `--site`, or `--node`). The
cluster creates a non-root Linux account with a consistent numeric UID across
every box and updates the member's managed `~/.config/groupcloud/ssh_config`
and `known_hosts` (using `HostKeyAlias <node>.gc` so moving `dev.gc` between
boxes never triggers a host-key mismatch warning).

- **Public-IP datacenter workers:** Listen on no SSH port by default. Only
  while active leases exist does `groupcloud-agent` populate the dedicated
  `nftables` `lease_ssh` chain (rate-limited TCP/22) and start key-only `sshd`
  with `AllowUsers` restricted strictly to currently leased accounts. Members
  run plain `ssh dev.gc` / `scp` directly from their laptop without any VPN.
- **Home/NAT workers:** Never open public TCP/22; `sshd` binds strictly to
  `<wg0-ip>:22` only while leased, reached via optional member WireGuard
  (`gcl wg enroll`).
- **Expiration and offline teardown:** `groupcloud-agent` caches lease
  deadlines locally. When a lease expires or is released — even if the box is
  completely disconnected from the control plane — the agent kills all
  processes owned by the leased UID, removes SSH keys, sudoers rules, the Linux
  account, `/home/<user>`, and temp files, flushes `lease_ssh`, and stops
  `sshd` once the last lease ends.

### Admin host access

Admins are members flagged `admin: true`, identified by their enrolled SSH
keys; a cluster has one to three. Workers have no standing admin SSH: an admin
checks out a short-lived privileged (`--admin`) lease through the same lease
mechanism. Control-plane nodes keep standing `gc-admin` recovery SSH backed by
a static synced keys file (`/etc/ssh/groupcloud_admin_keys`), so admins can
recover a control-plane node even when `k3s`, etcd, or `groupcloudd` is down.
A worker too broken to apply a lease is recovered through its provider console
or reinstalled.

### Upgrades

Routine upgrades need no logins. Hosts apply OS security updates automatically
via `unattended-upgrades` (with optional `kured` rolling reboots). `k3s` and
`groupcloud-agent` roll out via `gcl upgrade` with SHA-256 verification.
Members update `gcl` with `gcl self-update` (SHA-256-verified atomic binary
replacement from GitHub Releases). Ansible playbooks handle multi-CP HA
upgrades and etcd restores.

### Public ingress (Phase 2+)

Admin-designated nodes with public IPs run ingress (ports 80/443). Members
publish services under a wildcard cluster domain with automatic TLS; only
admins attach custom domains.

## Security invariants

- Only ports 80/443 on designated ingress nodes, UDP `51820` (WireGuard),
  rate-limited key-only TCP `22` on control-plane nodes, and temporary
  rate-limited key-only TCP `22` on leased public datacenter workers face the
  public internet. The Kubernetes API (`6443`), internal node API (`8443`),
  and etcd (`2379`/`2380`) are never exposed publicly and are reachable only
  over the cluster `wg0` mesh (with `10.201.0.0/16` member WG peers blocked
  from `6443`, `8443`, `2379`/`2380`, `10250`, `8472/udp`, and any non-cluster
  forwarded destinations).
- Optional member WireGuard peers (`10.201.0.0/16`) may initiate connections
  only to cluster nodes (`10.200.0.0/16`); `nftables` drops non-cluster
  forwarded traffic from `10.201.0.0/16` and drops traffic initiated by
  cluster nodes or pods toward `10.201.0.0/16` (unidirectional isolation).
- By default a worker listens on no SSH port at all (`sshd` stopped and
  `nftables` `lease_ssh` chain empty). Public-IP workers accept rate-limited
  key-only SSH only while active leases exist and only for leased accounts;
  home/NAT workers bind `sshd` strictly to `<wg0-ip>:22` while leased.
- Control-plane nodes accept only the restricted `groupcloud` OpenSSH gateway
  (`AuthorizedKeysCommand` + `ForceCommand` + `restrict`, key-only) plus
  standing `gc-admin` recovery SSH backed by a static synced keys file (and
  any active leases).
- Expired leases leave no running processes, sudoers rules, SSH keys,
  accounts, or local user files on the box, and return a worker to its
  SSH-closed state, even if disconnected from the control plane.
- No member has root on a box: member leases are non-root, and member pods
  run under Pod Security `baseline` (no `privileged`, `hostNetwork`,
  `hostPID`, `hostIPC`, or `hostPath`) with per-member `ResourceQuota`. Only
  admins run privileged pods or `--admin` leases.
- Single-use invites (`gc1_...`) pin CP SSH host public keys and expire/consume
  atomically. Stale SSH devices and member WG peers are reaped after 90 days
  unseen, while guarding against ever removing the last active admin key.
- Member revocation terminates proxy sessions, SSH access, WG peers, leases,
  and workloads immediately.

## Accepted trade-offs

- **Mutable node OS:** Hardening and patching a stock distribution is our
  job. An immutable OS is rejected because reimaging from cloud-init is
  brittle across providers.
- **Public key-only OpenSSH on CPs and leased datacenter workers:** Exposing
  rate-limited, key-only OpenSSH on port 22 eliminates all third-party VPN
  dependencies and client daemons while relying on OpenSSH's battle-tested
  pre-auth hardening (`PasswordAuthentication no`, `MaxAuthTries 3`,
  `AllowUsers`, `nftables` rate limiting). Workers still listen on zero SSH
  ports whenever unleased.
- **Home/NAT dev leases require optional member WireGuard (MVP):** Default
  dev leases target public datacenter workers directly; SSHing to a NAT-bound
  home box uses optional `gcl wg enroll` (CP-proxied `dial` for VPN-less home
  SSH is a Phase 2+ enhancement).
- **NAT↔NAT WireGuard relay via control planes:** Public nodes talk directly
  P2P and home nodes talk directly to public nodes; only NAT↔NAT node traffic
  transits a control plane via kernel IP forwarding (with automatic CP
  failover).
- **No standing admin access to workers:** A worker whose agent is down
  cannot grant a lease, so some failures cost a console session, a reinstall,
  or a trip to a home box. Nothing listening by default is worth this.
- **Shared machines, no sandboxing:** Leases and member containers run on
  the machines that hold cluster workloads and, by default, etcd. Lease
  processes sit outside Kubernetes scheduling and quotas. A local privilege
  escalation or container escape compromises the node; on a control-plane
  node, that means the cluster. This matches the trust model.
- **Auto-admitted nodes:** A compromised member account can add a hostile
  worker, and a falsely declared site weakens replica spread.
- **Uncapped storage (Phase 2+):** A runaway job can fill the pool for
  everyone. Metering shows who; people settle it.
