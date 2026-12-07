# groupcloud

groupcloud lets a mostly-trusted group — a company or a circle of friends —
pool their machines into one global Kubernetes cluster. Members contribute
rented dedicated servers, idle cloud instances, and home GPU boxes, and
everyone runs jobs, services, and dev logins on the combined capacity.

Idle hardware is common: a server rented for a year and used occasionally, a
GPU workstation busy only during work hours. groupcloud turns that capacity
into shared compute and storage without asking the owner to give it up: an
owner's workloads take priority on the owner's machines, and the group
borrows whatever is idle.

**Status:** design stage. No code exists yet; `DESIGN.md` describes the
architecture.

## How it works

1. An admin creates the cluster on a few stable datacenter machines.
2. A member requests a join snippet and pastes it into the cloud-init field
   of a fresh OS install at any provider. The machine hardens itself, joins
   the cluster over WireGuard, and adds its CPUs, GPUs, and disks to the
   pool.
3. Members join the cluster's Tailscale network and register an SSH public
   key with the admin. They submit work with the `groupcloud` CLI or plain
   `kubectl`, and check out dev logins they reach directly with `ssh` and
   `scp`.

## Goals

- One cluster spanning providers and home networks, including machines
  behind NAT.
- Joining a machine takes one paste into the vendor's standard cloud-init.
- Contributed storage forms a replicated global pool with a shared
  filesystem and an S3 endpoint.
- Batch jobs, long-running services, and public ingress.
- Dev logins checked out like library books: a developer leases a non-root
  login for a set number of days on any box, a box in a region, one of their
  own boxes, or a specific box, renews it as needed, and uses plain `ssh`
  and `scp` from a laptop.
- Per-member quotas and metering that contain a runaway job or a compromised
  account.

## Non-goals

- Isolation between hostile tenants. Members are assumed trustworthy.
- Credits, billing, or enforced contribution ratios.
- A web UI.
- Multiple federated clusters. Each group runs exactly one.

## Documentation

- [`DESIGN.md`](DESIGN.md): architecture, technology stack, and trade-offs.
