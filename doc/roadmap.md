# Roadmap

Planned Phase 2+ components that extend the core platform architecture in
[`DESIGN.md`](../DESIGN.md).

## Pooled storage and shared filesystem

- **Garage:** Deploy [Garage](https://garagehq.deuxfleurs.fr/) across cluster
  nodes over dedicated data disks (reserving a slice for node-local scratch)
  with 3-way site-aware replication where all home nodes share one logical
  site. Reconcile Garage pool layout membership in `groupcloudd` on node join,
  retirement, and vanish.
- **JuiceFS:** Layer [JuiceFS](https://juicefs.com/) over a Garage bucket with
  client-side encryption and a replicated metadata database on control-plane
  nodes. Snapshot JuiceFS metadata and etcd periodically into the Garage pool.
  Mount the global filesystem into member pods and SSH dev leases so files
  outlive ephemeral leases.

## Queueing and fair lending

- **Kueue:** Deploy [Kueue](https://kueue.sigs.k8s.io/) to admit batch jobs
  and long-running services across per-owner capacity pools keyed by
  `groupcloud.io/owner`. Prioritize an owner's workloads on their own hardware
  with preemption while lending idle capacity to the group.

## Public ingress

- **Traefik with ACME:** Expose ports 80 and 443 on admin-designated ingress
  nodes with public IPs using bundled Traefik and automatic ACME TLS
  certificates. Allow members to publish services under a wildcard cluster
  domain and restrict custom domains to admins.

## Metering and usage reporting

- **Prometheus:** Deploy [Prometheus](https://prometheus.io/) to record
  per-member compute, GPU, and uncapped storage usage alongside node
  contribution metrics, surfaced through `groupcloud` status reporting.

## GPU scheduling

- **NVIDIA GPU Operator:** Integrate the
  [NVIDIA GPU Operator](https://docs.nvidia.com/datacenter/cloud-native/gpu-operator/latest/)
  to manage host drivers and container runtimes and expose contributor GPUs to
  pods on both datacenter and home nodes.
