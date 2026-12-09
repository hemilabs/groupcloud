use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

use groupcloud_types::{
    NodeRole, WgClientConfigResponse, WgInterfaceConfig, WgPeerConfig, DEFAULT_WG_PORT,
};

use crate::ipam::Subnet16;
use crate::WgError;

/// Default `WireGuard` `PersistentKeepalive` interval (seconds) for NAT traversal and CP links.
pub const DEFAULT_KEEPALIVE_SECS: u16 = 25;

/// Cluster node participating in the `wg0` `WireGuard` mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshNode {
    pub node_name: String,
    pub role: NodeRole,
    pub wg_ip: String,
    pub wg_public_key: String,
    pub wg_endpoint: Option<String>,
    pub behind_nat: bool,
}

/// Unredeemed, non-expired node join peer pre-registered on control planes so fresh nodes
/// can establish `wg0` and call `/enroll` over `WireGuard` with zero public HTTP enroll port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWgPeer {
    pub wg_ip: String,
    pub wg_public_key: String,
}

/// Active optional member OS-level `WireGuard` peer (`10.201.0.0/16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberWgPeer {
    pub member: String,
    pub device_name: String,
    pub wg_ip: String,
    pub wg_public_key: String,
    pub direct: bool,
}

/// Complete cluster `WireGuard` topology snapshot used to derive per-node `wg0` configs.
#[derive(Debug, Clone)]
pub struct MeshTopology {
    pub node_subnet: Subnet16,
    pub member_subnet: Subnet16,
    pub listen_port: u16,
    pub nodes: Vec<MeshNode>,
    pub pending_peers: Vec<PendingWgPeer>,
    pub member_peers: Vec<MemberWgPeer>,
}

impl MeshTopology {
    pub fn new(node_subnet: Subnet16, member_subnet: Subnet16) -> Self {
        Self {
            node_subnet,
            member_subnet,
            listen_port: DEFAULT_WG_PORT,
            nodes: Vec::new(),
            pending_peers: Vec::new(),
            member_peers: Vec::new(),
        }
    }
}

fn host_cidr(ip: &str) -> String {
    if ip.contains('/') {
        ip.to_string()
    } else {
        format!("{ip}/32")
    }
}

/// Plans the desired `wg0` interface peer table for `target_node_name` under the hybrid mesh:
///
/// - **Control plane:** Peers with all other CPs, all public workers, all NAT workers (roaming),
///   all unredeemed pending `JoinToken` peers (roaming), and all active member WG peers (roaming).
/// - **Public worker (`!behind_nat`):** Peers directly with all CPs, all other public workers,
///   all NAT workers (roaming — NAT workers dial out with keepalive), and `direct` member WG peers.
///   Non-direct member traffic (`10.201.0.0/16`) is routed via the active CP relay peer.
/// - **NAT worker (`behind_nat`):** Peers directly with all CPs and all public workers
///   (`PersistentKeepalive=25`). Traffic to other NAT workers and `10.201.0.0/16` routes through
///   the active CP relay peer (`relay_cidrs`), which `groupcloud-agent` automatically fails over
///   across `cp_relay_pubkeys` if the primary CP handshake goes stale.
pub fn plan_node_interface(
    topology: &MeshTopology,
    target_node_name: &str,
) -> Result<WgInterfaceConfig, WgError> {
    let target = topology
        .nodes
        .iter()
        .find(|n| n.node_name == target_node_name)
        .ok_or_else(|| WgError::UnknownNode(target_node_name.to_string()))?;

    let mut sorted_nodes = topology.nodes.clone();
    sorted_nodes.sort_by(|a, b| a.node_name.cmp(&b.node_name));

    let cp_relay_pubkeys: Vec<String> = sorted_nodes
        .iter()
        .filter(|n| {
            n.role == NodeRole::ControlPlane
                && n.node_name != target.node_name
                && !n.wg_public_key.is_empty()
        })
        .map(|n| n.wg_public_key.clone())
        .collect();

    let mut peers: Vec<WgPeerConfig> = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    if !target.wg_public_key.is_empty() {
        seen_keys.insert(target.wg_public_key.clone());
    }
    let mut relay_cidrs: Vec<String> = Vec::new();

    match (target.role, target.behind_nat) {
        (NodeRole::ControlPlane, _) => {
            for node in &sorted_nodes {
                if node.node_name == target.node_name || node.wg_public_key.is_empty() {
                    continue;
                }
                if !seen_keys.insert(node.wg_public_key.clone()) {
                    continue;
                }
                let is_cp = node.role == NodeRole::ControlPlane;
                let endpoint = if node.behind_nat {
                    None
                } else {
                    node.wg_endpoint.clone()
                };
                let keepalive = if is_cp && endpoint.is_some() {
                    Some(DEFAULT_KEEPALIVE_SECS)
                } else {
                    None
                };
                peers.push(WgPeerConfig {
                    public_key: node.wg_public_key.clone(),
                    allowed_ips: vec![host_cidr(&node.wg_ip)],
                    endpoint,
                    persistent_keepalive_secs: keepalive,
                    is_control_plane: is_cp,
                    is_member_peer: false,
                });
            }

            // Pending JoinToken peers so fresh nodes can bring up wg0 and call `/enroll`.
            let mut pending = topology.pending_peers.clone();
            pending.sort_by(|a, b| a.wg_ip.cmp(&b.wg_ip));
            for p in pending {
                if p.wg_public_key.is_empty() || !seen_keys.insert(p.wg_public_key.clone()) {
                    continue;
                }
                peers.push(WgPeerConfig {
                    public_key: p.wg_public_key,
                    allowed_ips: vec![host_cidr(&p.wg_ip)],
                    endpoint: None,
                    persistent_keepalive_secs: None,
                    is_control_plane: false,
                    is_member_peer: false,
                });
            }

            // All active optional member WG peers terminate on every CP.
            let mut members = topology.member_peers.clone();
            members.sort_by(|a, b| a.wg_ip.cmp(&b.wg_ip));
            for m in members {
                if m.wg_public_key.is_empty() || !seen_keys.insert(m.wg_public_key.clone()) {
                    continue;
                }
                peers.push(WgPeerConfig {
                    public_key: m.wg_public_key,
                    allowed_ips: vec![host_cidr(&m.wg_ip)],
                    endpoint: None,
                    persistent_keepalive_secs: None,
                    is_control_plane: false,
                    is_member_peer: true,
                });
            }
        }
        (NodeRole::Worker, false) => {
            // Public worker: direct peer to CPs, other public workers, and NAT workers (roaming).
            for node in &sorted_nodes {
                if node.node_name == target.node_name || node.wg_public_key.is_empty() {
                    continue;
                }
                if !seen_keys.insert(node.wg_public_key.clone()) {
                    continue;
                }
                let is_cp = node.role == NodeRole::ControlPlane;
                let endpoint = if node.behind_nat {
                    None
                } else {
                    node.wg_endpoint.clone()
                };
                let keepalive = if is_cp && endpoint.is_some() {
                    Some(DEFAULT_KEEPALIVE_SECS)
                } else {
                    None
                };
                peers.push(WgPeerConfig {
                    public_key: node.wg_public_key.clone(),
                    allowed_ips: vec![host_cidr(&node.wg_ip)],
                    endpoint,
                    persistent_keepalive_secs: keepalive,
                    is_control_plane: is_cp,
                    is_member_peer: false,
                });
            }

            // Direct optional member WG peers (enrolled with `--direct`) peer straight with public workers.
            let mut members = topology.member_peers.clone();
            members.sort_by(|a, b| a.wg_ip.cmp(&b.wg_ip));
            for m in members {
                if !m.direct
                    || m.wg_public_key.is_empty()
                    || !seen_keys.insert(m.wg_public_key.clone())
                {
                    continue;
                }
                peers.push(WgPeerConfig {
                    public_key: m.wg_public_key,
                    allowed_ips: vec![host_cidr(&m.wg_ip)],
                    endpoint: None,
                    persistent_keepalive_secs: None,
                    is_control_plane: false,
                    is_member_peer: true,
                });
            }

            // Non-direct member WG subnet routes via the active CP relay peer.
            if !cp_relay_pubkeys.is_empty() {
                relay_cidrs.push(topology.member_subnet.cidr());
            }
        }
        (NodeRole::Worker, true) => {
            // NAT/home worker: dials out directly to all CPs and all public workers with keepalive.
            for node in &sorted_nodes {
                if node.node_name == target.node_name || node.wg_public_key.is_empty() {
                    continue;
                }
                let is_cp = node.role == NodeRole::ControlPlane;
                if node.behind_nat && !is_cp {
                    // NAT-to-NAT traffic relays through the active CP.
                    relay_cidrs.push(host_cidr(&node.wg_ip));
                    continue;
                }
                if !seen_keys.insert(node.wg_public_key.clone()) {
                    continue;
                }
                peers.push(WgPeerConfig {
                    public_key: node.wg_public_key.clone(),
                    allowed_ips: vec![host_cidr(&node.wg_ip)],
                    endpoint: node.wg_endpoint.clone(),
                    persistent_keepalive_secs: Some(DEFAULT_KEEPALIVE_SECS),
                    is_control_plane: is_cp,
                    is_member_peer: false,
                });
            }

            // Member WG subnet also routes via the active CP relay peer.
            if !cp_relay_pubkeys.is_empty() {
                relay_cidrs.push(topology.member_subnet.cidr());
            }
        }
    }

    let base = WgInterfaceConfig {
        wg_ip: target.wg_ip.clone(),
        listen_port: topology.listen_port,
        peers,
        relay_cidrs,
        cp_relay_pubkeys,
    };
    let primary_cp = base.cp_relay_pubkeys.first().map(String::as_str);
    Ok(apply_relay_failover(&base, primary_cp))
}

/// Assigns `cfg.relay_cidrs` onto the chosen healthy CP peer (defaulting to the first CP in
/// `cp_relay_pubkeys` if `preferred_cp_pubkey` is absent or not present), ensuring no two peers
/// ever carry overlapping `relay_cidrs`.
pub fn apply_relay_failover(
    cfg: &WgInterfaceConfig,
    preferred_cp_pubkey: Option<&str>,
) -> WgInterfaceConfig {
    let mut out = cfg.clone();
    if out.relay_cidrs.is_empty() {
        return out;
    }

    let relay_set: HashSet<&str> = out.relay_cidrs.iter().map(String::as_str).collect();
    // Strip any previously attached relay CIDRs from all peers first.
    for peer in &mut out.peers {
        peer.allowed_ips
            .retain(|cidr| !relay_set.contains(cidr.as_str()));
    }

    let chosen_key = preferred_cp_pubkey
        .filter(|k| out.peers.iter().any(|p| p.public_key == *k))
        .or_else(|| {
            out.cp_relay_pubkeys
                .iter()
                .find(|k| out.peers.iter().any(|p| &p.public_key == *k))
                .map(String::as_str)
        });

    if let Some(key) = chosen_key {
        if let Some(peer) = out.peers.iter_mut().find(|p| p.public_key == key) {
            for cidr in &out.relay_cidrs {
                if !peer.allowed_ips.contains(cidr) {
                    peer.allowed_ips.push(cidr.clone());
                }
            }
        }
    }
    out
}

/// Builds the peer list for a member's optional OS-level `WireGuard` client config (`wg.conf`).
///
/// - Default (`direct = false`): peers with CPs (primary CP gets `node_subnet` e.g. `10.200.0.0/16`,
///   additional CPs get their `/32` so failover configs are ready without overlapping `AllowedIPs`).
/// - With `direct = true`: ALSO peers directly with every public worker (`<worker_wg_ip>/32`) so
///   `WireGuard` LPM sends datacenter worker traffic straight P2P without hairpinning through a CP.
pub fn build_member_wg_client_config(
    topology: &MeshTopology,
    member: &str,
    device_name: &str,
    member_wg_ip: &str,
    direct: bool,
) -> Result<WgClientConfigResponse, WgError> {
    let mut sorted_nodes = topology.nodes.clone();
    sorted_nodes.sort_by(|a, b| a.node_name.cmp(&b.node_name));

    let cps: Vec<&MeshNode> = sorted_nodes
        .iter()
        .filter(|n| {
            n.role == NodeRole::ControlPlane
                && !n.wg_public_key.is_empty()
                && n.wg_endpoint.is_some()
        })
        .collect();
    if cps.is_empty() {
        return Err(WgError::InvariantViolation(
            "no control-plane WireGuard endpoints available".to_string(),
        ));
    }

    let mut peers = Vec::new();
    for (idx, cp) in cps.iter().enumerate() {
        let allowed_ips = if idx == 0 {
            vec![topology.node_subnet.cidr()]
        } else {
            vec![host_cidr(&cp.wg_ip)]
        };
        peers.push(WgPeerConfig {
            public_key: cp.wg_public_key.clone(),
            allowed_ips,
            endpoint: cp.wg_endpoint.clone(),
            persistent_keepalive_secs: Some(DEFAULT_KEEPALIVE_SECS),
            is_control_plane: true,
            is_member_peer: false,
        });
    }

    if direct {
        for worker in sorted_nodes.iter().filter(|n| {
            n.role == NodeRole::Worker
                && !n.behind_nat
                && !n.wg_public_key.is_empty()
                && n.wg_endpoint.is_some()
        }) {
            peers.push(WgPeerConfig {
                public_key: worker.wg_public_key.clone(),
                allowed_ips: vec![host_cidr(&worker.wg_ip)],
                endpoint: worker.wg_endpoint.clone(),
                persistent_keepalive_secs: Some(DEFAULT_KEEPALIVE_SECS),
                is_control_plane: false,
                is_member_peer: false,
            });
        }
    }

    Ok(WgClientConfigResponse {
        member: member.to_string(),
        device_name: device_name.to_string(),
        wg_ip: member_wg_ip.to_string(),
        node_subnet: topology.node_subnet.cidr(),
        direct,
        peers,
    })
}

/// Renders a `wg syncconf`-compatible configuration (strictly `[Interface]` + `[Peer]` keys
/// accepted by `wg setconf`/`wg syncconf`, omitting `wg-quick`-only keys like `Address`).
pub fn render_wg_syncconf(private_key: &str, cfg: &WgInterfaceConfig) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "[Interface]");
    let _ = writeln!(out, "PrivateKey = {}", private_key.trim());
    if cfg.listen_port > 0 {
        let _ = writeln!(out, "ListenPort = {}", cfg.listen_port);
    }

    for peer in &cfg.peers {
        if peer.public_key.is_empty() || peer.allowed_ips.is_empty() {
            continue;
        }
        out.push('\n');
        let _ = writeln!(out, "[Peer]");
        let _ = writeln!(out, "PublicKey = {}", peer.public_key);
        let _ = writeln!(out, "AllowedIPs = {}", peer.allowed_ips.join(", "));
        if let Some(ref ep) = peer.endpoint {
            if !ep.is_empty() {
                let _ = writeln!(out, "Endpoint = {ep}");
            }
        }
        if let Some(ka) = peer.persistent_keepalive_secs {
            if ka > 0 {
                let _ = writeln!(out, "PersistentKeepalive = {ka}");
            }
        }
    }
    out
}

/// Renders a ready-to-import `wg-quick` / `WireGuard` desktop app `.conf` for an optional member device.
pub fn render_member_wg_quick_conf(private_key: &str, resp: &WgClientConfigResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# groupcloud optional member WireGuard config ({}/{})",
        resp.member, resp.device_name
    );
    let _ = writeln!(
        out,
        "# Split-tunnel only: routes cluster node subnet without affecting internet or other VPNs."
    );
    let _ = writeln!(out, "[Interface]");
    let _ = writeln!(out, "PrivateKey = {}", private_key.trim());
    let _ = writeln!(out, "Address = {}/32", resp.wg_ip);
    let _ = writeln!(out, "MTU = 1380");

    for peer in &resp.peers {
        if peer.public_key.is_empty() || peer.allowed_ips.is_empty() {
            continue;
        }
        out.push('\n');
        let _ = writeln!(out, "[Peer]");
        let _ = writeln!(out, "PublicKey = {}", peer.public_key);
        let _ = writeln!(out, "AllowedIPs = {}", peer.allowed_ips.join(", "));
        if let Some(ref ep) = peer.endpoint {
            let _ = writeln!(out, "Endpoint = {ep}");
        }
        if let Some(ka) = peer.persistent_keepalive_secs {
            let _ = writeln!(out, "PersistentKeepalive = {ka}");
        }
    }
    out
}

/// Verifies core `WireGuard` mesh security & routing invariants across the entire cluster topology.
pub fn verify_mesh_invariants(topology: &MeshTopology) -> Result<(), WgError> {
    if topology.node_subnet == topology.member_subnet {
        return Err(WgError::InvariantViolation(
            "node_subnet and member_subnet must be disjoint for unidirectional firewall enforcement"
                .to_string(),
        ));
    }

    for node in &topology.nodes {
        let ip: Ipv4Addr = node.wg_ip.parse().map_err(|_| {
            WgError::InvariantViolation(format!(
                "node '{}' has invalid IPv4 '{}'",
                node.node_name, node.wg_ip
            ))
        })?;
        if !topology.node_subnet.contains(ip) {
            return Err(WgError::InvariantViolation(format!(
                "node '{}' IP '{}' is outside node subnet {}",
                node.node_name,
                node.wg_ip,
                topology.node_subnet.cidr()
            )));
        }
    }

    for member in &topology.member_peers {
        let ip: Ipv4Addr = member.wg_ip.parse().map_err(|_| {
            WgError::InvariantViolation(format!(
                "member peer '{}/{}' has invalid IPv4 '{}'",
                member.member, member.device_name, member.wg_ip
            ))
        })?;
        if !topology.member_subnet.contains(ip) {
            return Err(WgError::InvariantViolation(format!(
                "member peer '{}/{}' IP '{}' is outside member subnet {}",
                member.member,
                member.device_name,
                member.wg_ip,
                topology.member_subnet.cidr()
            )));
        }
    }

    // Verify per-node planned configs have no duplicate pubkeys and no exact AllowedIPs collisions.
    for node in &topology.nodes {
        let cfg = plan_node_interface(topology, &node.node_name)?;
        let mut keys = BTreeSet::new();
        let mut exact_cidrs = BTreeSet::new();
        for peer in &cfg.peers {
            if !keys.insert(peer.public_key.clone()) {
                return Err(WgError::InvariantViolation(format!(
                    "node '{}' has duplicate peer public key '{}'",
                    node.node_name, peer.public_key
                )));
            }
            for cidr in &peer.allowed_ips {
                if !exact_cidrs.insert(cidr.clone()) {
                    return Err(WgError::InvariantViolation(format!(
                        "node '{}' has overlapping exact AllowedIPs '{cidr}' across multiple peers",
                        node.node_name
                    )));
                }
            }
        }
    }
    Ok(())
}
