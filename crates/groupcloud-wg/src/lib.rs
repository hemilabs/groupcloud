//! Pure-Rust native `WireGuard` mesh planner, IPAM allocator, failover router, and config renderer.
//!
//! Implements groupcloud's 100% `WireGuard` cluster overlay:
//! - Public-IP nodes form a direct P2P mesh on UDP 51820.
//! - Home/NAT nodes peer directly with all control planes and public workers (`PersistentKeepalive=25`).
//! - NAT-to-NAT traffic relays via control-plane kernel IP forwarding with automatic CP failover.
//! - Optional member OS-level `WireGuard` peers receive addresses from a dedicated disjoint subnet
//!   (`10.201.0.0/16` vs `10.200.0.0/16`), enabling simple unidirectional `nftables` enforcement.

pub mod ipam;
pub mod mesh;

use thiserror::Error;

pub use ipam::{parse_ipv4_slash16, Subnet16};
pub use mesh::{
    apply_relay_failover, build_member_wg_client_config, plan_node_interface,
    render_member_wg_quick_conf, render_wg_syncconf, verify_mesh_invariants, MemberWgPeer,
    MeshNode, MeshTopology, PendingWgPeer, DEFAULT_KEEPALIVE_SECS,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WgError {
    #[error("invalid IPv4 /16 subnet '{0}'")]
    InvalidSubnet(String),
    #[error("WireGuard IPv4 subnet '{0}' is exhausted")]
    SubnetExhausted(String),
    #[error("unknown WireGuard mesh node '{0}'")]
    UnknownNode(String),
    #[error("WireGuard mesh invariant violation: {0}")]
    InvariantViolation(String),
}
