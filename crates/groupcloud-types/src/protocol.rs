use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crd::{LeasePhase, NodePhase, NodeRole, ResourceQuotaSpec};
use crate::invite::CpGatewayEndpoint;

/// Target selector when requesting a dev or admin lease.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum LeaseTarget {
    Any,
    Region(String),
    Site(String),
    Own,
    Node(String),
}

const fn default_worker_role() -> NodeRole {
    NodeRole::Worker
}

/// RPC requests sent by the `gcl` CLI over the OpenSSH gateway to `groupcloudd`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum GatewayRequest {
    Status,
    Doctor,
    Gateways,
    MemberAdd {
        username: String,
        ssh_public_keys: Vec<String>,
        admin: bool,
        tailnet_email: Option<String>,
        quota: Option<ResourceQuotaSpec>,
    },
    MemberInvite {
        username: String,
        #[serde(default)]
        admin: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_hours: Option<u32>,
    },
    InviteList,
    InviteRevoke {
        invite_id: String,
    },
    MemberRemove {
        username: String,
    },
    MemberList,
    DeviceList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        member: Option<String>,
        #[serde(default)]
        all: bool,
    },
    DeviceRevoke {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        member: Option<String>,
        device_name: String,
    },
    WgEnroll {
        device_name: String,
        wg_public_key: String,
        #[serde(default)]
        direct: bool,
    },
    WgList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        member: Option<String>,
        #[serde(default)]
        all: bool,
    },
    WgRevoke {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        member: Option<String>,
        device_name: String,
    },
    WgConfig {
        device_name: String,
        #[serde(default)]
        direct: bool,
    },
    NodeJoin {
        #[serde(default = "default_worker_role")]
        role: NodeRole,
        site: String,
        region: Option<String>,
        node_name_hint: Option<String>,
        ttl_hours: Option<u32>,
    },
    NodeList,
    NodeRetire {
        node_name: String,
    },
    LeaseCreate {
        target: LeaseTarget,
        days: u32,
        privileged: bool,
    },
    LeaseRenew {
        lease_name: String,
        days: u32,
    },
    LeaseRelease {
        lease_name: String,
    },
    LeaseList {
        all: bool,
    },
    ClusterUpgrade {
        target_agent_version: Option<String>,
        target_k3s_version: Option<String>,
        #[serde(default)]
        nodes: Vec<String>,
    },
}

/// Structured gateway error returned to the CLI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GatewayError {
    pub code: String,
    pub message: String,
}

/// RPC responses returned by `groupcloudd` to the `gcl` CLI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", content = "data", rename_all = "kebab-case")]
pub enum GatewayResponse {
    Status(ClusterStatus),
    Doctor(ClusterHealthReport),
    Gateways(Vec<CpGatewayEndpoint>),
    Member(MemberSummary),
    Members(Vec<MemberSummary>),
    Invite(MintedInvite),
    Invites(Vec<InviteSummary>),
    Devices(Vec<DeviceSummary>),
    WgPeer(WgPeerSummary),
    WgPeers(Vec<WgPeerSummary>),
    WgClientConfig(WgClientConfigResponse),
    JoinSnippet(NodeJoinSnippet),
    Nodes(Vec<NodeSummary>),
    Node(NodeSummary),
    Lease(LeaseSummary),
    Leases(Vec<LeaseSummary>),
    Ok { message: String },
    Error(GatewayError),
}

/// Request sent over `ssh groupcloud@<cp> enroll` by `gcl join <gc1_...>` using the ephemeral key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberEnrollRequest {
    pub device_name: String,
    pub ssh_public_key: String,
}

/// Response returned on successful single-use `MemberInvite` redemption.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberEnrollResponse {
    pub cluster_name: String,
    pub member: String,
    pub uid: u32,
    pub admin: bool,
    pub namespace: String,
    pub device_name: String,
    pub gateways: Vec<CpGatewayEndpoint>,
}

/// Severity of an individual cluster health diagnostic finding.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum HealthSeverity {
    Info,
    Warning,
    Critical,
}

/// Single diagnostic finding produced by `gcl doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthFinding {
    pub severity: HealthSeverity,
    pub component: String,
    pub message: String,
}

/// Aggregated cluster health digest returned by `gcl doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterHealthReport {
    pub healthy: bool,
    pub checked_at: DateTime<Utc>,
    pub findings: Vec<HealthFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterStatus {
    pub caller: String,
    pub is_admin: bool,
    pub cluster_name: String,
    pub daemon_version: String,
    pub member_count: usize,
    pub node_count: usize,
    pub active_lease_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<CpGatewayEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberSummary {
    pub username: String,
    pub uid: u32,
    pub admin: bool,
    pub namespace: String,
    pub key_count: usize,
    pub tailnet_email: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MintedInvite {
    pub invite_id: String,
    pub member: String,
    pub admin: bool,
    pub expires_at: DateTime<Utc>,
    pub invite_string: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InviteSummary {
    pub invite_id: String,
    pub member: String,
    pub admin: bool,
    pub issued_by: String,
    pub expires_at: DateTime<Utc>,
    pub consumed: bool,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_device: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceSummary {
    pub member: String,
    pub name: String,
    pub fingerprint: String,
    pub enrolled_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgPeerSummary {
    pub member: String,
    pub device_name: String,
    pub wg_ip: String,
    pub wg_public_key: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgClientConfigResponse {
    pub member: String,
    pub device_name: String,
    pub wg_ip: String,
    pub node_subnet: String,
    pub direct: bool,
    pub peers: Vec<WgPeerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeJoinSnippet {
    pub token_name: String,
    pub owner: String,
    #[serde(default = "default_worker_role")]
    pub role: NodeRole,
    pub site: String,
    #[serde(default)]
    pub wg_ip: String,
    pub expires_at: DateTime<Utc>,
    pub cloud_init_script: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeSummary {
    pub node_name: String,
    pub owner: String,
    pub site: String,
    pub region: Option<String>,
    pub role: NodeRole,
    pub tailnet_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    #[serde(default)]
    pub behind_nat: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_pubkey: Option<String>,
    pub phase: NodePhase,
    pub ready: bool,
    pub agent_version: Option<String>,
    pub last_heartbeat: Option<DateTime<Utc>>,
    #[serde(default)]
    pub reboot_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseSummary {
    pub lease_name: String,
    pub member: String,
    pub uid: u32,
    pub node_name: String,
    pub tailnet_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    #[serde(default)]
    pub behind_nat: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_pubkey: Option<String>,
    pub privileged: bool,
    pub phase: LeasePhase,
    pub expires_at: DateTime<Utc>,
}

/// Request sent by the cloud-init join script over `wg0` to redeem a `JoinToken`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollRequest {
    pub join_token: String,
    pub hostname: String,
    pub arch: String,
    pub tailnet_ip: String,
    #[serde(default)]
    pub tailnet_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_pubkey: Option<String>,
    #[serde(default)]
    pub behind_nat: bool,
}

/// Response returned by `groupcloudd` on successful single-use `JoinToken` redemption.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollResponse {
    pub node_name: String,
    pub owner: String,
    #[serde(default = "default_worker_role")]
    pub role: NodeRole,
    pub site: String,
    pub region: Option<String>,
    pub k3s_url: String,
    pub k3s_token: String,
    pub agent_token: String,
    pub agent_binary_url: String,
    pub agent_binary_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_binary_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_binary_sha256: Option<String>,
    /// Cluster metadata returned when enrolling an HA `ControlPlane` node so `join.sh` can
    /// render `/etc/groupcloud/groupcloudd.env` and start `groupcloudd` + hardened CP `sshd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_wg_subnet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_wg_subnet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cp_ssh_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_device_days: Option<u32>,
}

/// A single `WireGuard` peer entry desired on a node's `wg0` interface (or member `wg.conf`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgPeerConfig {
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive_secs: Option<u16>,
    #[serde(default)]
    pub is_control_plane: bool,
    #[serde(default)]
    pub is_member_peer: bool,
}

/// Complete desired `wg0` `WireGuard` peer view pushed from `groupcloudd` to `groupcloud-agent`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgInterfaceConfig {
    pub wg_ip: String,
    pub listen_port: u16,
    pub peers: Vec<WgPeerConfig>,
    /// CIDRs (e.g. NAT'd peer `/32`s and `10.201.0.0/16`) assigned to the active CP relay peer;
    /// `groupcloud-agent` shifts these to the next healthy CP in `cp_relay_pubkeys` on handshake stall.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_cidrs: Vec<String>,
    /// Ordered list of control-plane `WireGuard` public keys eligible to act as L3 relays.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cp_relay_pubkeys: Vec<String>,
}

/// Active lease desired state pushed from `groupcloudd` to `groupcloud-agent`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentLeaseSpec {
    pub lease_name: String,
    pub username: String,
    pub uid: u32,
    pub privileged: bool,
    pub ssh_public_keys: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

/// Heartbeat and state report sent periodically by `groupcloud-agent` to `groupcloudd`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentSyncRequest {
    pub node_name: String,
    pub agent_version: String,
    pub k3s_version: Option<String>,
    pub active_leases: Vec<String>,
    pub cleaned_leases: Vec<String>,
    #[serde(default)]
    pub reboot_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind_nat: Option<bool>,
    /// `WireGuard` public keys of optional member peers that had a recent handshake on this CP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen_member_wg_keys: Vec<String>,
}

/// Desired state returned by `groupcloudd` to `groupcloud-agent`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentSyncResponse {
    pub server_time: DateTime<Utc>,
    pub role: NodeRole,
    pub tailnet_ip: String,
    /// True for public-IP workers (open rate-limited TCP/22 while leased) and control planes;
    /// false for home/NAT workers (bind sshd to `wg0` IP only while leased).
    #[serde(default)]
    pub public_ssh_enabled: bool,
    pub desired_leases: Vec<AgentLeaseSpec>,
    /// All active `admin: true` members' SSH keys for static CP `gc-admin` recovery sync.
    pub admin_ssh_keys: Vec<String>,
    /// Desired kernel `WireGuard` `wg0` peer configuration for this node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_config: Option<WgInterfaceConfig>,
    pub target_agent_version: Option<String>,
    pub target_agent_url: Option<String>,
    pub target_agent_sha256: Option<String>,
    pub target_k3s_version: Option<String>,
}
