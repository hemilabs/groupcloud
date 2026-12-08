use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crd::{LeasePhase, NodePhase, NodeRole, ResourceQuotaSpec};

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

/// RPC requests sent by the `groupcloud` CLI over the OpenSSH gateway to `groupcloudd`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum GatewayRequest {
    Status,
    Doctor,
    MemberAdd {
        username: String,
        ssh_public_keys: Vec<String>,
        admin: bool,
        tailnet_email: Option<String>,
        quota: Option<ResourceQuotaSpec>,
    },
    MemberRemove {
        username: String,
    },
    MemberList,
    NodeJoin {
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

/// RPC responses returned by `groupcloudd` to the `groupcloud` CLI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", content = "data", rename_all = "kebab-case")]
pub enum GatewayResponse {
    Status(ClusterStatus),
    Doctor(ClusterHealthReport),
    Member(MemberSummary),
    Members(Vec<MemberSummary>),
    JoinSnippet(NodeJoinSnippet),
    Nodes(Vec<NodeSummary>),
    Node(NodeSummary),
    Lease(LeaseSummary),
    Leases(Vec<LeaseSummary>),
    Ok { message: String },
    Error(GatewayError),
}

/// Severity of an individual cluster health diagnostic finding.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum HealthSeverity {
    Info,
    Warning,
    Critical,
}

/// Single diagnostic finding produced by `groupcloud doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthFinding {
    pub severity: HealthSeverity,
    pub component: String,
    pub message: String,
}

/// Aggregated cluster health digest returned by `groupcloud doctor`.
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
pub struct NodeJoinSnippet {
    pub token_name: String,
    pub owner: String,
    pub site: String,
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
    pub privileged: bool,
    pub phase: LeasePhase,
    pub expires_at: DateTime<Utc>,
}

/// Request sent by the cloud-init join script over the tailnet to redeem a `JoinToken`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollRequest {
    pub join_token: String,
    pub hostname: String,
    pub arch: String,
    pub tailnet_ip: String,
    #[serde(default)]
    pub tailnet_device_id: Option<String>,
}

/// Response returned by `groupcloudd` on successful single-use `JoinToken` redemption.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollResponse {
    pub node_name: String,
    pub owner: String,
    pub site: String,
    pub region: Option<String>,
    pub k3s_url: String,
    pub k3s_token: String,
    pub agent_token: String,
    pub agent_binary_url: String,
    pub agent_binary_sha256: String,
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
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentSyncRequest {
    pub node_name: String,
    pub agent_version: String,
    pub k3s_version: Option<String>,
    pub active_leases: Vec<String>,
    pub cleaned_leases: Vec<String>,
    #[serde(default)]
    pub reboot_required: bool,
}

/// Desired state returned by `groupcloudd` to `groupcloud-agent`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentSyncResponse {
    pub server_time: DateTime<Utc>,
    pub role: NodeRole,
    pub tailnet_ip: String,
    pub desired_leases: Vec<AgentLeaseSpec>,
    /// All active `admin: true` members' SSH keys for static CP `gc-admin` recovery sync.
    pub admin_ssh_keys: Vec<String>,
    pub target_agent_version: Option<String>,
    pub target_agent_url: Option<String>,
    pub target_agent_sha256: Option<String>,
    pub target_k3s_version: Option<String>,
}
