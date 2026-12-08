use chrono::{DateTime, Utc};
use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Kubernetes API group for all groupcloud CRDs.
pub const API_GROUP: &str = "groupcloud.io";
/// Kubernetes API version for all groupcloud CRDs.
pub const API_VERSION: &str = "v1alpha1";
/// Namespace housing groupcloud control-plane services and secrets.
pub const SYSTEM_NAMESPACE: &str = "groupcloud-system";
/// Namespace prefix for per-member namespaces (`gc-<username>`).
pub const MEMBER_NAMESPACE_PREFIX: &str = "gc-";

/// Kubernetes node label recording the contributing member username.
pub const LABEL_OWNER: &str = "groupcloud.io/owner";
/// Kubernetes node label recording the declared site (`home` counts as one site).
pub const LABEL_SITE: &str = "groupcloud.io/site";
/// Kubernetes node label recording the node role (`control-plane` or `worker`).
pub const LABEL_ROLE: &str = "groupcloud.io/role";

/// Per-member Kubernetes compute quota defaults and overrides.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResourceQuotaSpec {
    pub requests_cpu: String,
    pub limits_cpu: String,
    pub requests_memory: String,
    pub limits_memory: String,
    pub pods: String,
}

impl Default for ResourceQuotaSpec {
    fn default() -> Self {
        Self {
            requests_cpu: "16".to_string(),
            limits_cpu: "32".to_string(),
            requests_memory: "64Gi".to_string(),
            limits_memory: "128Gi".to_string(),
            pods: "100".to_string(),
        }
    }
}

/// A cluster member registered by an admin.
#[derive(CustomResource, Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[kube(
    group = "groupcloud.io",
    version = "v1alpha1",
    kind = "Member",
    plural = "members",
    status = "MemberStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct MemberSpec {
    /// Linux/Kubernetes username (also matches metadata.name).
    pub username: String,
    /// Consistent numeric UID (and primary GID) across every cluster box.
    pub uid: u32,
    /// Whether this member is a cluster admin.
    #[serde(default)]
    pub admin: bool,
    /// Authorized OpenSSH public key lines for CLI gateway, dev leases, and (if admin) admin SSH.
    pub ssh_public_keys: Vec<String>,
    /// Optional Tailscale login email for tailnet ACL mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet_email: Option<String>,
    /// Resource quota enforced on the member's namespace.
    #[serde(default)]
    pub quota: ResourceQuotaSpec,
    /// Set true to immediately revoke access, leases, and workloads.
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberStatus {
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

impl Member {
    /// Returns the deterministic Kubernetes namespace name for this member.
    pub fn namespace_name(&self) -> String {
        member_namespace_name(&self.spec.username)
    }
}

/// Returns `gc-<username>` for a member's dedicated Kubernetes namespace.
pub fn member_namespace_name(username: &str) -> String {
    format!("{MEMBER_NAMESPACE_PREFIX}{username}")
}

/// Single-use, short-lived node enrollment token minted by `groupcloudd`.
#[derive(CustomResource, Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[kube(
    group = "groupcloud.io",
    version = "v1alpha1",
    kind = "JoinToken",
    plural = "jointokens",
    status = "JoinTokenStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct JoinTokenSpec {
    /// SHA-256 hex digest of the raw enrollment secret (plaintext is never stored).
    pub token_hash: String,
    /// Member username who requested this join token.
    pub owner: String,
    /// Declared failure-domain site (e.g., `hetzner-fsn1`, `home`).
    pub site: String,
    /// Optional coarse geographic region (e.g., `eu`, `us-east`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional suggested hostname for the joining node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name_hint: Option<String>,
    /// Expiration timestamp after which redemption fails.
    pub expires_at: DateTime<Utc>,
    /// Optional provider ID of the paired single-use Tailscale auth key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet_key_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JoinTokenStatus {
    #[serde(default)]
    pub consumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_by_node: Option<String>,
}

/// Role of a node within the cluster.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum NodeRole {
    ControlPlane,
    Worker,
}

impl NodeRole {
    pub const fn as_label_value(self) -> &'static str {
        match self {
            Self::ControlPlane => "control-plane",
            Self::Worker => "worker",
        }
    }
}

/// Lifecycle phase of a managed node.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum NodePhase {
    #[default]
    Pending,
    Active,
    Draining,
    Retired,
    Vanished,
}

/// Tracks a node enrolled into groupcloud, its owner, site, agent credentials, and lifecycle.
#[derive(CustomResource, Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[kube(
    group = "groupcloud.io",
    version = "v1alpha1",
    kind = "ManagedNode",
    plural = "managednodes",
    status = "ManagedNodeStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct ManagedNodeSpec {
    pub node_name: String,
    pub owner: String,
    pub site: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub role: NodeRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    pub tailnet_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet_device_id: Option<String>,
    /// SHA-256 hex digest of this node's bearer credential for `/agent/sync`.
    pub agent_token_hash: String,
    #[serde(default)]
    pub retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_agent_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_k3s_version: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedNodeStatus {
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_heartbeat: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k3s_version: Option<String>,
    #[serde(default)]
    pub reboot_required: bool,
    #[serde(default)]
    pub phase: NodePhase,
}

/// Lifecycle phase of a dev or admin SSH lease.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum LeasePhase {
    #[default]
    Pending,
    Active,
    Expiring,
    Expired,
    Released,
}

/// Time-bounded login lease on a cluster node.
#[derive(CustomResource, Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[kube(
    group = "groupcloud.io",
    version = "v1alpha1",
    kind = "Lease",
    plural = "leases",
    status = "LeaseStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct LeaseSpec {
    pub member: String,
    pub uid: u32,
    pub node_name: String,
    /// Privileged admin lease (sudo access); only permitted for admin members.
    #[serde(default)]
    pub privileged: bool,
    /// Snapshot of authorized SSH public keys synced from the Member CRD.
    pub ssh_public_keys: Vec<String>,
    /// Absolute expiration timestamp enforced by both groupcloudd and offline groupcloud-agent.
    pub expires_at: DateTime<Utc>,
    /// Set true when explicitly released or when the member is revoked.
    #[serde(default)]
    pub released: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LeaseStatus {
    #[serde(default)]
    pub phase: LeasePhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleaned_at: Option<DateTime<Utc>>,
}
