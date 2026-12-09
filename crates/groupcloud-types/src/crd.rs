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

/// An enrolled member device key tracked for per-device revocation and stale-device reaping.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKey {
    /// Human-readable device name (unique per member, e.g. `laptop-mbp`).
    pub name: String,
    /// Canonical OpenSSH public key line (`<type> <base64>`).
    pub ssh_public_key: String,
    /// Timestamp when this device was enrolled or added.
    pub enrolled_at: DateTime<Utc>,
    /// Timestamp of the last authenticated gateway activity from this device/member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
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
    /// Named per-device SSH keys with enrollment and `last_seen` timestamps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceKey>,
    /// Legacy optional email field (retained for backwards-compatible CRD decoding).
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

    /// Returns the deduplicated union of raw `ssh_public_keys` and named `devices` keys.
    pub fn effective_ssh_keys(&self) -> Vec<String> {
        let mut keys =
            Vec::with_capacity(self.spec.ssh_public_keys.len() + self.spec.devices.len());
        for k in &self.spec.ssh_public_keys {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
        for d in &self.spec.devices {
            if !keys.contains(&d.ssh_public_key) {
                keys.push(d.ssh_public_key.clone());
            }
        }
        keys
    }
}

/// Returns `gc-<username>` for a member's dedicated Kubernetes namespace.
pub fn member_namespace_name(username: &str) -> String {
    format!("{MEMBER_NAMESPACE_PREFIX}{username}")
}

/// Single-use, time-bounded member/device invite redeemed over the control-plane SSH gateway.
#[derive(CustomResource, Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[kube(
    group = "groupcloud.io",
    version = "v1alpha1",
    kind = "MemberInvite",
    plural = "memberinvites",
    status = "MemberInviteStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct MemberInviteSpec {
    /// Unique invite identifier (matches `metadata.name`).
    pub invite_id: String,
    /// Target member username (created on redeem if not yet present).
    pub member: String,
    /// Whether redeeming this invite grants admin status when creating a new member.
    #[serde(default)]
    pub admin: bool,
    /// Canonical OpenSSH public key derived from the single-use ephemeral invite seed.
    pub ephemeral_ssh_pubkey: String,
    /// Admin username who minted this invite.
    pub issued_by: String,
    /// Absolute expiration timestamp after which redemption fails.
    pub expires_at: DateTime<Utc>,
    /// Set true when explicitly revoked before redemption.
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberInviteStatus {
    #[serde(default)]
    pub consumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_device: Option<String>,
}

/// Optional OS-level `WireGuard` peer enrolled by a member (`10.201.0.0/16`).
#[derive(CustomResource, Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[kube(
    group = "groupcloud.io",
    version = "v1alpha1",
    kind = "WgPeer",
    plural = "wgpeers",
    status = "WgPeerStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct WgPeerSpec {
    /// Owning member username.
    pub member: String,
    /// Human-readable device name (e.g. `laptop-mbp`).
    pub device_name: String,
    /// Allocated IPv4 address from the dedicated member `WireGuard` subnet (`10.201.0.0/16`).
    pub wg_ip: String,
    /// Standard base64 Curve25519 `WireGuard` public key.
    pub wg_public_key: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// When true, this member peer is also registered on public datacenter workers for direct P2P.
    #[serde(default)]
    pub direct: bool,
    /// Set true when revoked by the member, an admin, or the stale-peer reaper.
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WgPeerStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

const fn default_worker_role() -> NodeRole {
    NodeRole::Worker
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
    /// Target cluster role (`worker` or `control-plane`).
    #[serde(default = "default_worker_role")]
    pub role: NodeRole,
    /// Declared failure-domain site (e.g., `hetzner-fsn1`, `home`).
    pub site: String,
    /// Optional coarse geographic region (e.g., `eu`, `us-east`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional suggested hostname for the joining node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name_hint: Option<String>,
    /// Pre-allocated node `WireGuard` IPv4 address (`10.200.0.0/16`).
    #[serde(default)]
    pub wg_ip: String,
    /// Pending node `WireGuard` public key (private key exists only in the single-use cloud-init script).
    #[serde(default)]
    pub wg_public_key: String,
    /// Expiration timestamp after which redemption fails and the pending WG peer is pruned.
    pub expires_at: DateTime<Utc>,
    /// Legacy optional provider key ID (deprecated; unused under native `WireGuard`).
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

/// Tracks a node enrolled into groupcloud, its owner, site, `WireGuard` identity, and lifecycle.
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
    /// Node overlay `WireGuard` IPv4 address (`10.200.0.0/16`).
    pub tailnet_ip: String,
    /// Standard base64 Curve25519 `WireGuard` public key for this node's `wg0` interface.
    #[serde(default)]
    pub wg_public_key: String,
    /// Publicly routable IPv4/hostname if this node is directly reachable from the internet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    /// Public `WireGuard` UDP endpoint (`<public_ip>:51820`) when inbound UDP is reachable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_endpoint: Option<String>,
    /// Node's OpenSSH Ed25519 host public key reported by `groupcloud-agent` for zero-TOFU SSH.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_pubkey: Option<String>,
    /// True when this node is behind NAT or lacks an inbound-reachable `WireGuard` UDP port.
    #[serde(default)]
    pub behind_nat: bool,
    /// Legacy optional provider device ID (deprecated; unused under native `WireGuard`).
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
