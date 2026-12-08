//! Tailnet overlay provider abstraction supporting Tailscale `SaaS`, Headscale (for local/CI E2E),
//! and an in-memory mock (for unit and Tier-2 integration tests).

pub mod headscale;
pub mod mock;
pub mod policy;
pub mod tailscale;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use groupcloud_types::NodeRole;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use headscale::{HeadscaleConfig, HeadscaleProvider};
pub use mock::MockTailnetProvider;
pub use policy::{AclRule, PolicyInput, TailnetPolicy, TAG_CP, TAG_NODE};
pub use tailscale::{TailscaleConfig, TailscaleSaasProvider};

#[derive(Debug, Error)]
pub enum TailnetError {
    #[error("tailnet HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("tailnet API returned status {status}: {body}")]
    ApiStatus { status: u16, body: String },
    #[error("tailnet policy invariant violation: {0}")]
    PolicyInvariant(String),
    #[error("tailnet configuration error: {0}")]
    Config(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MintedAuthKey {
    pub id: String,
    pub key: String,
    pub tags: Vec<String>,
    pub login_server: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailnetDevice {
    pub id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub tags: Vec<String>,
}

/// Pluggable tailnet control-plane provider.
#[async_trait]
pub trait TailnetProvider: Send + Sync {
    /// Mints a single-use, preauthorized, tagged auth key for a joining cluster node.
    async fn mint_node_auth_key(
        &self,
        role: NodeRole,
        ttl_seconds: u64,
        description: &str,
    ) -> Result<MintedAuthKey, TailnetError>;

    /// Revokes an unused auth key (e.g. when a `JoinToken` expires unredeemed).
    async fn revoke_auth_key(&self, key_id: &str) -> Result<(), TailnetError>;

    /// Removes a device from the tailnet (e.g. when a node retires or vanishes).
    async fn remove_device(&self, device_id: &str) -> Result<(), TailnetError>;

    /// Lists devices currently registered on the tailnet.
    async fn list_devices(&self) -> Result<Vec<TailnetDevice>, TailnetError>;

    /// Applies the full canonical ACL policy to the tailnet.
    async fn apply_acl_policy(&self, policy: &TailnetPolicy) -> Result<(), TailnetError>;

    /// Returns the custom `--login-server` URL if non-SaaS (e.g. Headscale).
    fn login_server(&self) -> Option<&str> {
        None
    }
}

/// Returns the canonical tailnet tag for a given node role.
pub const fn tag_for_role(role: NodeRole) -> &'static str {
    match role {
        NodeRole::ControlPlane => TAG_CP,
        NodeRole::Worker => TAG_NODE,
    }
}
