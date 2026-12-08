use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use groupcloud_types::NodeRole;
use tokio::sync::RwLock;

use crate::{
    tag_for_role, MintedAuthKey, TailnetDevice, TailnetError, TailnetPolicy, TailnetProvider,
};

#[derive(Debug, Default)]
struct MockState {
    next_key_seq: u64,
    minted_keys: Vec<MintedAuthKey>,
    revoked_key_ids: Vec<String>,
    devices: Vec<TailnetDevice>,
    removed_device_ids: Vec<String>,
    applied_policies: Vec<TailnetPolicy>,
}

/// In-memory tailnet provider for unit tests and Tier-2 integration tests.
#[derive(Debug, Clone)]
pub struct MockTailnetProvider {
    login_server: Option<String>,
    state: Arc<RwLock<MockState>>,
}

impl Default for MockTailnetProvider {
    fn default() -> Self {
        Self::new(None)
    }
}

impl MockTailnetProvider {
    pub fn new(login_server: Option<String>) -> Self {
        Self {
            login_server,
            state: Arc::new(RwLock::new(MockState::default())),
        }
    }

    pub async fn add_device(&self, device: TailnetDevice) {
        self.state.write().await.devices.push(device);
    }

    pub async fn applied_policies(&self) -> Vec<TailnetPolicy> {
        self.state.read().await.applied_policies.clone()
    }

    pub async fn minted_keys(&self) -> Vec<MintedAuthKey> {
        self.state.read().await.minted_keys.clone()
    }

    pub async fn revoked_key_ids(&self) -> Vec<String> {
        self.state.read().await.revoked_key_ids.clone()
    }

    pub async fn removed_device_ids(&self) -> Vec<String> {
        self.state.read().await.removed_device_ids.clone()
    }
}

#[async_trait]
impl TailnetProvider for MockTailnetProvider {
    async fn mint_node_auth_key(
        &self,
        role: NodeRole,
        ttl_seconds: u64,
        _description: &str,
    ) -> Result<MintedAuthKey, TailnetError> {
        let mut st = self.state.write().await;
        st.next_key_seq += 1;
        let seq = st.next_key_seq;
        let ttl = i64::try_from(ttl_seconds).unwrap_or(3600);
        let minted = MintedAuthKey {
            id: format!("mock-key-{seq}"),
            key: format!("tskey-auth-mock-{seq}"),
            tags: vec![tag_for_role(role).to_string()],
            login_server: self.login_server.clone(),
            expires_at: Utc::now() + Duration::seconds(ttl),
        };
        st.minted_keys.push(minted.clone());
        Ok(minted)
    }

    async fn revoke_auth_key(&self, key_id: &str) -> Result<(), TailnetError> {
        let mut st = self.state.write().await;
        st.revoked_key_ids.push(key_id.to_string());
        Ok(())
    }

    async fn remove_device(&self, device_id: &str) -> Result<(), TailnetError> {
        let mut st = self.state.write().await;
        st.removed_device_ids.push(device_id.to_string());
        st.devices.retain(|d| d.id != device_id);
        Ok(())
    }

    async fn list_devices(&self) -> Result<Vec<TailnetDevice>, TailnetError> {
        Ok(self.state.read().await.devices.clone())
    }

    async fn apply_acl_policy(&self, policy: &TailnetPolicy) -> Result<(), TailnetError> {
        policy.verify_invariants()?;
        self.state
            .write()
            .await
            .applied_policies
            .push(policy.clone());
        Ok(())
    }

    fn login_server(&self) -> Option<&str> {
        self.login_server.as_deref()
    }
}
