use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use groupcloud_types::NodeRole;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::{
    tag_for_role, MintedAuthKey, TailnetDevice, TailnetError, TailnetPolicy, TailnetProvider,
};

/// Configuration for a local/CI Headscale v0.23+ control server.
#[derive(Debug, Clone)]
pub struct HeadscaleConfig {
    /// Base URL reachable by `groupcloudd` (e.g. `http://10.0.2.2:8080`).
    pub api_base: String,
    /// Login server URL passed to `tailscale up --login-server=...` on joining nodes.
    pub login_server: String,
    /// Headscale API key (`headscale apikeys create`).
    pub api_key: String,
    /// Headscale user name or numeric ID owning cluster nodes (e.g. `groupcloud` or `1`).
    pub user: String,
}

/// Headscale provider implementing `TailnetProvider` for self-contained local & CI KVM E2E tests.
#[derive(Debug, Clone)]
pub struct HeadscaleProvider {
    config: HeadscaleConfig,
    http: reqwest::Client,
}

impl HeadscaleProvider {
    pub fn new(config: HeadscaleConfig) -> Result<Self, TailnetError> {
        if config.api_base.is_empty()
            || config.login_server.is_empty()
            || config.api_key.is_empty()
            || config.user.is_empty()
        {
            return Err(TailnetError::Config(
                "api_base, login_server, api_key, and user must be non-empty".to_string(),
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        Ok(Self { config, http })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatePreAuthKeyReq {
    user: String,
    reusable: bool,
    ephemeral: bool,
    expiration: DateTime<Utc>,
    acl_tags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreAuthKeyResp {
    pre_auth_key: HsPreAuthKey,
}

#[derive(Deserialize)]
struct HsPreAuthKey {
    id: String,
    key: String,
    expiration: DateTime<Utc>,
}

#[derive(Serialize)]
struct ExpirePreAuthKeyReq<'a> {
    user: &'a str,
    key: &'a str,
}

#[derive(Deserialize)]
struct ListNodesResp {
    #[serde(default)]
    nodes: Vec<HsNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HsNode {
    id: String,
    #[serde(default)]
    given_name: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    ip_addresses: Vec<String>,
    #[serde(default)]
    forced_tags: Vec<String>,
    #[serde(default)]
    valid_tags: Vec<String>,
}

#[derive(Serialize)]
struct SetPolicyReq {
    policy: String,
}

#[async_trait]
impl TailnetProvider for HeadscaleProvider {
    async fn mint_node_auth_key(
        &self,
        role: NodeRole,
        ttl_seconds: u64,
        _description: &str,
    ) -> Result<MintedAuthKey, TailnetError> {
        let tag = tag_for_role(role).to_string();
        let ttl = i64::try_from(ttl_seconds).unwrap_or(3600);
        let expiration = Utc::now() + Duration::seconds(ttl);
        let url = format!(
            "{}/api/v1/preauthkey",
            self.config.api_base.trim_end_matches('/')
        );
        let req = CreatePreAuthKeyReq {
            user: self.config.user.clone(),
            reusable: false,
            ephemeral: false,
            expiration,
            acl_tags: vec![tag.clone()],
        };
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.config.api_key)
            .json(&req)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(TailnetError::ApiStatus {
                status: status.as_u16(),
                body,
            });
        }
        let parsed: PreAuthKeyResp = resp.json().await?;
        debug!(key_id = %parsed.pre_auth_key.id, tag = %tag, "minted Headscale preauth key");
        Ok(MintedAuthKey {
            id: parsed.pre_auth_key.id,
            key: parsed.pre_auth_key.key,
            tags: vec![tag],
            login_server: Some(self.config.login_server.clone()),
            expires_at: parsed.pre_auth_key.expiration,
        })
    }

    async fn revoke_auth_key(&self, key_id: &str) -> Result<(), TailnetError> {
        let url = format!(
            "{}/api/v1/preauthkey/expire",
            self.config.api_base.trim_end_matches('/')
        );
        let req = ExpirePreAuthKeyReq {
            user: &self.config.user,
            key: key_id,
        };
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.config.api_key)
            .json(&req)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() && status.as_u16() != 404 {
            let body = resp.text().await.unwrap_or_default();
            return Err(TailnetError::ApiStatus {
                status: status.as_u16(),
                body,
            });
        }
        Ok(())
    }

    async fn remove_device(&self, device_id: &str) -> Result<(), TailnetError> {
        let url = format!(
            "{}/api/v1/node/{}",
            self.config.api_base.trim_end_matches('/'),
            device_id
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&self.config.api_key)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() && status.as_u16() != 404 {
            let body = resp.text().await.unwrap_or_default();
            return Err(TailnetError::ApiStatus {
                status: status.as_u16(),
                body,
            });
        }
        Ok(())
    }

    async fn list_devices(&self) -> Result<Vec<TailnetDevice>, TailnetError> {
        let url = format!("{}/api/v1/node", self.config.api_base.trim_end_matches('/'));
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.config.api_key)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(TailnetError::ApiStatus {
                status: status.as_u16(),
                body,
            });
        }
        let parsed: ListNodesResp = resp.json().await?;
        Ok(parsed
            .nodes
            .into_iter()
            .map(|n| {
                let mut tags = n.forced_tags;
                tags.extend(n.valid_tags);
                tags.sort();
                tags.dedup();
                TailnetDevice {
                    id: n.id,
                    name: if n.given_name.is_empty() {
                        n.name
                    } else {
                        n.given_name
                    },
                    addresses: n.ip_addresses,
                    tags,
                }
            })
            .collect())
    }

    async fn apply_acl_policy(&self, policy: &TailnetPolicy) -> Result<(), TailnetError> {
        policy.verify_invariants()?;
        let url = format!(
            "{}/api/v1/policy",
            self.config.api_base.trim_end_matches('/')
        );
        let req = SetPolicyReq {
            policy: policy.to_json_pretty()?,
        };
        let resp = self
            .http
            .put(&url)
            .bearer_auth(&self.config.api_key)
            .json(&req)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(TailnetError::ApiStatus {
                status: status.as_u16(),
                body,
            });
        }
        Ok(())
    }

    fn login_server(&self) -> Option<&str> {
        Some(&self.config.login_server)
    }
}
