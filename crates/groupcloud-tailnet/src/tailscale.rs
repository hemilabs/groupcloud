use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use groupcloud_types::NodeRole;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::debug;

use crate::{
    tag_for_role, MintedAuthKey, TailnetDevice, TailnetError, TailnetPolicy, TailnetProvider,
};

/// Configuration for the Tailscale `SaaS` v2 API provider using an OAuth client.
#[derive(Debug, Clone)]
pub struct TailscaleConfig {
    pub api_base: String,
    pub tailnet: String,
    pub oauth_client_id: String,
    pub oauth_client_secret: String,
}

impl TailscaleConfig {
    pub fn new(
        tailnet: impl Into<String>,
        oauth_client_id: impl Into<String>,
        oauth_client_secret: impl Into<String>,
    ) -> Self {
        Self {
            api_base: "https://api.tailscale.com".to_string(),
            tailnet: tailnet.into(),
            oauth_client_id: oauth_client_id.into(),
            oauth_client_secret: oauth_client_secret.into(),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    expires_at: DateTime<Utc>,
}

/// Production Tailscale `SaaS` provider backed by OAuth client credentials.
#[derive(Debug, Clone)]
pub struct TailscaleSaasProvider {
    config: TailscaleConfig,
    http: reqwest::Client,
    token: Arc<RwLock<Option<CachedToken>>>,
}

impl TailscaleSaasProvider {
    pub fn new(config: TailscaleConfig) -> Result<Self, TailnetError> {
        if config.tailnet.is_empty()
            || config.oauth_client_id.is_empty()
            || config.oauth_client_secret.is_empty()
        {
            return Err(TailnetError::Config(
                "tailnet, oauth_client_id, and oauth_client_secret must be non-empty".to_string(),
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        Ok(Self {
            config,
            http,
            token: Arc::new(RwLock::new(None)),
        })
    }

    async fn access_token(&self) -> Result<String, TailnetError> {
        #[derive(Deserialize)]
        struct OAuthResp {
            access_token: String,
            expires_in: i64,
        }

        {
            let guard = self.token.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.expires_at > Utc::now() + Duration::seconds(60) {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        let url = format!("{}/api/v2/oauth/token", self.config.api_base);
        let resp = self
            .http
            .post(&url)
            .form(&[
                ("client_id", self.config.oauth_client_id.as_str()),
                ("client_secret", self.config.oauth_client_secret.as_str()),
            ])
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

        let parsed: OAuthResp = resp.json().await?;
        let expires_at = Utc::now() + Duration::seconds(parsed.expires_in.max(60));
        *self.token.write().await = Some(CachedToken {
            access_token: parsed.access_token.clone(),
            expires_at,
        });
        Ok(parsed.access_token)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateKeyRequest {
    capabilities: KeyCapabilities,
    expiry_seconds: u64,
    description: String,
}

#[derive(Serialize)]
struct KeyCapabilities {
    devices: DeviceKeyCapabilities,
}

#[derive(Serialize)]
struct DeviceKeyCapabilities {
    create: DeviceCreateCaps,
}

#[derive(Serialize)]
struct DeviceCreateCaps {
    reusable: bool,
    ephemeral: bool,
    preauthorized: bool,
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct CreateKeyResponse {
    id: String,
    key: String,
    expires: DateTime<Utc>,
}

#[derive(Deserialize)]
struct DevicesResponse {
    devices: Vec<TsDevice>,
}

#[derive(Deserialize)]
struct TsDevice {
    id: String,
    name: String,
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[async_trait]
impl TailnetProvider for TailscaleSaasProvider {
    async fn mint_node_auth_key(
        &self,
        role: NodeRole,
        ttl_seconds: u64,
        description: &str,
    ) -> Result<MintedAuthKey, TailnetError> {
        let token = self.access_token().await?;
        let tag = tag_for_role(role).to_string();
        let url = format!(
            "{}/api/v2/tailnet/{}/keys",
            self.config.api_base, self.config.tailnet
        );
        let req_body = CreateKeyRequest {
            capabilities: KeyCapabilities {
                devices: DeviceKeyCapabilities {
                    create: DeviceCreateCaps {
                        reusable: false,
                        ephemeral: false,
                        preauthorized: true,
                        tags: vec![tag.clone()],
                    },
                },
            },
            expiry_seconds: ttl_seconds,
            description: description.to_string(),
        };

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .json(&req_body)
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

        let created: CreateKeyResponse = resp.json().await?;
        debug!(key_id = %created.id, tag = %tag, "minted Tailscale node auth key");
        Ok(MintedAuthKey {
            id: created.id,
            key: created.key,
            tags: vec![tag],
            login_server: None,
            expires_at: created.expires,
        })
    }

    async fn revoke_auth_key(&self, key_id: &str) -> Result<(), TailnetError> {
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/v2/tailnet/{}/keys/{}",
            self.config.api_base, self.config.tailnet, key_id
        );
        let resp = self.http.delete(&url).bearer_auth(&token).send().await?;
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
        let token = self.access_token().await?;
        let url = format!("{}/api/v2/device/{}", self.config.api_base, device_id);
        let resp = self.http.delete(&url).bearer_auth(&token).send().await?;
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
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/v2/tailnet/{}/devices",
            self.config.api_base, self.config.tailnet
        );
        let resp = self.http.get(&url).bearer_auth(&token).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(TailnetError::ApiStatus {
                status: status.as_u16(),
                body,
            });
        }
        let parsed: DevicesResponse = resp.json().await?;
        Ok(parsed
            .devices
            .into_iter()
            .map(|d| TailnetDevice {
                id: d.id,
                name: d.name,
                addresses: d.addresses,
                tags: d.tags,
            })
            .collect())
    }

    async fn apply_acl_policy(&self, policy: &TailnetPolicy) -> Result<(), TailnetError> {
        policy.verify_invariants()?;
        let token = self.access_token().await?;
        let url = format!(
            "{}/api/v2/tailnet/{}/acl",
            self.config.api_base, self.config.tailnet
        );
        let body = policy.to_json_pretty()?;
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .header("Content-Type", "application/hujson")
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(TailnetError::ApiStatus {
                status: status.as_u16(),
                body: text,
            });
        }
        Ok(())
    }
}
