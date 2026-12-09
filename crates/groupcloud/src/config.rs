use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use groupcloud_types::CpGatewayEndpoint;
use serde::{Deserialize, Serialize};

/// Persisted CLI configuration stored at `~/.config/groupcloud/config.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliConfig {
    /// Primary control-plane SSH gateway host (kept for backwards compatibility).
    pub gateway_host: String,
    #[serde(default = "default_gateway_user")]
    pub gateway_user: String,
    #[serde(default = "default_gateway_port")]
    pub gateway_port: u16,
    /// Ordered list of control-plane SSH gateway endpoints (with optional pinned host pubkeys)
    /// used for automatic multi-CP failover.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<CpGatewayEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_identity: Option<PathBuf>,
    #[serde(default)]
    pub ssh_extra_args: Vec<String>,
    #[serde(default = "default_proxy_addr")]
    pub local_proxy_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

fn default_gateway_user() -> String {
    "groupcloud".to_string()
}

const fn default_gateway_port() -> u16 {
    22
}

fn default_proxy_addr() -> String {
    "127.0.0.1:16443".to_string()
}

impl CliConfig {
    pub fn default_config_dir() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("groupcloud");
            }
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".config").join("groupcloud")
    }

    pub fn default_config_path() -> PathBuf {
        Self::default_config_dir().join("config.json")
    }

    pub fn default_kubeconfig_path() -> PathBuf {
        Self::default_config_dir().join("kubeconfig")
    }

    pub fn default_ssh_config_path() -> PathBuf {
        Self::default_config_dir().join("ssh_config")
    }

    pub fn default_known_hosts_path() -> PathBuf {
        Self::default_config_dir().join("known_hosts")
    }

    pub fn default_device_key_path() -> PathBuf {
        Self::default_config_dir().join("id_ed25519")
    }

    pub fn default_wg_dir() -> PathBuf {
        Self::default_config_dir().join("wg")
    }

    /// Returns the ordered list of control-plane SSH endpoints to try on failover.
    pub fn effective_gateways(&self) -> Vec<CpGatewayEndpoint> {
        if !self.gateways.is_empty() {
            return self.gateways.clone();
        }
        if self.gateway_host.trim().is_empty() {
            return Vec::new();
        }
        vec![CpGatewayEndpoint {
            host: self.gateway_host.clone(),
            port: self.gateway_port,
            host_pubkey: None,
        }]
    }

    /// Updates `gateways` and primary `gateway_host`/`gateway_port` from a fresh list.
    pub fn update_gateways(&mut self, gateways: Vec<CpGatewayEndpoint>) {
        if let Some(first) = gateways.first() {
            self.gateway_host.clone_from(&first.host);
            self.gateway_port = first.port;
        }
        self.gateways = gateways;
    }

    /// Merges control-plane gateways discovered from `Status` while preserving the
    /// currently working primary gateway first (so DNS aliases, bastions, or local
    /// port forwards are never clobbered) and appending additional HA CPs for failover.
    pub fn merge_discovered_gateways(&mut self, discovered: Vec<CpGatewayEndpoint>) {
        let mut merged = self.effective_gateways();
        for ep in discovered {
            if let Some(existing) = merged
                .iter_mut()
                .find(|cur| cur.host == ep.host && cur.port == ep.port)
            {
                if existing.host_pubkey.is_none() && ep.host_pubkey.is_some() {
                    existing.host_pubkey = ep.host_pubkey;
                }
            } else {
                merged.push(ep);
            }
        }
        self.update_gateways(merged);
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).with_context(|| {
            format!(
                "reading CLI config at {} (run `gcl join <invite>`, `gcl init --gateway <host>`, or `gcl clu finish` first)",
                path.display()
            )
        })?;
        serde_json::from_str(&raw).context("parsing CLI config JSON")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating config dir {}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }

    /// Renders a standard kubeconfig YAML pointing `kubectl` and `helm` at the local
    /// `gcl proxy` listener (`http://<proxy_addr>`).
    pub fn render_kubeconfig(&self, proxy_addr_override: Option<&str>) -> String {
        let cluster = self.cluster_name.as_deref().unwrap_or("groupcloud");
        let addr = proxy_addr_override.unwrap_or(&self.local_proxy_addr);
        let ns_line = self
            .default_namespace
            .as_deref()
            .map_or_default(|ns| format!("\n      namespace: {ns}"));
        [
            "apiVersion: v1".to_string(),
            "kind: Config".to_string(),
            "clusters:".to_string(),
            format!("  - name: {cluster}"),
            "    cluster:".to_string(),
            format!("      server: http://{addr}"),
            "contexts:".to_string(),
            format!("  - name: {cluster}"),
            "    context:".to_string(),
            format!("      cluster: {cluster}"),
            format!("      user: groupcloud-tunnel{ns_line}"),
            format!("current-context: {cluster}"),
            "users:".to_string(),
            "  - name: groupcloud-tunnel".to_string(),
            "    user: {}".to_string(),
            String::new(),
        ]
        .join("\n")
    }
}
