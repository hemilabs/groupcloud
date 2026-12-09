use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use groupcloud_types::NodeRole;
use serde::{Deserialize, Serialize};

/// Persisted node agent configuration written to `/etc/groupcloud/agent.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub node_name: String,
    pub role: NodeRole,
    pub control_plane_url: String,
    /// Optional ordered list of control-plane internal node API URLs for multi-CP failover.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_plane_urls: Vec<String>,
    pub agent_token: String,
    pub tailnet_ip: String,
    #[serde(default = "default_wg_interface")]
    pub wg_interface: String,
    #[serde(default = "default_wg_private_key_path")]
    pub wg_private_key_path: PathBuf,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_poll_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_watchdog_secs")]
    pub watchdog_interval_secs: u64,
    #[serde(default = "default_k3s_install_url")]
    pub k3s_install_url: String,
}

fn default_wg_interface() -> String {
    "wg0".to_string()
}

fn default_wg_private_key_path() -> PathBuf {
    PathBuf::from("/etc/wireguard/wg0.key")
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/groupcloud")
}

fn default_k3s_install_url() -> String {
    "https://get.k3s.io".to_string()
}

const fn default_poll_secs() -> u64 {
    10
}

const fn default_watchdog_secs() -> u64 {
    15
}

impl AgentConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading agent config {}", path.display()))?;
        serde_json::from_str(&raw).context("parsing agent config JSON")
    }

    pub fn lease_cache_path(&self) -> PathBuf {
        self.state_dir.join("leases.json")
    }

    /// Returns all configured control-plane API base URLs in priority order (deduplicated).
    pub fn effective_control_plane_urls(&self) -> Vec<String> {
        let mut urls = Vec::new();
        for u in &self.control_plane_urls {
            let trimmed = u.trim_end_matches('/').to_string();
            if !trimmed.is_empty() && !urls.contains(&trimmed) {
                urls.push(trimmed);
            }
        }
        let primary = self.control_plane_url.trim_end_matches('/').to_string();
        if !primary.is_empty() && !urls.contains(&primary) {
            urls.insert(0, primary);
        }
        urls
    }
}
