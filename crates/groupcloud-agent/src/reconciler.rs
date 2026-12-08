use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use groupcloud_types::{AgentLeaseSpec, AgentSyncResponse, NodeRole};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::os::SystemBackend;

/// On-disk cache stored at `/var/lib/groupcloud/leases.json` so offline lease expiry works
/// reliably across agent restarts and full control-plane disconnections.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct LocalLeaseCache {
    pub active: BTreeMap<String, AgentLeaseSpec>,
    #[serde(default)]
    pub pending_cleaned: BTreeSet<String>,
}

/// Optional verified self-upgrade instruction returned by `reconcile_from_server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeDirective {
    pub target_version: String,
    pub binary_url: String,
    pub sha256: String,
}

/// Optional k3s upgrade instruction returned by `reconcile_from_server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K3sUpgradeDirective {
    pub target_version: String,
}

/// Upgrade directives emitted by a reconciliation pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcileDirectives {
    pub agent_upgrade: Option<UpgradeDirective>,
    pub k3s_upgrade: Option<K3sUpgradeDirective>,
}

/// Extracts the canonical version token from either a raw version (`v1.31.4+k3s1`) or
/// `k3s --version` output (`k3s version v1.31.4+k3s1 (commit)`).
pub fn normalize_k3s_version(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("k3s version ") {
        rest.split_whitespace().next().unwrap_or(trimmed)
    } else {
        trimmed.split_whitespace().next().unwrap_or(trimmed)
    }
}

/// Manages local lease state, offline expiry enforcement, sshd toggle, and CP admin key sync.
pub struct LeaseReconciler {
    role: NodeRole,
    tailnet_ip: String,
    cache_path: PathBuf,
    current_version: String,
    current_k3s_version: Option<String>,
    backend: Arc<dyn SystemBackend>,
    cache: LocalLeaseCache,
}

impl LeaseReconciler {
    pub fn new(
        role: NodeRole,
        tailnet_ip: String,
        cache_path: PathBuf,
        current_version: String,
        backend: Arc<dyn SystemBackend>,
    ) -> Result<Self> {
        let cache = load_cache(&cache_path)?;
        Ok(Self {
            role,
            tailnet_ip,
            cache_path,
            current_version,
            current_k3s_version: None,
            backend,
            cache,
        })
    }

    pub fn set_current_k3s_version(&mut self, version: Option<String>) {
        self.current_k3s_version = version;
    }

    pub fn active_lease_names(&self) -> Vec<String> {
        self.cache.active.keys().cloned().collect()
    }

    pub fn cleaned_lease_names(&self) -> Vec<String> {
        self.cache.pending_cleaned.iter().cloned().collect()
    }

    pub fn reboot_required(&self) -> bool {
        self.backend.reboot_required()
    }

    /// Enforces local lease expiration WITHOUT contacting the control plane.
    /// Guarantees expired leases leave no processes, sudoers, keys, accounts, or open sshd
    /// even when the node is completely cut off from the control plane.
    pub fn enforce_offline_expiry(&mut self, now: DateTime<Utc>) -> Result<Vec<String>> {
        let expired_names: Vec<String> = self
            .cache
            .active
            .iter()
            .filter(|(_, lease)| lease.expires_at <= now)
            .map(|(name, _)| name.clone())
            .collect();

        if expired_names.is_empty() {
            return Ok(vec![]);
        }

        let mut expired_users: Vec<(String, u32)> = Vec::new();
        for name in &expired_names {
            if let Some(lease) = self.cache.active.remove(name) {
                expired_users.push((lease.username, lease.uid));
                self.cache.pending_cleaned.insert(name.clone());
            }
        }

        // Only remove a Linux user if they hold NO other active leases on this box.
        let still_active_users: BTreeSet<String> = self
            .cache
            .active
            .values()
            .map(|l| l.username.clone())
            .collect();
        for (username, uid) in expired_users {
            if !still_active_users.contains(&username) {
                if let Err(e) = self.backend.remove_leased_user(&username, uid) {
                    warn!(user = %username, error = %e, "failed removing expired leased user");
                }
            }
        }

        let active_users: Vec<String> = still_active_users.into_iter().collect();
        self.backend
            .reconcile_sshd(self.role, &self.tailnet_ip, &active_users)?;
        save_cache(&self.cache_path, &self.cache)?;
        info!(expired = ?expired_names, "enforced offline lease expiry");
        Ok(expired_names)
    }

    /// Reconciles local host state against the desired state returned by `groupcloudd`.
    pub fn reconcile_from_server(
        &mut self,
        resp: &AgentSyncResponse,
        now: DateTime<Utc>,
    ) -> Result<ReconcileDirectives> {
        self.role = resp.role;
        if !resp.tailnet_ip.is_empty() {
            self.tailnet_ip.clone_from(&resp.tailnet_ip);
        }

        // Filter out any desired leases already expired by local clock or server clock.
        let effective_now = now.max(resp.server_time);
        let mut desired_map: BTreeMap<String, AgentLeaseSpec> = BTreeMap::new();
        for lease in &resp.desired_leases {
            if lease.expires_at > effective_now {
                desired_map.insert(lease.lease_name.clone(), lease.clone());
            }
        }

        // Drop pending_cleaned names that the server no longer considers desired.
        self.cache
            .pending_cleaned
            .retain(|name| !desired_map.contains_key(name));

        // 1. Identify leases that were previously active locally but are no longer desired.
        let removed_names: Vec<String> = self
            .cache
            .active
            .keys()
            .filter(|name| !desired_map.contains_key(*name))
            .cloned()
            .collect();

        let mut removed_users: Vec<(String, u32)> = Vec::new();
        for name in &removed_names {
            if let Some(old) = self.cache.active.remove(name) {
                removed_users.push((old.username, old.uid));
                self.cache.pending_cleaned.insert(name.clone());
            }
        }

        // 2. Compute effective per-user view across all remaining desired leases
        //    (if a user has two leases and either is privileged, privileged wins).
        let mut desired_by_user: BTreeMap<String, (u32, Vec<String>, bool)> = BTreeMap::new();
        for lease in desired_map.values() {
            let entry = desired_by_user
                .entry(lease.username.clone())
                .or_insert_with(|| (lease.uid, lease.ssh_public_keys.clone(), lease.privileged));
            entry.2 |= lease.privileged;
            for k in &lease.ssh_public_keys {
                if !entry.1.contains(k) {
                    entry.1.push(k.clone());
                }
            }
        }

        // 3. Remove users who no longer hold any active lease on this node.
        for (username, uid) in removed_users {
            if !desired_by_user.contains_key(&username) {
                self.backend.remove_leased_user(&username, uid)?;
            }
        }

        // 4. Provision or update every active leased user.
        for (username, (uid, keys, privileged)) in &desired_by_user {
            self.backend
                .ensure_leased_user(username, *uid, keys, *privileged)?;
        }

        // 5. Update sshd state (on/off on workers; AllowUsers update on CP).
        let active_users: Vec<String> = desired_by_user.keys().cloned().collect();
        self.backend
            .reconcile_sshd(self.role, &self.tailnet_ip, &active_users)?;

        // 6. On control-plane nodes, sync static gc-admin recovery keys.
        if self.role == NodeRole::ControlPlane {
            self.backend.sync_cp_admin_keys(&resp.admin_ssh_keys)?;
        }

        // 7. Persist updated lease cache to disk.
        self.cache.active = desired_map;
        save_cache(&self.cache_path, &self.cache)?;

        // 8. Check for agent self-upgrade and k3s upgrade directives.
        let mut directives = ReconcileDirectives::default();

        if let (Some(ref target_ver), Some(ref url), Some(ref sha)) = (
            &resp.target_agent_version,
            &resp.target_agent_url,
            &resp.target_agent_sha256,
        ) {
            if target_ver != &self.current_version {
                directives.agent_upgrade = Some(UpgradeDirective {
                    target_version: target_ver.clone(),
                    binary_url: url.clone(),
                    sha256: sha.clone(),
                });
            }
        }

        if let Some(ref target_k3s) = resp.target_k3s_version {
            let trimmed = target_k3s.trim();
            if !trimmed.is_empty()
                && self
                    .current_k3s_version
                    .as_deref()
                    .map(normalize_k3s_version)
                    != Some(normalize_k3s_version(trimmed))
            {
                directives.k3s_upgrade = Some(K3sUpgradeDirective {
                    target_version: trimmed.to_string(),
                });
            }
        }

        Ok(directives)
    }

    pub fn apply_upgrade(&self, binary_bytes: &[u8], expected_sha256: &str) -> Result<()> {
        self.backend
            .apply_agent_upgrade(binary_bytes, expected_sha256)
    }

    pub fn apply_k3s_upgrade(&self, target_version: &str, install_url: &str) -> Result<()> {
        self.backend.apply_k3s_upgrade(target_version, install_url)
    }
}

fn load_cache(path: &Path) -> Result<LocalLeaseCache> {
    if !path.exists() {
        return Ok(LocalLeaseCache::default());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading lease cache {}", path.display()))?;
    Ok(serde_json::from_str(&raw).unwrap_or_default())
}

fn save_cache(path: &Path, cache: &LocalLeaseCache) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(cache)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json.as_bytes())?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}
