use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use groupcloud_types::{AgentLeaseSpec, AgentSyncResponse, NodeRole, WgInterfaceConfig};
use groupcloud_wg::apply_relay_failover;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::os::SystemBackend;

/// Handshake age threshold (seconds) after which a CP relay peer is considered stale and
/// `groupcloud-agent` shifts `relay_cidrs` to the next healthy CP.
///
/// Set above `WireGuard`'s `REJECT_AFTER_TIME` (180s) so healthy peers undergoing normal
/// 120s rekey cycles never trigger spurious failover flaps.
pub const CP_RELAY_STALE_SECS: i64 = 210;
/// Handshake recency window (seconds) for reporting active optional member `WireGuard` peers.
pub const MEMBER_SEEN_WINDOW_SECS: i64 = 600;

/// On-disk cache stored at `/var/lib/groupcloud/leases.json` so offline lease expiry works
/// reliably across agent restarts and full control-plane disconnections.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct LocalLeaseCache {
    pub active: BTreeMap<String, AgentLeaseSpec>,
    #[serde(default)]
    pub pending_cleaned: BTreeSet<String>,
    #[serde(default)]
    pub public_ssh_enabled: bool,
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

/// Selects a healthy CP public key from `cfg.cp_relay_pubkeys` given observed `WireGuard`
/// `latest-handshakes`. Keeps `current_active` sticky whenever its handshake is fresh
/// (`<= CP_RELAY_STALE_SECS`) to prevent flapping on staggered rekey intervals.
pub fn select_healthy_relay_cp_sticky(
    cfg: &WgInterfaceConfig,
    current_active: Option<&str>,
    handshakes: &BTreeMap<String, i64>,
    now_epoch: i64,
) -> Option<String> {
    if cfg.cp_relay_pubkeys.is_empty() {
        return None;
    }
    // Keep current relay CP if it is still in the eligible list and has a fresh handshake.
    if let Some(cur) = current_active {
        if cfg.cp_relay_pubkeys.iter().any(|k| k == cur) {
            if let Some(&ts) = handshakes.get(cur) {
                if ts > 0 && now_epoch - ts <= CP_RELAY_STALE_SECS {
                    return Some(cur.to_string());
                }
            }
        }
    }
    select_healthy_relay_cp(cfg, handshakes, now_epoch)
}

/// Selects the freshest healthy CP public key from `cfg.cp_relay_pubkeys` given observed
/// `WireGuard` `latest-handshakes`. Falls back to the first CP when none have handshaked yet.
pub fn select_healthy_relay_cp(
    cfg: &WgInterfaceConfig,
    handshakes: &BTreeMap<String, i64>,
    now_epoch: i64,
) -> Option<String> {
    if cfg.cp_relay_pubkeys.is_empty() {
        return None;
    }
    // Prefer the first CP whose latest handshake is within CP_RELAY_STALE_SECS.
    for key in &cfg.cp_relay_pubkeys {
        if let Some(&ts) = handshakes.get(key) {
            if ts > 0 && now_epoch - ts <= CP_RELAY_STALE_SECS {
                return Some(key.clone());
            }
        }
    }
    // Otherwise pick whichever CP has the most recent non-zero handshake, or default to first.
    cfg.cp_relay_pubkeys
        .iter()
        .max_by_key(|k| handshakes.get(*k).copied().unwrap_or(0))
        .filter(|k| handshakes.get(*k).copied().unwrap_or(0) > 0)
        .cloned()
        .or_else(|| cfg.cp_relay_pubkeys.first().cloned())
}

/// Manages local lease state, offline expiry enforcement, `sshd`/`nftables` toggle, `WireGuard`
/// peer reconciliation + CP relay failover, and CP admin key sync.
pub struct LeaseReconciler {
    role: NodeRole,
    wg_ip: String,
    public_ssh_enabled: bool,
    wg_interface: String,
    wg_private_key_path: PathBuf,
    last_wg_config: Option<WgInterfaceConfig>,
    active_relay_cp: Option<String>,
    cache_path: PathBuf,
    current_version: String,
    current_k3s_version: Option<String>,
    backend: Arc<dyn SystemBackend>,
    cache: LocalLeaseCache,
}

impl LeaseReconciler {
    pub fn new(
        role: NodeRole,
        wg_ip: String,
        cache_path: PathBuf,
        current_version: String,
        backend: Arc<dyn SystemBackend>,
    ) -> Result<Self> {
        let cache = load_cache(&cache_path)?;
        let public_ssh_enabled = role == NodeRole::ControlPlane || cache.public_ssh_enabled;
        Ok(Self {
            role,
            wg_ip,
            public_ssh_enabled,
            wg_interface: "wg0".to_string(),
            wg_private_key_path: PathBuf::from("/etc/wireguard/wg0.key"),
            last_wg_config: None,
            active_relay_cp: None,
            cache_path,
            current_version,
            current_k3s_version: None,
            backend,
            cache,
        })
    }

    pub fn set_wireguard_paths(&mut self, interface: String, private_key_path: PathBuf) {
        self.wg_interface = interface;
        self.wg_private_key_path = private_key_path;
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

    pub fn read_ssh_host_pubkey(&self) -> Option<String> {
        self.backend.read_ssh_host_pubkey()
    }

    /// Returns optional member `WireGuard` peer public keys that have handshaked recently on this CP.
    pub fn seen_member_wg_keys(&self, now: DateTime<Utc>) -> Vec<String> {
        if self.role != NodeRole::ControlPlane {
            return Vec::new();
        }
        let Some(ref cfg) = self.last_wg_config else {
            return Vec::new();
        };
        let Ok(handshakes) = self.backend.wg_latest_handshakes(&self.wg_interface) else {
            return Vec::new();
        };
        let now_epoch = now.timestamp();
        cfg.peers
            .iter()
            .filter(|p| p.is_member_peer)
            .filter(|p| {
                handshakes
                    .get(&p.public_key)
                    .is_some_and(|&ts| ts > 0 && now_epoch - ts <= MEMBER_SEEN_WINDOW_SECS)
            })
            .map(|p| p.public_key.clone())
            .collect()
    }

    /// Enforces local lease expiration WITHOUT contacting the control plane.
    /// Guarantees expired leases leave no processes, sudoers, keys, accounts, open `sshd`, or open
    /// public `nftables` TCP/22 rules even when completely cut off from the control plane.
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

        // Compute remaining active leases per user so that if a privileged lease expires while
        // an unprivileged lease for the same user remains, sudoers is immediately stripped offline.
        let mut remaining_by_user: BTreeMap<String, (u32, Vec<String>, bool)> = BTreeMap::new();
        for lease in self.cache.active.values() {
            let entry = remaining_by_user
                .entry(lease.username.clone())
                .or_insert_with(|| (lease.uid, lease.ssh_public_keys.clone(), lease.privileged));
            entry.2 |= lease.privileged;
            for k in &lease.ssh_public_keys {
                if !entry.1.contains(k) {
                    entry.1.push(k.clone());
                }
            }
        }

        let mut seen_expired = BTreeSet::new();
        for (username, uid) in expired_users {
            if !seen_expired.insert(username.clone()) {
                continue;
            }
            if let Some((rem_uid, rem_keys, rem_priv)) = remaining_by_user.get(&username) {
                if let Err(e) = self
                    .backend
                    .ensure_leased_user(&username, *rem_uid, rem_keys, *rem_priv)
                {
                    warn!(user = %username, error = %e, "failed updating remaining lease privileges offline");
                }
            } else if let Err(e) = self.backend.remove_leased_user(&username, uid) {
                warn!(user = %username, error = %e, "failed removing expired leased user");
            }
        }

        let active_users: Vec<String> = remaining_by_user.keys().cloned().collect();
        self.backend.reconcile_sshd(
            self.role,
            &self.wg_ip,
            self.public_ssh_enabled,
            &active_users,
        )?;
        save_cache(&self.cache_path, &self.cache)?;
        info!(expired = ?expired_names, "enforced offline lease expiry");
        Ok(expired_names)
    }

    /// Evaluates `WireGuard` CP handshake freshness and shifts `relay_cidrs` to the next healthy CP
    /// if the active relay CP handshake has gone stale (> 45s). Works even while offline from CP-1.
    pub fn reconcile_wg_relay_failover(&mut self, now: DateTime<Utc>) -> Result<Option<String>> {
        let Some(ref base_cfg) = self.last_wg_config else {
            return Ok(None);
        };
        if base_cfg.relay_cidrs.is_empty() || base_cfg.cp_relay_pubkeys.len() <= 1 {
            return Ok(None);
        }
        let handshakes = self.backend.wg_latest_handshakes(&self.wg_interface)?;
        let chosen = select_healthy_relay_cp_sticky(
            base_cfg,
            self.active_relay_cp.as_deref(),
            &handshakes,
            now.timestamp(),
        );
        if chosen != self.active_relay_cp {
            let effective = apply_relay_failover(base_cfg, chosen.as_deref());
            self.backend.reconcile_wireguard(
                &self.wg_interface,
                &self.wg_private_key_path,
                &effective,
            )?;
            info!(
                previous = ?self.active_relay_cp,
                next = ?chosen,
                "failed over WireGuard NAT relay to healthy control plane"
            );
            self.active_relay_cp.clone_from(&chosen);
            return Ok(chosen);
        }
        Ok(None)
    }

    /// Reconciles local host state against the desired state returned by `groupcloudd`.
    pub fn reconcile_from_server(
        &mut self,
        resp: &AgentSyncResponse,
        now: DateTime<Utc>,
    ) -> Result<ReconcileDirectives> {
        self.role = resp.role;
        if !resp.tailnet_ip.is_empty() {
            self.wg_ip.clone_from(&resp.tailnet_ip);
        }
        self.public_ssh_enabled = resp.public_ssh_enabled;
        self.cache.public_ssh_enabled = resp.public_ssh_enabled;

        // Filter out any desired leases already expired by local clock or server clock.
        let effective_now = now.max(resp.server_time);
        let mut desired_map: BTreeMap<String, AgentLeaseSpec> = BTreeMap::new();
        for lease in &resp.desired_leases {
            if lease.expires_at > effective_now {
                desired_map.insert(lease.lease_name.clone(), lease.clone());
            }
        }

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

        // 2. Compute effective per-user view across all remaining desired leases.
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

        // 5. Update sshd + worker nftables lease_ssh state.
        let active_users: Vec<String> = desired_by_user.keys().cloned().collect();
        self.backend.reconcile_sshd(
            self.role,
            &self.wg_ip,
            self.public_ssh_enabled,
            &active_users,
        )?;

        // 6. On control-plane nodes, sync static gc-admin recovery keys.
        if self.role == NodeRole::ControlPlane {
            self.backend.sync_cp_admin_keys(&resp.admin_ssh_keys)?;
        }

        // 7. Persist updated lease cache to disk.
        self.cache.active = desired_map;
        save_cache(&self.cache_path, &self.cache)?;

        // 7b. Reconcile kernel WireGuard peers (+ sticky healthy CP relay selection) AFTER
        // lease teardown, sshd/nftables sync, and CP admin key sync. Log and continue on
        // WireGuard errors so a broken wg0 interface can never block immediate lease revocation.
        if let Some(ref desired_wg) = resp.wg_config {
            let handshakes = self
                .backend
                .wg_latest_handshakes(&self.wg_interface)
                .unwrap_or_default();
            let chosen = select_healthy_relay_cp_sticky(
                desired_wg,
                self.active_relay_cp.as_deref(),
                &handshakes,
                now.timestamp(),
            );
            let effective = apply_relay_failover(desired_wg, chosen.as_deref());
            if let Err(e) = self.backend.reconcile_wireguard(
                &self.wg_interface,
                &self.wg_private_key_path,
                &effective,
            ) {
                warn!(
                    interface = %self.wg_interface,
                    error = %e,
                    "WireGuard peer reconciliation failed (lease/sshd state still reconciled)"
                );
            } else {
                self.active_relay_cp = chosen;
            }
            self.last_wg_config = Some(desired_wg.clone());
        }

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
