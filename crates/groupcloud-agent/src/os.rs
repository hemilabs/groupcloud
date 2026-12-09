use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use groupcloud_types::{
    sha256_bytes_hex, validate_member_name, validate_ssh_public_key, validate_uid,
    validate_version_string, NodeRole, WgInterfaceConfig,
};
use groupcloud_wg::render_wg_syncconf;
use tracing::{debug, info, warn};

const MANAGED_KEYS_DIR: &str = "/etc/ssh/groupcloud_keys";
const CP_ADMIN_KEYS_FILE: &str = "/etc/ssh/groupcloud_admin_keys";
const SSHD_DROPIN_FILE: &str = "/etc/ssh/sshd_config.d/20-groupcloud-leases.conf";
const SUDOERS_DIR: &str = "/etc/sudoers.d";
const HOST_ED25519_PUBKEY_PATH: &str = "/etc/ssh/ssh_host_ed25519_key.pub";

/// Abstraction over host Linux user, sudoers, SSH daemon, `nftables`, `WireGuard`, and upgrade operations.
pub trait SystemBackend: Send + Sync {
    fn ensure_leased_user(
        &self,
        username: &str,
        uid: u32,
        ssh_public_keys: &[String],
        privileged: bool,
    ) -> Result<()>;

    fn remove_leased_user(&self, username: &str, uid: u32) -> Result<()>;

    fn reconcile_sshd(
        &self,
        role: NodeRole,
        wg_ip: &str,
        public_ssh_enabled: bool,
        active_leased_users: &[String],
    ) -> Result<()>;

    fn sync_cp_admin_keys(&self, admin_ssh_keys: &[String]) -> Result<()>;

    fn reconcile_wireguard(
        &self,
        interface: &str,
        private_key_path: &Path,
        cfg: &WgInterfaceConfig,
    ) -> Result<()>;

    fn wg_latest_handshakes(&self, interface: &str) -> Result<BTreeMap<String, i64>>;

    fn read_ssh_host_pubkey(&self) -> Option<String>;

    fn apply_agent_upgrade(&self, binary_bytes: &[u8], expected_sha256: &str) -> Result<()>;

    fn apply_k3s_upgrade(&self, target_version: &str, install_url: &str) -> Result<()>;

    fn reboot_required(&self) -> bool;
}

/// Renders the `/etc/ssh/sshd_config.d/20-groupcloud-leases.conf` drop-in for a worker or CP node.
pub fn render_sshd_dropin(
    role: NodeRole,
    wg_ip: &str,
    public_ssh_enabled: bool,
    active_leased_users: &[String],
) -> Option<String> {
    let mut users: Vec<&str> = active_leased_users.iter().map(String::as_str).collect();
    users.sort_unstable();
    users.dedup();

    match role {
        NodeRole::Worker => {
            if users.is_empty() {
                return None;
            }
            let allow_list = users.join(" ");
            let listen_line = if public_ssh_enabled {
                "ListenAddress 0.0.0.0\n".to_string()
            } else {
                format!("ListenAddress {wg_ip}\n")
            };
            Some(format!(
                "# Managed by groupcloud-agent. Do not edit.\n\
{listen_line}\
PermitRootLogin no\n\
PasswordAuthentication no\n\
KbdInteractiveAuthentication no\n\
PubkeyAuthentication yes\n\
AuthorizedKeysFile {MANAGED_KEYS_DIR}/%u\n\
AllowUsers {allow_list}\n"
            ))
        }
        NodeRole::ControlPlane => {
            let mut allow = vec!["groupcloud", "gc-admin"];
            allow.extend(users.iter().copied());
            let allow_list = allow.join(" ");
            let match_block = if users.is_empty() {
                String::new()
            } else {
                let lease_csv = users.join(",");
                format!(
                    "\nMatch User {lease_csv}\n\
    AuthorizedKeysFile {MANAGED_KEYS_DIR}/%u\n\
    AllowTcpForwarding yes\n\
    PermitTTY yes\n"
                )
            };
            Some(format!(
                "# Managed by groupcloud-agent. Do not edit.\n\
AllowUsers {allow_list}\n{match_block}"
            ))
        }
    }
}

/// Parses `wg show <iface> latest-handshakes` output into `<pubkey> -> unix_timestamp`.
pub fn parse_wg_latest_handshakes(stdout: &str) -> BTreeMap<String, i64> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pk), Some(ts_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let Ok(ts) = ts_str.parse::<i64>() {
            map.insert(pk.to_string(), ts);
        }
    }
    map
}

/// Installs Linux kernel routes via `ip route replace <cidr> dev <interface>` for every peer
/// `AllowedIPs` entry whose IPv4 `/16` prefix differs from the local interface's `/16` subnet
/// (e.g. optional member `WireGuard` subnet `10.201.0.0/16` or member `/32` peers).
fn ensure_wg_peer_routes(interface: &str, local_wg_ip: &str, cfg: &WgInterfaceConfig) {
    let local_prefix: Option<[u8; 2]> = local_wg_ip
        .parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|ip| [ip.octets()[0], ip.octets()[1]]);
    let mut seen = std::collections::BTreeSet::new();
    for peer in &cfg.peers {
        for cidr in &peer.allowed_ips {
            let trimmed = cidr.trim();
            let Some((ip_part, prefix_part)) = trimmed.split_once('/') else {
                continue;
            };
            let Ok(ip) = ip_part.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            let Ok(prefix) = prefix_part.parse::<u8>() else {
                continue;
            };
            if prefix == 0 || prefix > 32 {
                continue;
            }
            if local_prefix == Some([ip.octets()[0], ip.octets()[1]]) && prefix >= 16 {
                continue;
            }
            if seen.insert(trimmed.to_string()) {
                match run_cmd("ip", &["route", "replace", trimmed, "dev", interface]) {
                    Ok(out) if !out.status.success() => {
                        warn!(
                            cidr = %trimmed,
                            interface = %interface,
                            stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                            "ip route replace failed for WireGuard peer CIDR"
                        );
                    }
                    Err(e) => {
                        debug!(error = %e, cidr = %trimmed, "ip command unavailable for wg route");
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Checks whether the live kernel `WireGuard` interface currently has the exact desired
/// peer public keys and `AllowedIPs` sets. Returns `false` if `wg0` restarted and dropped
/// peers (e.g. after an Ansible run or manual restart) so `reconcile_wireguard` immediately
/// re-applies `wg syncconf` instead of trusting a stale in-memory cache.
fn live_wg_matches_desired(interface: &str, cfg: &WgInterfaceConfig) -> bool {
    let Ok(out) = run_cmd("wg", &["show", interface, "allowed-ips"]) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let mut live: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let Some(pk) = parts.next() else {
            continue;
        };
        let ips: std::collections::BTreeSet<String> = parts
            .filter(|s| *s != "(none)")
            .map(str::to_string)
            .collect();
        live.insert(pk.to_string(), ips);
    }
    let mut desired: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    for peer in &cfg.peers {
        let ips: std::collections::BTreeSet<String> = peer
            .allowed_ips
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        desired.insert(peer.public_key.clone(), ips);
    }
    live == desired
}

/// Real Linux host implementation invoked by `groupcloud-agent` running as root under systemd.
#[derive(Debug, Default)]
pub struct LinuxSystemBackend {
    agent_binary_path: PathBuf,
    last_wg_syncconf: Mutex<Option<String>>,
}

impl LinuxSystemBackend {
    pub fn new(agent_binary_path: PathBuf) -> Self {
        Self {
            agent_binary_path,
            last_wg_syncconf: Mutex::new(None),
        }
    }
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn validate_install_url(url: &str) -> Result<&str> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        bail!("invalid k3s install URL '{url}'");
    }
    Ok(trimmed)
}

fn parse_env_file(path: &Path) -> Vec<(String, String)> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut vars = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if key.starts_with("K3S_") {
                let val = v.trim().trim_matches('\'').trim_matches('"');
                vars.push((key.to_string(), val.to_string()));
            }
        }
    }
    vars
}

fn detect_k3s_exec_args() -> (String, Vec<(String, String)>) {
    if Path::new("/etc/systemd/system/k3s.service").exists() {
        return (
            "server".to_string(),
            parse_env_file(Path::new("/etc/systemd/system/k3s.service.env")),
        );
    }
    let env_vars = parse_env_file(Path::new("/etc/systemd/system/k3s-agent.service.env"));
    if Path::new("/etc/rancher/k3s/config.yaml").exists() {
        return ("agent".to_string(), env_vars);
    }
    if let Ok(unit) = std::fs::read_to_string("/etc/systemd/system/k3s-agent.service") {
        let mut flags = Vec::new();
        for line in unit.lines() {
            let trimmed = line.trim().trim_end_matches('\\').trim();
            if trimmed.starts_with("'--")
                || trimmed.starts_with("\"--")
                || trimmed.starts_with("--")
            {
                let unquoted = trimmed.trim_matches('\'').trim_matches('"');
                flags.push(unquoted.to_string());
            }
        }
        if !flags.is_empty() {
            return (format!("agent {}", flags.join(" ")), env_vars);
        }
    }
    ("agent".to_string(), env_vars)
}

fn run_cmd(prog: &str, args: &[&str]) -> Result<std::process::Output> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .with_context(|| format!("spawning {prog} {args:?}"))?;
    Ok(out)
}

fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating dir {}", parent.display()))?;
    }
    let suffix = &groupcloud_types::generate_secret_token()[..16];
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("groupcloud");
    let tmp = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".{file_name}.{suffix}.tmp"));
    let guard = TempFileGuard::new(tmp.clone());
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("creating temp {}", tmp.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("writing temp {}", tmp.display()))?;
    f.sync_all()
        .with_context(|| format!("syncing temp {}", tmp.display()))?;
    drop(f);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    std::mem::forget(guard);
    Ok(())
}

fn user_exists(username: &str) -> bool {
    run_cmd("id", &["-u", username]).is_ok_and(|o| o.status.success())
}

fn group_exists(group: &str) -> bool {
    run_cmd("getent", &["group", group]).is_ok_and(|o| o.status.success())
}

fn cleanup_tmp_owned_by(dir: &Path, uid: u32) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.uid() == uid {
            if meta.is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// Opens or closes the dedicated `nftables` `lease_ssh` chain on workers so public TCP/22 is
/// ONLY reachable while active public-IP leases exist. Checks current chain contents first so
/// healthy sync ticks do not flush and reset the rate-limit token bucket every 10 seconds.
fn reconcile_worker_lease_ssh_nft(open_public_ssh: bool) {
    let list = run_cmd(
        "nft",
        &["list", "chain", "inet", "groupcloud_filter", "lease_ssh"],
    );
    match list {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let has_rule = stdout.contains("tcp dport 22");
            if open_public_ssh == has_rule {
                return;
            }
        }
        Err(e) => {
            debug!(error = %e, "nft command unavailable; skipping lease_ssh chain sync");
            return;
        }
        Ok(_) => {}
    }

    let flush = run_cmd(
        "nft",
        &["flush", "chain", "inet", "groupcloud_filter", "lease_ssh"],
    );
    if let Err(e) = flush {
        debug!(error = %e, "nft command unavailable; skipping lease_ssh chain sync");
        return;
    }
    if open_public_ssh {
        let add = run_cmd(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                "groupcloud_filter",
                "lease_ssh",
                "tcp",
                "dport",
                "22",
                "ct",
                "state",
                "new",
                "limit",
                "rate",
                "15/minute",
                "burst",
                "30",
                "packets",
                "accept",
            ],
        );
        match add {
            Ok(out) if !out.status.success() => {
                warn!(
                    stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                    "nft add lease_ssh rule failed"
                );
            }
            Err(e) => warn!(error = %e, "failed adding lease_ssh nft rule"),
            _ => {}
        }
    }
}

impl SystemBackend for LinuxSystemBackend {
    fn ensure_leased_user(
        &self,
        username: &str,
        uid: u32,
        ssh_public_keys: &[String],
        privileged: bool,
    ) -> Result<()> {
        validate_member_name(username)?;
        validate_uid(uid)?;
        let mut normalized = Vec::with_capacity(ssh_public_keys.len());
        for raw in ssh_public_keys {
            normalized.push(validate_ssh_public_key(raw)?);
        }

        let uid_str = uid.to_string();
        if !group_exists(username) {
            let out = run_cmd("groupadd", &["--gid", &uid_str, username])?;
            if !out.status.success() {
                bail!(
                    "groupadd failed for {username}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
        if user_exists(username) {
            let out = run_cmd("id", &["-u", username])?;
            let current_uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if current_uid != uid_str {
                bail!("existing user {username} has UID {current_uid}, expected {uid}");
            }
        } else {
            let out = run_cmd(
                "useradd",
                &[
                    "--uid",
                    &uid_str,
                    "--gid",
                    &uid_str,
                    "--create-home",
                    "--shell",
                    "/bin/bash",
                    username,
                ],
            )?;
            if !out.status.success() {
                bail!(
                    "useradd failed for {username}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            info!(user = %username, uid, "created leased user account");
        }

        std::fs::create_dir_all(MANAGED_KEYS_DIR)?;
        std::fs::set_permissions(MANAGED_KEYS_DIR, std::fs::Permissions::from_mode(0o755))?;
        let key_file = Path::new(MANAGED_KEYS_DIR).join(username);
        let key_content = normalized.join("\n") + "\n";
        atomic_write(&key_file, key_content.as_bytes(), 0o644)?;

        let sudoers_file = Path::new(SUDOERS_DIR).join(format!("groupcloud-{username}"));
        if privileged {
            let rule = format!("{username} ALL=(ALL) NOPASSWD: ALL\n");
            atomic_write(&sudoers_file, rule.as_bytes(), 0o440)?;
        } else if sudoers_file.exists() {
            let _ = std::fs::remove_file(&sudoers_file);
        }

        Ok(())
    }

    fn remove_leased_user(&self, username: &str, uid: u32) -> Result<()> {
        validate_member_name(username)?;
        validate_uid(uid)?;

        let uid_str = uid.to_string();
        let _ = run_cmd("loginctl", &["terminate-user", username]);
        let _ = run_cmd("pkill", &["-9", "-u", &uid_str]);

        let sudoers_file = Path::new(SUDOERS_DIR).join(format!("groupcloud-{username}"));
        if sudoers_file.exists() {
            let _ = std::fs::remove_file(&sudoers_file);
        }
        let key_file = Path::new(MANAGED_KEYS_DIR).join(username);
        if key_file.exists() {
            let _ = std::fs::remove_file(&key_file);
        }

        if user_exists(username) {
            let out = run_cmd("userdel", &["--force", "--remove", username])?;
            if !out.status.success() {
                warn!(
                    user = %username,
                    stderr = %String::from_utf8_lossy(&out.stderr),
                    "userdel returned non-zero"
                );
            }
        }
        if group_exists(username) {
            let _ = run_cmd("groupdel", &[username]);
        }

        for tmp_dir in ["/tmp", "/var/tmp", "/dev/shm"] {
            cleanup_tmp_owned_by(Path::new(tmp_dir), uid);
        }

        info!(user = %username, uid, "wiped expired/released leased user");
        Ok(())
    }

    fn reconcile_sshd(
        &self,
        role: NodeRole,
        wg_ip: &str,
        public_ssh_enabled: bool,
        active_leased_users: &[String],
    ) -> Result<()> {
        let dropin_path = Path::new(SSHD_DROPIN_FILE);
        match render_sshd_dropin(role, wg_ip, public_ssh_enabled, active_leased_users) {
            None => {
                // Worker with 0 active leases: close public lease_ssh firewall rule AND stop sshd.
                reconcile_worker_lease_ssh_nft(false);
                if dropin_path.exists() {
                    let _ = std::fs::remove_file(dropin_path);
                }
                let _ = run_cmd("systemctl", &["stop", "ssh.socket"]);
                let _ = run_cmd("systemctl", &["disable", "ssh.socket"]);
                let _ = run_cmd("systemctl", &["stop", "ssh.service"]);
                let _ = run_cmd("systemctl", &["disable", "ssh.service"]);
                let _ = run_cmd("pkill", &["-x", "sshd"]);
                debug!("worker has no active leases; ensured sshd stopped and port 22 closed");
            }
            Some(content) => {
                if role == NodeRole::Worker {
                    reconcile_worker_lease_ssh_nft(public_ssh_enabled);
                }

                let changed = std::fs::read_to_string(dropin_path)
                    .map_or(true, |existing| existing != content);
                let is_active = run_cmd("systemctl", &["is-active", "--quiet", "ssh.service"])
                    .is_ok_and(|o| o.status.success());

                if !changed && is_active {
                    return Ok(());
                }

                if changed {
                    atomic_write(dropin_path, content.as_bytes(), 0o644)?;
                }

                if !is_active && role == NodeRole::Worker {
                    let _ = run_cmd("systemctl", &["stop", "ssh.socket"]);
                    let _ = run_cmd("systemctl", &["disable", "ssh.socket"]);
                }

                std::fs::create_dir_all("/run/sshd")?;
                std::fs::set_permissions("/run/sshd", std::fs::Permissions::from_mode(0o755))?;

                let check = run_cmd("sshd", &["-t"])?;
                if !check.status.success() {
                    bail!(
                        "sshd -t config check failed: {}",
                        String::from_utf8_lossy(&check.stderr)
                    );
                }

                let started_ok = if is_active {
                    let reload = run_cmd("systemctl", &["reload", "ssh.service"])?;
                    if !reload.status.success() {
                        warn!(
                            stderr = %String::from_utf8_lossy(&reload.stderr).trim(),
                            "systemctl reload ssh.service failed; falling back to start"
                        );
                    }
                    reload.status.success()
                } else {
                    false
                };

                if !started_ok {
                    let start = run_cmd("systemctl", &["start", "ssh.service"])?;
                    if !start.status.success() {
                        warn!(
                            stderr = %String::from_utf8_lossy(&start.stderr).trim(),
                            "systemctl start ssh.service failed; clearing orphaned ssh.service cgroup and retrying"
                        );
                        let _ = run_cmd(
                            "systemctl",
                            &["kill", "--kill-who=all", "--signal=SIGTERM", "ssh.service"],
                        );
                        let _ = run_cmd("systemctl", &["reset-failed", "ssh.service"]);
                        std::thread::sleep(std::time::Duration::from_millis(250));
                        std::fs::create_dir_all("/run/sshd")?;
                        std::fs::set_permissions(
                            "/run/sshd",
                            std::fs::Permissions::from_mode(0o755),
                        )?;
                        let retry = run_cmd("systemctl", &["start", "ssh.service"])?;
                        if !retry.status.success() {
                            bail!(
                                "systemctl start ssh.service failed after recovery: {}",
                                String::from_utf8_lossy(&retry.stderr).trim()
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn sync_cp_admin_keys(&self, admin_ssh_keys: &[String]) -> Result<()> {
        if admin_ssh_keys.is_empty() {
            return Ok(());
        }
        let mut normalized = Vec::with_capacity(admin_ssh_keys.len());
        for raw in admin_ssh_keys {
            if let Ok(norm) = validate_ssh_public_key(raw) {
                normalized.push(norm);
            }
        }
        if normalized.is_empty() {
            return Ok(());
        }
        normalized.sort();
        normalized.dedup();
        let content = normalized.join("\n") + "\n";
        let path = Path::new(CP_ADMIN_KEYS_FILE);
        if std::fs::read_to_string(path).map_or(true, |cur| cur != content) {
            atomic_write(path, content.as_bytes(), 0o644)?;
            info!(
                count = normalized.len(),
                "synced static gc-admin recovery keys"
            );
        }
        Ok(())
    }

    fn reconcile_wireguard(
        &self,
        interface: &str,
        private_key_path: &Path,
        cfg: &WgInterfaceConfig,
    ) -> Result<()> {
        if !private_key_path.exists() {
            debug!(path = %private_key_path.display(), "WireGuard private key not present; skipping wg syncconf");
            return Ok(());
        }
        let private_key = std::fs::read_to_string(private_key_path)
            .with_context(|| format!("reading WireGuard key {}", private_key_path.display()))?;
        let rendered = render_wg_syncconf(&private_key, cfg);

        {
            let guard = self.last_wg_syncconf.lock().expect("wg lock");
            if guard.as_deref() == Some(rendered.as_str())
                && live_wg_matches_desired(interface, cfg)
            {
                return Ok(());
            }
        }

        // Write temp syncconf file atomically (0600) in root-only runtime dir (0700) and apply via `wg syncconf`.
        let stage_dir = Path::new("/run/groupcloud-agent");
        std::fs::create_dir_all(stage_dir)?;
        std::fs::set_permissions(stage_dir, std::fs::Permissions::from_mode(0o700))?;
        let tmp_conf = stage_dir.join(format!("{interface}-sync.conf"));
        let _guard = TempFileGuard::new(tmp_conf.clone());
        atomic_write(&tmp_conf, rendered.as_bytes(), 0o600)?;

        let tmp_str = tmp_conf
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF8 temp WireGuard path"))?;
        let out = run_cmd("wg", &["syncconf", interface, tmp_str])?;
        if !out.status.success() {
            bail!(
                "wg syncconf {interface} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }

        // Ensure Linux kernel routes exist for any peer AllowedIPs outside the local /16
        // interface subnet (e.g. optional member WireGuard 10.201.0.0/16 or 10.201.0.x/32),
        // because `wg syncconf` does not update kernel routing tables.
        ensure_wg_peer_routes(interface, &cfg.wg_ip, cfg);

        // Also persist `/etc/wireguard/<interface>.conf` with `Address` + `MTU` so reboots retain peers.
        let wg_quick_conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/16\nListenPort = {}\nMTU = 1380\n{}",
            private_key.trim(),
            cfg.wg_ip,
            cfg.listen_port,
            rendered
                .split_once("\n[Peer]")
                .map_or(String::new(), |(_, rest)| format!("\n[Peer]{rest}"))
        );
        let persist_path = Path::new("/etc/wireguard").join(format!("{interface}.conf"));
        if let Err(e) = atomic_write(&persist_path, wg_quick_conf.as_bytes(), 0o600) {
            warn!(path = %persist_path.display(), error = %e, "failed persisting wg-quick config");
        }

        *self.last_wg_syncconf.lock().expect("wg lock") = Some(rendered);
        info!(interface = %interface, peers = cfg.peers.len(), "reconciled kernel WireGuard peers");
        Ok(())
    }

    fn wg_latest_handshakes(&self, interface: &str) -> Result<BTreeMap<String, i64>> {
        let out = run_cmd("wg", &["show", interface, "latest-handshakes"])?;
        if !out.status.success() {
            return Ok(BTreeMap::new());
        }
        Ok(parse_wg_latest_handshakes(&String::from_utf8_lossy(
            &out.stdout,
        )))
    }

    fn read_ssh_host_pubkey(&self) -> Option<String> {
        let raw = std::fs::read_to_string(HOST_ED25519_PUBKEY_PATH).ok()?;
        validate_ssh_public_key(&raw).ok()
    }

    fn apply_agent_upgrade(&self, binary_bytes: &[u8], expected_sha256: &str) -> Result<()> {
        let actual = sha256_bytes_hex(binary_bytes);
        if actual != expected_sha256 {
            bail!("agent upgrade SHA-256 mismatch: expected {expected_sha256}, got {actual}");
        }
        atomic_write(&self.agent_binary_path, binary_bytes, 0o755)?;
        info!(path = %self.agent_binary_path.display(), "applied verified groupcloud-agent upgrade");
        Ok(())
    }

    fn apply_k3s_upgrade(&self, target_version: &str, install_url: &str) -> Result<()> {
        let version = validate_version_string(target_version)?;
        let url = validate_install_url(install_url)?;

        let stage_dir = Path::new("/run/groupcloud-agent");
        std::fs::create_dir_all(stage_dir)
            .with_context(|| format!("creating {}", stage_dir.display()))?;
        std::fs::set_permissions(stage_dir, std::fs::Permissions::from_mode(0o700))?;
        let tmp_script = stage_dir.join(format!("k3s-install-{}.sh", std::process::id()));
        let _guard = TempFileGuard::new(tmp_script.clone());

        let tmp_str = tmp_script
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF8 temp script path"))?;
        let dl = run_cmd("curl", &["-fsSL", url, "-o", tmp_str])?;
        if !dl.status.success() {
            bail!(
                "downloading k3s installer from {url} failed: {}",
                String::from_utf8_lossy(&dl.stderr)
            );
        }
        std::fs::set_permissions(&tmp_script, std::fs::Permissions::from_mode(0o700))?;

        let (k3s_exec, extra_env) = detect_k3s_exec_args();
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(&tmp_script)
            .env("INSTALL_K3S_VERSION", &version)
            .env("INSTALL_K3S_SKIP_START", "false")
            .env("INSTALL_K3S_EXEC", &k3s_exec);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let out = cmd
            .output()
            .with_context(|| format!("running k3s installer for version {version}"))?;
        if !out.status.success() {
            bail!(
                "k3s upgrade to {version} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        info!(version = %version, exec = %k3s_exec, "applied pinned k3s upgrade");
        Ok(())
    }

    fn reboot_required(&self) -> bool {
        Path::new("/var/run/reboot-required").exists()
    }
}

/// Recorded user state in `MockSystemBackend`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockUserState {
    pub uid: u32,
    pub ssh_public_keys: Vec<String>,
    pub privileged: bool,
}

#[derive(Debug, Default)]
pub struct MockOsState {
    pub users: BTreeMap<String, MockUserState>,
    pub removed_users: Vec<String>,
    pub sshd_running: bool,
    pub sshd_dropin: Option<String>,
    pub public_ssh_nft_open: bool,
    pub cp_admin_keys: Vec<String>,
    pub wg_config: Option<WgInterfaceConfig>,
    pub wg_handshakes: BTreeMap<String, i64>,
    pub ssh_host_pubkey: Option<String>,
    pub upgraded_sha256: Option<String>,
    pub upgraded_k3s_version: Option<String>,
    pub upgraded_k3s_install_url: Option<String>,
    pub reboot_required: bool,
    pub fail_wg: bool,
}

/// In-memory OS backend for deterministic unit testing of lease, `nftables`, and `WireGuard` reconciliation.
#[derive(Debug, Default, Clone)]
pub struct MockSystemBackend {
    state: Arc<Mutex<MockOsState>>,
}

impl MockSystemBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_reboot_required(&self, required: bool) {
        self.state.lock().expect("lock").reboot_required = required;
    }

    pub fn set_wg_handshakes(&self, handshakes: BTreeMap<String, i64>) {
        self.state.lock().expect("lock").wg_handshakes = handshakes;
    }

    pub fn set_ssh_host_pubkey(&self, pubkey: Option<String>) {
        self.state.lock().expect("lock").ssh_host_pubkey = pubkey;
    }

    pub fn set_fail_wg(&self, fail: bool) {
        self.state.lock().expect("lock").fail_wg = fail;
    }

    pub fn snapshot(&self) -> MockOsState {
        let guard = self.state.lock().expect("lock");
        MockOsState {
            users: guard.users.clone(),
            removed_users: guard.removed_users.clone(),
            sshd_running: guard.sshd_running,
            sshd_dropin: guard.sshd_dropin.clone(),
            public_ssh_nft_open: guard.public_ssh_nft_open,
            cp_admin_keys: guard.cp_admin_keys.clone(),
            wg_config: guard.wg_config.clone(),
            wg_handshakes: guard.wg_handshakes.clone(),
            ssh_host_pubkey: guard.ssh_host_pubkey.clone(),
            upgraded_sha256: guard.upgraded_sha256.clone(),
            upgraded_k3s_version: guard.upgraded_k3s_version.clone(),
            upgraded_k3s_install_url: guard.upgraded_k3s_install_url.clone(),
            reboot_required: guard.reboot_required,
            fail_wg: guard.fail_wg,
        }
    }
}

impl SystemBackend for MockSystemBackend {
    fn ensure_leased_user(
        &self,
        username: &str,
        uid: u32,
        ssh_public_keys: &[String],
        privileged: bool,
    ) -> Result<()> {
        validate_member_name(username)?;
        validate_uid(uid)?;
        let mut norm = Vec::with_capacity(ssh_public_keys.len());
        for k in ssh_public_keys {
            norm.push(validate_ssh_public_key(k)?);
        }
        self.state.lock().expect("lock").users.insert(
            username.to_string(),
            MockUserState {
                uid,
                ssh_public_keys: norm,
                privileged,
            },
        );
        Ok(())
    }

    fn remove_leased_user(&self, username: &str, _uid: u32) -> Result<()> {
        let mut st = self.state.lock().expect("lock");
        st.users.remove(username);
        st.removed_users.push(username.to_string());
        Ok(())
    }

    fn reconcile_sshd(
        &self,
        role: NodeRole,
        wg_ip: &str,
        public_ssh_enabled: bool,
        active_leased_users: &[String],
    ) -> Result<()> {
        let mut st = self.state.lock().expect("lock");
        st.sshd_dropin = render_sshd_dropin(role, wg_ip, public_ssh_enabled, active_leased_users);
        st.sshd_running = st.sshd_dropin.is_some();
        st.public_ssh_nft_open = match role {
            NodeRole::ControlPlane => true,
            NodeRole::Worker => st.sshd_running && public_ssh_enabled,
        };
        Ok(())
    }

    fn sync_cp_admin_keys(&self, admin_ssh_keys: &[String]) -> Result<()> {
        if admin_ssh_keys.is_empty() {
            return Ok(());
        }
        self.state.lock().expect("lock").cp_admin_keys = admin_ssh_keys.to_vec();
        Ok(())
    }

    fn reconcile_wireguard(
        &self,
        _interface: &str,
        _private_key_path: &Path,
        cfg: &WgInterfaceConfig,
    ) -> Result<()> {
        let mut st = self.state.lock().expect("lock");
        if st.fail_wg {
            bail!("simulated WireGuard syncconf failure");
        }
        st.wg_config = Some(cfg.clone());
        Ok(())
    }

    fn wg_latest_handshakes(&self, _interface: &str) -> Result<BTreeMap<String, i64>> {
        Ok(self.state.lock().expect("lock").wg_handshakes.clone())
    }

    fn read_ssh_host_pubkey(&self) -> Option<String> {
        self.state.lock().expect("lock").ssh_host_pubkey.clone()
    }

    fn apply_agent_upgrade(&self, binary_bytes: &[u8], expected_sha256: &str) -> Result<()> {
        let actual = sha256_bytes_hex(binary_bytes);
        if actual != expected_sha256 {
            bail!("SHA-256 mismatch: expected {expected_sha256}, got {actual}");
        }
        self.state.lock().expect("lock").upgraded_sha256 = Some(actual);
        Ok(())
    }

    fn apply_k3s_upgrade(&self, target_version: &str, install_url: &str) -> Result<()> {
        let version = validate_version_string(target_version)?;
        let url = validate_install_url(install_url)?;
        let mut st = self.state.lock().expect("lock");
        st.upgraded_k3s_version = Some(version);
        st.upgraded_k3s_install_url = Some(url.to_string());
        Ok(())
    }

    fn reboot_required(&self) -> bool {
        self.state.lock().expect("lock").reboot_required
    }
}
