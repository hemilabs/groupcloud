use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use groupcloud_types::{
    sha256_bytes_hex, validate_member_name, validate_ssh_public_key, validate_uid,
    validate_version_string, NodeRole,
};
use tracing::{debug, info, warn};

const MANAGED_KEYS_DIR: &str = "/etc/ssh/groupcloud_keys";
const CP_ADMIN_KEYS_FILE: &str = "/etc/ssh/groupcloud_admin_keys";
const SSHD_DROPIN_FILE: &str = "/etc/ssh/sshd_config.d/20-groupcloud-leases.conf";
const SUDOERS_DIR: &str = "/etc/sudoers.d";

/// Abstraction over host Linux user, sudoers, SSH daemon, and binary upgrade operations.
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
        tailnet_ip: &str,
        active_leased_users: &[String],
    ) -> Result<()>;

    fn sync_cp_admin_keys(&self, admin_ssh_keys: &[String]) -> Result<()>;

    fn apply_agent_upgrade(&self, binary_bytes: &[u8], expected_sha256: &str) -> Result<()>;

    fn apply_k3s_upgrade(&self, target_version: &str, install_url: &str) -> Result<()>;

    fn reboot_required(&self) -> bool;
}

/// Renders the `/etc/ssh/sshd_config.d/90-groupcloud-leases.conf` drop-in for a worker or CP node.
pub fn render_sshd_dropin(
    role: NodeRole,
    tailnet_ip: &str,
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
            Some(format!(
                "# Managed by groupcloud-agent. Do not edit.\n\
ListenAddress {tailnet_ip}\n\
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

/// Real Linux host implementation invoked by `groupcloud-agent` running as root under systemd.
#[derive(Debug, Default)]
pub struct LinuxSystemBackend {
    agent_binary_path: PathBuf,
}

impl LinuxSystemBackend {
    pub fn new(agent_binary_path: PathBuf) -> Self {
        Self { agent_binary_path }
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
    // Preserve existing ExecStart flags (e.g., --node-name, --node-ip, --flannel-iface)
    // when k3s-agent was installed via CLI flags without /etc/rancher/k3s/config.yaml.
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
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating dir {}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp.groupcloud");
    std::fs::write(&tmp, bytes).with_context(|| format!("writing temp {}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {:o} on {}", mode, tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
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
            // Verify existing UID matches expected member UID.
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

        // Write root-owned authorized_keys file so the user cannot add backdoor keys.
        std::fs::create_dir_all(MANAGED_KEYS_DIR)?;
        std::fs::set_permissions(MANAGED_KEYS_DIR, std::fs::Permissions::from_mode(0o755))?;
        let key_file = Path::new(MANAGED_KEYS_DIR).join(username);
        let key_content = normalized.join("\n") + "\n";
        atomic_write(&key_file, key_content.as_bytes(), 0o644)?;

        // Manage optional privileged sudoers drop-in.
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
        // 1. Terminate all running processes for this user.
        let _ = run_cmd("loginctl", &["terminate-user", username]);
        let _ = run_cmd("pkill", &["-9", "-u", &uid_str]);

        // 2. Remove sudoers rule and managed SSH keys.
        let sudoers_file = Path::new(SUDOERS_DIR).join(format!("groupcloud-{username}"));
        if sudoers_file.exists() {
            let _ = std::fs::remove_file(&sudoers_file);
        }
        let key_file = Path::new(MANAGED_KEYS_DIR).join(username);
        if key_file.exists() {
            let _ = std::fs::remove_file(&key_file);
        }

        // 3. Delete Linux account, home directory, and group.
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

        // 4. Clean local scratch/tmp files owned by this UID (never touching shared filesystems).
        for tmp_dir in ["/tmp", "/var/tmp", "/dev/shm"] {
            cleanup_tmp_owned_by(Path::new(tmp_dir), uid);
        }

        info!(user = %username, uid, "wiped expired/released leased user");
        Ok(())
    }

    fn reconcile_sshd(
        &self,
        role: NodeRole,
        tailnet_ip: &str,
        active_leased_users: &[String],
    ) -> Result<()> {
        let dropin_path = Path::new(SSHD_DROPIN_FILE);
        match render_sshd_dropin(role, tailnet_ip, active_leased_users) {
            None => {
                // Worker with 0 active leases: stop/disable ssh.socket and ssh.service separately
                // (passing alias `sshd.service` together causes `systemctl disable` to abort!).
                if dropin_path.exists() {
                    let _ = std::fs::remove_file(dropin_path);
                }
                let _ = run_cmd("systemctl", &["stop", "ssh.socket"]);
                let _ = run_cmd("systemctl", &["disable", "ssh.socket"]);
                let _ = run_cmd("systemctl", &["stop", "ssh.service"]);
                let _ = run_cmd("systemctl", &["disable", "ssh.service"]);
                let _ = run_cmd("pkill", &["-x", "sshd"]);
                debug!("worker has no active leases; ensured sshd is stopped");
            }
            Some(content) => {
                let changed = std::fs::read_to_string(dropin_path)
                    .map_or(true, |existing| existing != content);
                let is_active = run_cmd("systemctl", &["is-active", "--quiet", "ssh.service"])
                    .is_ok_and(|o| o.status.success());

                // Fast path: nothing changed and sshd is already running — never disturb ssh.socket
                // (on Ubuntu 24.04 `ssh.socket` has RequiredBy=ssh.service, so stopping it can tear
                // down an active ssh.service).
                if !changed && is_active {
                    return Ok(());
                }

                if changed {
                    atomic_write(dropin_path, content.as_bytes(), 0o644)?;
                }

                if !is_active && role == NodeRole::Worker {
                    // Ensure ssh.socket is stopped/disabled before starting ssh.service on a worker
                    // so sshd binds only ListenAddress <tailnet_ip>.
                    let _ = run_cmd("systemctl", &["stop", "ssh.socket"]);
                    let _ = run_cmd("systemctl", &["disable", "ssh.socket"]);
                }

                // Ensure privilege separation directory exists before `sshd -t` (required on Ubuntu 24.04).
                std::fs::create_dir_all("/run/sshd")?;
                std::fs::set_permissions("/run/sshd", std::fs::Permissions::from_mode(0o755))?;

                // Validate sshd configuration before reload/start.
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
                        // Recover from an orphaned sshd listener left in ssh.service's cgroup
                        // (e.g. after a systemd daemon-reload desync): terminating only ssh.service's
                        // cgroup leaves active user sessions in session-*.scope untouched, and
                        // recreating /run/sshd repairs RuntimeDirectory=sshd cleanup from the failed start.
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
            // Never wipe the static recovery keys file on an empty list.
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

        // Stage the downloaded installer inside a root-only 0700 runtime directory (never /tmp)
        // so unprivileged leased users cannot tamper with or symlink-race the script.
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
    pub cp_admin_keys: Vec<String>,
    pub upgraded_sha256: Option<String>,
    pub upgraded_k3s_version: Option<String>,
    pub upgraded_k3s_install_url: Option<String>,
    pub reboot_required: bool,
}

/// In-memory OS backend for deterministic unit testing of lease lifecycle & offline cleanup.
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

    pub fn snapshot(&self) -> MockOsState {
        let guard = self.state.lock().expect("lock");
        MockOsState {
            users: guard.users.clone(),
            removed_users: guard.removed_users.clone(),
            sshd_running: guard.sshd_running,
            sshd_dropin: guard.sshd_dropin.clone(),
            cp_admin_keys: guard.cp_admin_keys.clone(),
            upgraded_sha256: guard.upgraded_sha256.clone(),
            upgraded_k3s_version: guard.upgraded_k3s_version.clone(),
            upgraded_k3s_install_url: guard.upgraded_k3s_install_url.clone(),
            reboot_required: guard.reboot_required,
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
        tailnet_ip: &str,
        active_leased_users: &[String],
    ) -> Result<()> {
        let mut st = self.state.lock().expect("lock");
        st.sshd_dropin = render_sshd_dropin(role, tailnet_ip, active_leased_users);
        st.sshd_running = st.sshd_dropin.is_some();
        Ok(())
    }

    fn sync_cp_admin_keys(&self, admin_ssh_keys: &[String]) -> Result<()> {
        if admin_ssh_keys.is_empty() {
            return Ok(());
        }
        self.state.lock().expect("lock").cp_admin_keys = admin_ssh_keys.to_vec();
        Ok(())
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
