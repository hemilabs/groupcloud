//! Zero-Ansible cluster bootstrap (`gcl clu init` and `gcl clu finish`, 100% native `WireGuard`).
//!
//! Two-stage flow keeping long-lived secrets out of cloud-init:
//! 1. `gcl clu init` emits a zipfile containing a secret-free Stage-1 cloud-init
//!    script (`cloud-init.sh`) + `README.txt` and saves non-secret pending state
//!    locally (`~/.config/groupcloud/pending-cluster.json`).
//! 2. `gcl clu finish <user@host>` connects over plain `ssh`, configures kernel
//!    `WireGuard` (`wg0`), installs k3s + `groupcloudd` + `groupcloud-agent`, verifies
//!    `groupcloud@<host>` SSH gateway connectivity **before** locking vendor accounts,
//!    applies hardened `sshd` + `nftables`, and writes local CLI config + kubeconfig.

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use groupcloud_types::{
    validate_member_name, validate_node_name, validate_site_name, validate_ssh_public_key,
    CpGatewayEndpoint, GatewayRequest, GatewayResponse, DEFAULT_MEMBER_WG_SUBNET,
    DEFAULT_NODE_WG_SUBNET, DEFAULT_STALE_DEVICE_DAYS, DEFAULT_WG_PORT,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::config::CliConfig;
use crate::ssh::send_gateway_rpc;
use crate::zipfile::{write_zip_file, ZipEntry};

pub const CP_PREP_TEMPLATE: &str = include_str!("../../../scripts/cp-prep.sh.tmpl");
pub const CP_FINISH_SCRIPT: &str = include_str!("../../../scripts/cp-finish.sh.tmpl");

pub const DEFAULT_RELEASE_BASE_URL: &str =
    "https://github.com/hemilabs/groupcloud/releases/latest/download";
pub const DEFAULT_K3S_INSTALL_URL: &str = "https://get.k3s.io";
pub const DEFAULT_CLUSTER_NAME: &str = "groupcloud";
pub const DEFAULT_SITE: &str = "datacenter";
pub const DEFAULT_NODE_NAME: &str = "cp-1";
pub const DEFAULT_CP_WG_IP: &str = "10.200.0.1";
pub const DEFAULT_CLU_INIT_ZIP: &str = "groupcloud-clu-init.zip";

/// Non-secret pending cluster bootstrap metadata saved by `gcl clu init` and
/// consumed by `gcl clu finish`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingClusterState {
    pub cluster_name: String,
    pub site: String,
    pub node_name: String,
    pub bootstrap_admin: String,
    pub bootstrap_admin_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_identity: Option<PathBuf>,
    #[serde(default = "default_node_wg_subnet")]
    pub node_wg_subnet: String,
    #[serde(default = "default_member_wg_subnet")]
    pub member_wg_subnet: String,
    #[serde(default = "default_wg_port")]
    pub wg_port: u16,
    #[serde(default = "default_cp_wg_ip")]
    pub cp_wg_ip: String,
    pub release_base_url: String,
    pub k3s_install_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k3s_version: Option<String>,
}

fn default_node_wg_subnet() -> String {
    DEFAULT_NODE_WG_SUBNET.to_string()
}

fn default_member_wg_subnet() -> String {
    DEFAULT_MEMBER_WG_SUBNET.to_string()
}

const fn default_wg_port() -> u16 {
    DEFAULT_WG_PORT
}

fn default_cp_wg_ip() -> String {
    DEFAULT_CP_WG_IP.to_string()
}

impl PendingClusterState {
    pub fn default_state_path() -> PathBuf {
        CliConfig::default_config_dir().join("pending-cluster.json")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading pending cluster state at {}", path.display()))?;
        serde_json::from_str(&raw).context("parsing pending cluster state JSON")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json).with_context(|| format!("writing {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

/// Parameters for `gcl clu init`.
#[derive(Debug, Clone)]
pub struct ClusterInitOptions {
    pub cluster_name: Option<String>,
    pub site: Option<String>,
    pub node_name: Option<String>,
    pub admin: Option<String>,
    pub ssh_keys: Vec<String>,
    pub ssh_key_files: Vec<PathBuf>,
    pub identity: Option<PathBuf>,
    pub node_wg_subnet: Option<String>,
    pub member_wg_subnet: Option<String>,
    pub wg_port: Option<u16>,
    pub cp_wg_ip: Option<String>,
    pub release_base_url: Option<String>,
    pub k3s_install_url: Option<String>,
    pub k3s_version: Option<String>,
    pub output: Option<PathBuf>,
    pub state_file: Option<PathBuf>,
    pub raw: bool,
    pub non_interactive: bool,
}

/// Result returned by `gcl clu init`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterInitSummary {
    pub zip_path: Option<PathBuf>,
    pub state_path: PathBuf,
    pub cluster_name: String,
    pub site: String,
    pub node_name: String,
    pub bootstrap_admin: String,
    pub cp_wg_ip: String,
    pub cloud_init_script: String,
}

/// Parameters for `gcl clu finish`.
#[derive(Debug, Clone)]
pub struct ClusterFinishOptions {
    pub target: String,
    pub ssh_port: u16,
    pub ssh_identity: Option<PathBuf>,
    pub ssh_extra_args: Vec<String>,
    pub state_file: Option<PathBuf>,
    pub config_path: PathBuf,
    pub kubeconfig_path: PathBuf,
    pub cluster_name: Option<String>,
    pub site: Option<String>,
    pub node_name: Option<String>,
    pub admin: Option<String>,
    pub ssh_keys: Vec<String>,
    pub ssh_key_files: Vec<PathBuf>,
    pub node_wg_subnet: Option<String>,
    pub member_wg_subnet: Option<String>,
    pub wg_port: Option<u16>,
    pub cp_wg_ip: Option<String>,
    pub cp_public_ip: Option<String>,
    pub stale_device_days: u32,
    pub release_base_url: Option<String>,
    pub k3s_install_url: Option<String>,
    pub k3s_version: Option<String>,
    pub local_bin_dir: Option<PathBuf>,
    pub extra_ssh_listen: Vec<String>,
    pub extra_nft_rules: Vec<String>,
    pub gateway_host_override: Option<String>,
    pub gateway_port_override: Option<u16>,
    pub lock_vendor_accounts: bool,
    pub lockdown_only: bool,
    pub skip_gateway_verify: bool,
    pub non_interactive: bool,
}

/// Summary printed/serialized upon successful `gcl clu finish`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterFinishSummary {
    pub cluster_name: String,
    pub node_name: String,
    pub wg_ip: String,
    pub gateway_host: String,
    pub gateway_port: u16,
    pub config_path: PathBuf,
    pub kubeconfig_path: PathBuf,
}

fn check_shell_safe(field: &str, value: &str) -> Result<()> {
    if value.contains('\'') || value.contains('\n') || value.contains('\r') || value.contains('\0')
    {
        bail!("unsafe character in template field '{field}'");
    }
    Ok(())
}

/// Rejects newlines, carriage returns, and NUL bytes in fields written to env/config files.
pub fn validate_single_line(field: &str, value: &str) -> Result<()> {
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        bail!("field '{field}' must be a single line without control characters");
    }
    Ok(())
}

/// Renders the secret-free Stage-1 cloud-init prep script.
pub fn render_cp_prep_script(release_base_url: &str) -> Result<String> {
    check_shell_safe("release_base_url", release_base_url)?;
    Ok(CP_PREP_TEMPLATE.replace("__RELEASE_BASE_URL__", release_base_url))
}

/// Renders concise human instructions included inside the `gcl clu init` zipfile.
pub fn render_clu_init_readme(state: &PendingClusterState) -> String {
    format!(
        "groupcloud cluster bootstrap bundle (100% WireGuard)\n\
         ====================================================\n\
         Cluster: {}\n\
         Node #1: {} (control plane + full worker, wg0={})\n\
         Site:    {}\n\
         Admin:   {}\n\n\
         This cloud-init.sh script contains NO secrets and is safe to paste into\n\
         your server provider's console.\n\n\
         Next steps:\n\
         1. Reinstall Ubuntu LTS (24.04/26.04) or Debian 12 at your provider,\n\
            pasting both:\n\
              (a) your SSH public key, and\n\
              (b) cloud-init.sh into the provider's cloud-init / User Data field.\n\
         2. Wait for the install to complete and note the server's public IP or hostname.\n\
         3. From your laptop (no VPN or Tailscale needed), finish cluster setup:\n\
              gcl clu finish ubuntu@<server-ip-or-hostname>\n\n\
         Once finished, invite members and add nodes:\n\
           gcl member invite alice\n\
           gcl node init\n",
        state.cluster_name, state.node_name, state.cp_wg_ip, state.site, state.bootstrap_admin
    )
}

/// Splits `<user@host>` or `<host>` (defaulting user to `"ubuntu"`).
pub fn parse_ssh_target(target: &str) -> Result<(String, String)> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        bail!("SSH target cannot be empty (expected e.g. `ubuntu@203.0.113.10`)");
    }
    if let Some((user, host)) = trimmed.split_once('@') {
        if user.trim().is_empty() || host.trim().is_empty() {
            bail!("invalid SSH target `{trimmed}` (expected `<user>@<host>`)");
        }
        Ok((user.trim().to_string(), host.trim().to_string()))
    } else {
        Ok(("ubuntu".to_string(), trimmed.to_string()))
    }
}

/// Auto-detects a local SSH public key and its matching private identity path.
pub fn detect_default_ssh_key() -> Option<(String, Option<PathBuf>)> {
    let home = std::env::var("HOME").ok()?;
    let ssh_dir = PathBuf::from(home).join(".ssh");
    for name in ["id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub"] {
        let pub_path = ssh_dir.join(name);
        if let Ok(raw) = std::fs::read_to_string(&pub_path) {
            if let Some(line) = raw
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
            {
                if let Ok(validated) = validate_ssh_public_key(line) {
                    let priv_path = ssh_dir.join(name.trim_end_matches(".pub"));
                    let identity = priv_path.exists().then_some(priv_path);
                    return Some((validated, identity));
                }
            }
        }
    }
    None
}

fn load_ssh_keys(inline: &[String], files: &[PathBuf]) -> Result<Vec<String>> {
    let mut keys = Vec::new();
    for k in inline {
        keys.push(
            validate_ssh_public_key(k).map_err(|e| anyhow::anyhow!("invalid --ssh-key: {e}"))?,
        );
    }
    for f in files {
        let content = std::fs::read_to_string(f)
            .with_context(|| format!("reading SSH public key file {}", f.display()))?;
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                keys.push(validate_ssh_public_key(trimmed).map_err(|e| {
                    anyhow::anyhow!("invalid SSH public key in {}: {e}", f.display())
                })?);
            }
        }
    }
    keys.sort();
    keys.dedup();
    Ok(keys)
}

fn default_admin_handle() -> String {
    let raw = std::env::var("USER").unwrap_or_else(|_| "admin".to_string());
    let cleaned: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if validate_member_name(trimmed).is_ok() {
        trimmed.to_string()
    } else {
        "alice".to_string()
    }
}

fn prompt_line(prompt: &str, default: Option<&str>) -> Result<String> {
    let mut stderr = io::stderr();
    match default {
        Some(d) if !d.is_empty() => write!(stderr, "{prompt} [{d}]: ")?,
        _ => write!(stderr, "{prompt}: ")?,
    }
    stderr.flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

/// Implements `gcl clu init`: creates the secret-free Stage-1 cloud-init zipfile and
/// persists non-secret bootstrap metadata locally.
pub fn run_cluster_init(opts: &ClusterInitOptions) -> Result<ClusterInitSummary> {
    let interactive = !opts.non_interactive && io::stdin().is_terminal();

    let cluster_name = match opts.cluster_name.clone() {
        Some(v) => v,
        None if interactive => prompt_line("Cluster name", Some(DEFAULT_CLUSTER_NAME))?,
        None => DEFAULT_CLUSTER_NAME.to_string(),
    };
    validate_single_line("cluster_name", &cluster_name)?;

    let site = match opts.site.clone() {
        Some(v) => v,
        None if interactive => prompt_line(
            "Control-plane site (e.g. ovh-gra, hetzner-fsn1)",
            Some(DEFAULT_SITE),
        )?,
        None => DEFAULT_SITE.to_string(),
    };
    validate_site_name(&site).map_err(|e| anyhow::anyhow!("invalid site: {e}"))?;

    let node_name = opts
        .node_name
        .clone()
        .unwrap_or_else(|| DEFAULT_NODE_NAME.to_string());
    validate_node_name(&node_name).map_err(|e| anyhow::anyhow!("invalid node name: {e}"))?;

    let default_admin = default_admin_handle();
    let bootstrap_admin = match opts.admin.clone() {
        Some(v) => v,
        None if interactive => prompt_line("Initial admin username", Some(&default_admin))?,
        None => default_admin,
    };
    validate_member_name(&bootstrap_admin)
        .map_err(|e| anyhow::anyhow!("invalid admin username: {e}"))?;

    let mut bootstrap_admin_keys = load_ssh_keys(&opts.ssh_keys, &opts.ssh_key_files)?;
    let mut ssh_identity = opts.identity.clone();
    if bootstrap_admin_keys.is_empty() {
        if let Some((pub_key, detected_id)) = detect_default_ssh_key() {
            bootstrap_admin_keys.push(pub_key);
            if ssh_identity.is_none() {
                ssh_identity = detected_id;
            }
        }
    }
    if bootstrap_admin_keys.is_empty() {
        bail!("no SSH public key found (pass --ssh-key-file or --ssh-key)");
    }

    let node_wg_subnet = opts
        .node_wg_subnet
        .clone()
        .unwrap_or_else(default_node_wg_subnet);
    let member_wg_subnet = opts
        .member_wg_subnet
        .clone()
        .unwrap_or_else(default_member_wg_subnet);
    let wg_port = opts.wg_port.unwrap_or(DEFAULT_WG_PORT);
    let cp_wg_ip = opts.cp_wg_ip.clone().unwrap_or_else(default_cp_wg_ip);

    let release_base_url = opts
        .release_base_url
        .clone()
        .unwrap_or_else(|| DEFAULT_RELEASE_BASE_URL.to_string());
    let k3s_install_url = opts
        .k3s_install_url
        .clone()
        .unwrap_or_else(|| DEFAULT_K3S_INSTALL_URL.to_string());

    let pending = PendingClusterState {
        cluster_name: cluster_name.clone(),
        site: site.clone(),
        node_name: node_name.clone(),
        bootstrap_admin: bootstrap_admin.clone(),
        bootstrap_admin_keys,
        ssh_identity,
        node_wg_subnet,
        member_wg_subnet,
        wg_port,
        cp_wg_ip: cp_wg_ip.clone(),
        release_base_url: release_base_url.clone(),
        k3s_install_url,
        k3s_version: opts.k3s_version.clone(),
    };

    let state_path = opts
        .state_file
        .clone()
        .unwrap_or_else(PendingClusterState::default_state_path);
    pending.save(&state_path)?;

    let cloud_init_script = render_cp_prep_script(&release_base_url)?;
    let zip_path = if opts.raw {
        None
    } else {
        let out = opts
            .output
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CLU_INIT_ZIP));
        let readme = render_clu_init_readme(&pending);
        write_zip_file(
            &out,
            &[
                ZipEntry {
                    name: "cloud-init.sh",
                    data: cloud_init_script.as_bytes(),
                    unix_mode: 0o755,
                },
                ZipEntry {
                    name: "README.txt",
                    data: readme.as_bytes(),
                    unix_mode: 0o644,
                },
            ],
        )?;
        Some(out)
    };

    Ok(ClusterInitSummary {
        zip_path,
        state_path,
        cluster_name,
        site,
        node_name,
        bootstrap_admin,
        cp_wg_ip,
        cloud_init_script,
    })
}

/// Parsed output from `cp-finish.sh configure`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ConfigureResult {
    #[serde(alias = "tailnet_ip")]
    pub wg_ip: String,
    pub node_name: String,
    #[serde(default)]
    pub public_ip: Option<String>,
    #[serde(default)]
    pub ssh_host_pubkey: Option<String>,
}

/// Extracts `GROUPCLOUD_CONFIGURE_RESULT={...}` from `cp-finish.sh configure` stdout.
pub fn parse_configure_result(stdout: &str) -> Result<ConfigureResult> {
    for line in stdout.lines().rev() {
        if let Some(json_str) = line.trim().strip_prefix("GROUPCLOUD_CONFIGURE_RESULT=") {
            let parsed: ConfigureResult = serde_json::from_str(json_str)
                .with_context(|| format!("parsing configure result JSON: {json_str}"))?;
            if parsed.wg_ip.trim().is_empty() || parsed.node_name.trim().is_empty() {
                bail!("empty wg_ip or node_name in GROUPCLOUD_CONFIGURE_RESULT");
            }
            return Ok(parsed);
        }
    }
    bail!("GROUPCLOUD_CONFIGURE_RESULT marker not found in cp-finish.sh output")
}

struct SshEndpoint<'a> {
    user: &'a str,
    host: &'a str,
    port: u16,
    identity: Option<&'a Path>,
    extra_args: &'a [String],
}

impl SshEndpoint<'_> {
    fn base_cmd(&self, remote_cmd: &str) -> Command {
        let mut cmd = Command::new("ssh");
        cmd.kill_on_drop(true)
            .arg("-T")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("ConnectTimeout=15")
            .arg("-p")
            .arg(self.port.to_string());
        if let Some(id) = self.identity {
            cmd.arg("-i").arg(id).arg("-o").arg("IdentitiesOnly=yes");
        }
        for extra in self.extra_args {
            cmd.arg(extra);
        }
        cmd.arg(format!("{}@{}", self.user, self.host))
            .arg(remote_cmd);
        cmd
    }

    async fn run_with_stdin(
        &self,
        remote_cmd: &str,
        stdin_bytes: &[u8],
        stream_stderr: bool,
    ) -> Result<String> {
        let mut cmd = self.base_cmd(remote_cmd);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if stream_stderr {
                Stdio::inherit()
            } else {
                Stdio::piped()
            });
        let mut child = cmd.spawn().context("spawning ssh")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(stdin_bytes).await?;
            stdin.shutdown().await?;
        }
        let output = child.wait_with_output().await?;
        if !output.status.success() {
            let err_tail = String::from_utf8_lossy(&output.stderr);
            bail!(
                "remote command `{remote_cmd}` failed (exit {:?}): {}",
                output.status.code(),
                err_tail.trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    async fn upload_file(&self, remote_path: &str, mode: &str, data: &[u8]) -> Result<()> {
        let remote_cmd = format!(
            "sudo mkdir -p \"$(dirname '{remote_path}')\" && sudo tee '{remote_path}' >/dev/null && sudo chmod {mode} '{remote_path}'"
        );
        self.run_with_stdin(&remote_cmd, data, false).await?;
        Ok(())
    }
}

#[derive(Debug, Serialize)]
struct FinishConfigurePayload {
    cluster_name: String,
    site: String,
    node_name: String,
    bootstrap_ssh_user: String,
    bootstrap_admin: String,
    bootstrap_admin_keys: Vec<String>,
    k3s_install_url: String,
    k3s_version: String,
    release_base_url: String,
    node_api_port: u16,
    gateway_socket: String,
    agent_binaries_dir: String,
    etcd_snapshot_cron: String,
    etcd_snapshot_retention: u32,
    alert_webhook_url: String,
    reconcile_interval_secs: u64,
    vanish_grace_secs: u64,
    max_lease_days: u32,
    stale_device_days: u32,
    wg_ip: String,
    wg_port: u16,
    node_wg_subnet: String,
    member_wg_subnet: String,
    cp_public_ip: String,
    cp_ssh_port: u16,
}

#[derive(Debug, Serialize)]
struct FinishLockdownPayload {
    wg_port: u16,
    cp_ssh_port: u16,
    node_wg_subnet: String,
    member_wg_subnet: String,
    extra_ssh_listen_addresses: Vec<String>,
    extra_nft_input_rules: Vec<String>,
    lock_vendor_accounts: bool,
}

/// Implements `gcl clu finish <user@host>`: pure-Rust SSH + native `WireGuard` bootstrap.
pub async fn run_cluster_finish(opts: &ClusterFinishOptions) -> Result<ClusterFinishSummary> {
    let (ssh_user, ssh_host) = parse_ssh_target(&opts.target)?;

    let state_path = opts
        .state_file
        .clone()
        .unwrap_or_else(PendingClusterState::default_state_path);
    let pending = if state_path.exists() {
        Some(PendingClusterState::load(&state_path)?)
    } else {
        None
    };

    let cluster_name = opts
        .cluster_name
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.cluster_name.clone()))
        .unwrap_or_else(|| DEFAULT_CLUSTER_NAME.to_string());
    let site = opts
        .site
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.site.clone()))
        .unwrap_or_else(|| DEFAULT_SITE.to_string());
    validate_site_name(&site).map_err(|e| anyhow::anyhow!("invalid site: {e}"))?;

    let node_name = opts
        .node_name
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.node_name.clone()))
        .unwrap_or_else(|| DEFAULT_NODE_NAME.to_string());
    validate_node_name(&node_name).map_err(|e| anyhow::anyhow!("invalid node name: {e}"))?;

    let bootstrap_admin = opts
        .admin
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.bootstrap_admin.clone()))
        .unwrap_or_else(default_admin_handle);
    validate_member_name(&bootstrap_admin)
        .map_err(|e| anyhow::anyhow!("invalid admin username: {e}"))?;

    let mut bootstrap_admin_keys = load_ssh_keys(&opts.ssh_keys, &opts.ssh_key_files)?;
    let mut ssh_identity = opts
        .ssh_identity
        .clone()
        .or_else(|| pending.as_ref().and_then(|p| p.ssh_identity.clone()));
    if bootstrap_admin_keys.is_empty() {
        if let Some(ref p) = pending {
            bootstrap_admin_keys.clone_from(&p.bootstrap_admin_keys);
        }
    }
    if bootstrap_admin_keys.is_empty() {
        if let Some((k, id)) = detect_default_ssh_key() {
            bootstrap_admin_keys.push(k);
            if ssh_identity.is_none() {
                ssh_identity = id;
            }
        }
    }
    if bootstrap_admin_keys.is_empty() {
        bail!("no admin SSH public key found (run `gcl clu init` or pass --ssh-key-file)");
    }

    let node_wg_subnet = opts
        .node_wg_subnet
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.node_wg_subnet.clone()))
        .unwrap_or_else(default_node_wg_subnet);
    let member_wg_subnet = opts
        .member_wg_subnet
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.member_wg_subnet.clone()))
        .unwrap_or_else(default_member_wg_subnet);
    let wg_port = opts
        .wg_port
        .or_else(|| pending.as_ref().map(|p| p.wg_port))
        .unwrap_or(DEFAULT_WG_PORT);
    let cp_wg_ip = opts
        .cp_wg_ip
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.cp_wg_ip.clone()))
        .unwrap_or_else(default_cp_wg_ip);
    let cp_public_ip = opts
        .cp_public_ip
        .clone()
        .unwrap_or_else(|| ssh_host.clone());

    let release_base_url = opts
        .release_base_url
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.release_base_url.clone()))
        .unwrap_or_else(|| DEFAULT_RELEASE_BASE_URL.to_string());
    let k3s_install_url = opts
        .k3s_install_url
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.k3s_install_url.clone()))
        .unwrap_or_else(|| DEFAULT_K3S_INSTALL_URL.to_string());
    let k3s_version = opts
        .k3s_version
        .clone()
        .or_else(|| pending.as_ref().and_then(|p| p.k3s_version.clone()))
        .unwrap_or_default();

    let ssh = SshEndpoint {
        user: &ssh_user,
        host: &ssh_host,
        port: opts.ssh_port,
        identity: ssh_identity.as_deref(),
        extra_args: &opts.ssh_extra_args,
    };

    eprintln!(
        "[gcl] Uploading finish script to {ssh_user}@{ssh_host}:{}...",
        opts.ssh_port
    );
    ssh.upload_file(
        "/tmp/groupcloud-bootstrap/cp-finish.sh",
        "0700",
        CP_FINISH_SCRIPT.as_bytes(),
    )
    .await
    .context("uploading cp-finish.sh over SSH")?;

    let cfg_res = if opts.lockdown_only {
        ConfigureResult {
            wg_ip: cp_wg_ip.clone(),
            node_name: node_name.clone(),
            public_ip: Some(cp_public_ip.clone()),
            ssh_host_pubkey: None,
        }
    } else {
        if let Some(ref bin_dir) = opts.local_bin_dir {
            for bin in ["groupcloudd", "groupcloud-agent"] {
                let local_path = bin_dir.join(bin);
                let data = std::fs::read(&local_path)
                    .with_context(|| format!("reading local binary {}", local_path.display()))?;
                eprintln!("[gcl] Uploading local binary {bin}...");
                ssh.upload_file(&format!("/usr/local/bin/{bin}"), "0755", &data)
                    .await
                    .with_context(|| format!("uploading {bin}"))?;
            }
        }

        for (field, val) in [
            ("cluster_name", cluster_name.as_str()),
            ("bootstrap_ssh_user", ssh_user.as_str()),
            ("k3s_install_url", k3s_install_url.as_str()),
            ("k3s_version", k3s_version.as_str()),
            ("release_base_url", release_base_url.as_str()),
            ("wg_ip", cp_wg_ip.as_str()),
            ("node_wg_subnet", node_wg_subnet.as_str()),
            ("member_wg_subnet", member_wg_subnet.as_str()),
            ("cp_public_ip", cp_public_ip.as_str()),
        ] {
            validate_single_line(field, val)?;
        }
        for addr in &opts.extra_ssh_listen {
            validate_single_line("extra_ssh_listen", addr)?;
        }
        for rule in &opts.extra_nft_rules {
            validate_single_line("extra_nft_rule", rule)?;
        }

        let configure_payload = FinishConfigurePayload {
            cluster_name: cluster_name.clone(),
            site: site.clone(),
            node_name: node_name.clone(),
            bootstrap_ssh_user: ssh_user.clone(),
            bootstrap_admin: bootstrap_admin.clone(),
            bootstrap_admin_keys,
            k3s_install_url,
            k3s_version,
            release_base_url,
            node_api_port: 8443,
            gateway_socket: "/run/groupcloudd/gateway.sock".to_string(),
            agent_binaries_dir: "/var/lib/groupcloudd/binaries".to_string(),
            etcd_snapshot_cron: "0 */6 * * *".to_string(),
            etcd_snapshot_retention: 14,
            alert_webhook_url: String::new(),
            reconcile_interval_secs: 10,
            vanish_grace_secs: 86400,
            max_lease_days: 30,
            stale_device_days: if opts.stale_device_days == 0 {
                DEFAULT_STALE_DEVICE_DAYS
            } else {
                opts.stale_device_days
            },
            wg_ip: cp_wg_ip.clone(),
            wg_port,
            node_wg_subnet: node_wg_subnet.clone(),
            member_wg_subnet: member_wg_subnet.clone(),
            cp_public_ip: cp_public_ip.clone(),
            cp_ssh_port: opts.gateway_port_override.unwrap_or(opts.ssh_port),
        };
        let payload_bytes = serde_json::to_vec(&configure_payload)?;

        eprintln!("[gcl] Running Stage-2A configure on {ssh_user}@{ssh_host}...");
        let stdout = ssh
            .run_with_stdin(
                "sudo /tmp/groupcloud-bootstrap/cp-finish.sh configure",
                &payload_bytes,
                true,
            )
            .await
            .context("running cp-finish.sh configure")?;

        parse_configure_result(&stdout)?
    };

    let gateway_host = opts
        .gateway_host_override
        .clone()
        .unwrap_or_else(|| ssh_host.clone());
    let gateway_port = opts.gateway_port_override.unwrap_or(opts.ssh_port);

    let mut cli_cfg = CliConfig {
        gateway_host: gateway_host.clone(),
        gateway_user: "groupcloud".to_string(),
        gateway_port,
        gateways: vec![CpGatewayEndpoint {
            host: gateway_host.clone(),
            port: gateway_port,
            host_pubkey: cfg_res.ssh_host_pubkey.clone(),
        }],
        ssh_identity: ssh_identity.clone(),
        ssh_extra_args: opts.ssh_extra_args.clone(),
        local_proxy_addr: "127.0.0.1:16443".to_string(),
        cluster_name: Some(cluster_name.clone()),
        default_namespace: Some(format!("gc-{bootstrap_admin}")),
        member: Some(bootstrap_admin.clone()),
    };

    // Gateway verification gate: confirm `groupcloud@<host>` RPC works BEFORE locking vendor accounts.
    if !opts.skip_gateway_verify {
        eprintln!(
            "[gcl] Verifying SSH gateway at groupcloud@{gateway_host}:{gateway_port} before lockdown..."
        );
        let mut verified = false;
        let mut last_err = String::new();
        for attempt in 1..=15 {
            match send_gateway_rpc(&cli_cfg, &GatewayRequest::Status).await {
                Ok(GatewayResponse::Status(st)) => {
                    cli_cfg.cluster_name = Some(st.cluster_name);
                    cli_cfg.default_namespace = Some(format!("gc-{}", st.caller));
                    cli_cfg.member = Some(st.caller);
                    verified = true;
                    break;
                }
                Ok(GatewayResponse::Error(err)) => {
                    last_err = format!("gateway error [{}]: {}", err.code, err.message);
                }
                Ok(other) => {
                    last_err = format!("unexpected gateway response: {other:?}");
                }
                Err(err) => {
                    last_err = err.to_string();
                }
            }
            if attempt < 15 {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
        if !verified {
            bail!(
                "control plane configured (wg0={}), but gateway verification at \
                 groupcloud@{gateway_host}:{gateway_port} failed ({last_err}).\n\
                 Bootstrap SSH was LEFT OPEN to prevent lockout. Fix and re-run:\n  \
                 gcl clu finish --lockdown-only {}",
                cfg_res.wg_ip,
                opts.target
            );
        }
        eprintln!("[gcl] SSH gateway verified at groupcloud@{gateway_host}:{gateway_port}!");
    }

    // Stage-2B lockdown: hardened key-only SSH, nftables drop-all, lock vendor accounts.
    let lockdown_payload = FinishLockdownPayload {
        wg_port,
        cp_ssh_port: opts.gateway_port_override.unwrap_or(opts.ssh_port),
        node_wg_subnet,
        member_wg_subnet,
        extra_ssh_listen_addresses: opts.extra_ssh_listen.clone(),
        extra_nft_input_rules: opts.extra_nft_rules.clone(),
        lock_vendor_accounts: opts.lock_vendor_accounts,
    };
    let lockdown_bytes = serde_json::to_vec(&lockdown_payload)?;
    eprintln!("[gcl] Applying Stage-2B lockdown (hardened key-only SSH + nftables drop-all)...");
    ssh.run_with_stdin(
        "sudo /tmp/groupcloud-bootstrap/cp-finish.sh lockdown",
        &lockdown_bytes,
        true,
    )
    .await
    .context("running cp-finish.sh lockdown")?;

    cli_cfg.save(&opts.config_path)?;
    if let Some(parent) = opts.kubeconfig_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&opts.kubeconfig_path, cli_cfg.render_kubeconfig(None))?;

    if state_path.exists() {
        let _ = std::fs::remove_file(&state_path);
    }

    Ok(ClusterFinishSummary {
        cluster_name: cli_cfg.cluster_name.unwrap_or(cluster_name),
        node_name: cfg_res.node_name,
        wg_ip: cfg_res.wg_ip,
        gateway_host,
        gateway_port,
        config_path: opts.config_path.clone(),
        kubeconfig_path: opts.kubeconfig_path.clone(),
    })
}
