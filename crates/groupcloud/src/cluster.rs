//! Zero-Ansible cluster bootstrap (`gcl clu init` and `gcl clu finish`).
//!
//! Two-stage flow keeping long-lived secrets out of cloud-init:
//! 1. `gcl clu init` emits a zipfile containing a secret-free Stage-1 cloud-init
//!    script (`cloud-init.sh`) + `README.txt` and saves non-secret pending state
//!    locally (`~/.config/groupcloud/pending-cluster.json`).
//! 2. `gcl clu finish <user@host>` connects over plain `ssh`, passes Tailscale
//!    credentials over encrypted stdin, brings up the control plane (also a full
//!    schedulable worker), verifies tailnet gateway connectivity from the laptop
//!    **before** closing public port 22, locks down `sshd` + `nftables`, and
//!    writes local CLI config + kubeconfig automatically.

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use groupcloud_tailnet::{
    HeadscaleConfig, HeadscaleProvider, PolicyInput, TailnetPolicy, TailnetProvider,
    TailscaleConfig, TailscaleSaasProvider,
};
use groupcloud_types::{
    validate_member_name, validate_node_name, validate_site_name, validate_ssh_public_key,
    GatewayRequest, GatewayResponse, NodeRole,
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
pub const DEFAULT_CLU_INIT_ZIP: &str = "groupcloud-clu-init.zip";

/// Non-secret pending cluster bootstrap metadata saved by `gcl clu init` and
/// consumed by `gcl clu finish`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingClusterState {
    pub cluster_name: String,
    pub site: String,
    pub node_name: String,
    pub bootstrap_admin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_admin_email: Option<String>,
    pub bootstrap_admin_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_identity: Option<PathBuf>,
    pub tailnet_provider: String,
    pub unmanaged_tailnet: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_tailnet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet_login_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headscale_api_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headscale_user: Option<String>,
    pub release_base_url: String,
    pub k3s_install_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k3s_version: Option<String>,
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
    pub email: Option<String>,
    pub ssh_keys: Vec<String>,
    pub ssh_key_files: Vec<PathBuf>,
    pub identity: Option<PathBuf>,
    pub tailnet_provider: Option<String>,
    pub tailnet: Option<String>,
    pub unmanaged_tailnet: bool,
    pub tailnet_login_server: Option<String>,
    pub headscale_api_base: Option<String>,
    pub headscale_user: Option<String>,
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
    pub tailnet_provider: String,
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
    pub email: Option<String>,
    pub ssh_keys: Vec<String>,
    pub ssh_key_files: Vec<PathBuf>,
    pub tailnet_provider: Option<String>,
    pub tailnet: Option<String>,
    pub unmanaged_tailnet: Option<bool>,
    pub tailnet_auth_key: Option<String>,
    pub tailnet_login_server: Option<String>,
    pub tailscale_client_id: Option<String>,
    pub tailscale_client_secret: Option<String>,
    pub headscale_api_base: Option<String>,
    pub headscale_api_key: Option<String>,
    pub headscale_user: Option<String>,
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
    pub skip_tailnet_verify: bool,
    pub non_interactive: bool,
}

/// Summary printed/serialized upon successful `gcl clu finish`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterFinishSummary {
    pub cluster_name: String,
    pub node_name: String,
    pub tailnet_ip: String,
    pub gateway_host: String,
    pub gateway_port: u16,
    pub config_path: PathBuf,
    pub kubeconfig_path: PathBuf,
}

/// Validates that a single-quoted shell placeholder value contains no shell metacharacters
/// that could break out of single quotes.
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
        "groupcloud cluster bootstrap bundle\n\
         ===================================\n\
         Cluster: {}\n\
         Node #1: {} (control plane + full worker)\n\
         Site:    {}\n\
         Admin:   {}\n\n\
         This cloud-init.sh script contains NO secrets and is safe to paste into\n\
         your server provider's console.\n\n\
         Next steps:\n\
         1. Reinstall Ubuntu LTS (24.04/26.04) or Debian 12 at your provider,\n\
            pasting both:\n\
              (a) your SSH public key, and\n\
              (b) cloud-init.sh into the provider's cloud-init / User Data field.\n\
         2. Wait for the install to complete and note the server's IP or hostname.\n\
         3. From your laptop (connected to Tailscale), finish cluster setup:\n\
              gcl clu finish ubuntu@<server-ip-or-hostname>\n\n\
         Once finished, add worker nodes #2+ with:\n\
           gcl node init\n",
        state.cluster_name, state.node_name, state.site, state.bootstrap_admin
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
    Ok(keys)
}

fn prompt_line(prompt: &str, default: Option<&str>) -> Result<String> {
    match default {
        Some(d) if !d.is_empty() => eprint!("{prompt} [{d}]: "),
        _ => eprint!("{prompt}: "),
    }
    io::stderr().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn default_username() -> String {
    let raw = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "admin".to_string());
    let candidate = raw.to_ascii_lowercase();
    if validate_member_name(&candidate).is_ok() {
        candidate
    } else {
        "admin".to_string()
    }
}

/// Implements `gcl clu init`: writes a secret-free cloud-init zipfile + local pending state.
pub fn run_cluster_init(opts: &ClusterInitOptions) -> Result<ClusterInitSummary> {
    let interactive = !opts.non_interactive && io::stdin().is_terminal();

    let cluster_name = match &opts.cluster_name {
        Some(v) => v.clone(),
        None if interactive => prompt_line("Cluster name", Some(DEFAULT_CLUSTER_NAME))?,
        None => DEFAULT_CLUSTER_NAME.to_string(),
    };
    if cluster_name.trim().is_empty() {
        bail!("cluster name cannot be empty");
    }
    validate_single_line("cluster_name", &cluster_name)?;
    let site = match &opts.site {
        Some(v) => v.clone(),
        None if interactive => prompt_line(
            "Primary site (e.g. ovh-gra, hetzner-fsn1)",
            Some(DEFAULT_SITE),
        )?,
        None => DEFAULT_SITE.to_string(),
    };
    validate_site_name(&site).map_err(|e| anyhow::anyhow!("invalid site: {e}"))?;

    let node_name = match &opts.node_name {
        Some(v) => v.clone(),
        None => DEFAULT_NODE_NAME.to_string(),
    };
    validate_node_name(&node_name).map_err(|e| anyhow::anyhow!("invalid node name: {e}"))?;

    let default_admin = default_username();
    let bootstrap_admin = match &opts.admin {
        Some(v) => v.clone(),
        None if interactive => prompt_line("Initial admin username", Some(&default_admin))?,
        None => default_admin,
    };
    validate_member_name(&bootstrap_admin)
        .map_err(|e| anyhow::anyhow!("invalid admin username: {e}"))?;

    let bootstrap_admin_email = match &opts.email {
        Some(v) => Some(v.clone()),
        None if interactive => {
            let v = prompt_line(
                "Admin Tailscale email (used in tailnet ACLs; leave blank if unmanaged)",
                None,
            )?;
            (!v.is_empty()).then_some(v)
        }
        None => None,
    };

    let mut bootstrap_admin_keys = load_ssh_keys(&opts.ssh_keys, &opts.ssh_key_files)?;
    let mut ssh_identity = opts.identity.clone();
    if bootstrap_admin_keys.is_empty() {
        if let Some((detected_key, detected_id)) = detect_default_ssh_key() {
            bootstrap_admin_keys.push(detected_key);
            if ssh_identity.is_none() {
                ssh_identity = detected_id;
            }
        } else if interactive {
            let path_str = prompt_line("Path to admin SSH public key (.pub)", None)?;
            if !path_str.is_empty() {
                let p = PathBuf::from(&path_str);
                bootstrap_admin_keys = load_ssh_keys(&[], &[p])?;
            }
        }
    }
    if bootstrap_admin_keys.is_empty() {
        bail!(
            "no SSH public key found (pass --ssh-key-file ~/.ssh/id_ed25519.pub or create a key with ssh-keygen)"
        );
    }

    let tailnet_provider = opts
        .tailnet_provider
        .clone()
        .unwrap_or_else(|| "tailscale".to_string());
    if tailnet_provider != "tailscale" && tailnet_provider != "headscale" {
        bail!(
            "unsupported --tailnet-provider `{tailnet_provider}` (use `tailscale` or `headscale`)"
        );
    }

    let tailscale_tailnet = match &opts.tailnet {
        Some(v) => Some(v.clone()),
        None if interactive && tailnet_provider == "tailscale" && !opts.unmanaged_tailnet => {
            let v = prompt_line("Tailscale tailnet name (e.g. myorg.ts.net)", None)?;
            (!v.is_empty()).then_some(v)
        }
        None => None,
    };

    let release_base_url = opts
        .release_base_url
        .clone()
        .unwrap_or_else(|| DEFAULT_RELEASE_BASE_URL.to_string());
    let k3s_install_url = opts
        .k3s_install_url
        .clone()
        .unwrap_or_else(|| DEFAULT_K3S_INSTALL_URL.to_string());

    let state = PendingClusterState {
        cluster_name: cluster_name.clone(),
        site: site.clone(),
        node_name: node_name.clone(),
        bootstrap_admin: bootstrap_admin.clone(),
        bootstrap_admin_email,
        bootstrap_admin_keys,
        ssh_identity,
        tailnet_provider: tailnet_provider.clone(),
        unmanaged_tailnet: opts.unmanaged_tailnet,
        tailscale_tailnet,
        tailnet_login_server: opts.tailnet_login_server.clone(),
        headscale_api_base: opts.headscale_api_base.clone(),
        headscale_user: opts.headscale_user.clone(),
        release_base_url: release_base_url.clone(),
        k3s_install_url,
        k3s_version: opts.k3s_version.clone(),
    };

    let state_path = opts
        .state_file
        .clone()
        .unwrap_or_else(PendingClusterState::default_state_path);
    state.save(&state_path)?;

    let cloud_init_script = render_cp_prep_script(&release_base_url)?;
    let readme = render_clu_init_readme(&state);

    let zip_path = if opts.raw {
        None
    } else {
        let out_path = opts
            .output
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CLU_INIT_ZIP));
        write_zip_file(
            &out_path,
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
        Some(out_path)
    };

    Ok(ClusterInitSummary {
        zip_path,
        state_path,
        cluster_name,
        site,
        node_name,
        bootstrap_admin,
        tailnet_provider,
        cloud_init_script,
    })
}

struct SshEndpoint<'a> {
    user: &'a str,
    host: &'a str,
    port: u16,
    identity: Option<&'a Path>,
    extra_args: &'a [String],
}

impl SshEndpoint<'_> {
    fn build_command(&self, remote_cmd: &str) -> Command {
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
        for arg in self.extra_args {
            cmd.arg(arg);
        }
        cmd.arg(format!("{}@{}", self.user, self.host))
            .arg(remote_cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    async fn run_with_stdin(
        &self,
        remote_cmd: &str,
        stdin_bytes: &[u8],
        stream_stderr: bool,
    ) -> Result<String> {
        let mut cmd = self.build_command(remote_cmd);
        if stream_stderr {
            cmd.stderr(Stdio::inherit());
        }
        let mut child = cmd.spawn().with_context(|| {
            format!("spawning ssh to {}@{}:{}", self.user, self.host, self.port)
        })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(stdin_bytes).await?;
            stdin.shutdown().await?;
        }

        let output = child.wait_with_output().await?;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "remote command failed on {}@{}:{} (exit {:?}): {}",
                self.user,
                self.host,
                self.port,
                output.status.code(),
                stderr.trim()
            );
        }
        Ok(stdout)
    }

    async fn upload_file(&self, remote_path: &str, mode: &str, bytes: &[u8]) -> Result<()> {
        let parent = Path::new(remote_path)
            .parent()
            .and_then(Path::to_str)
            .unwrap_or("/tmp");
        let remote_cmd = format!(
            "sudo install -d -m 0755 '{parent}' && sudo tee '{remote_path}' >/dev/null && sudo chmod {mode} '{remote_path}' && sudo chown root:root '{remote_path}'"
        );
        self.run_with_stdin(&remote_cmd, bytes, false).await?;
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct ConfigureResult {
    tailnet_ip: String,
    node_name: String,
}

/// Parses the `GROUPCLOUD_CONFIGURE_RESULT={...}` line emitted by `cp-finish.sh configure`.
pub fn parse_configure_result(stdout: &str) -> Result<(String, String)> {
    for line in stdout.lines().rev() {
        if let Some(json) = line.trim().strip_prefix("GROUPCLOUD_CONFIGURE_RESULT=") {
            let parsed: ConfigureResult = serde_json::from_str(json)
                .with_context(|| format!("parsing configure result JSON: {json}"))?;
            return Ok((parsed.tailnet_ip, parsed.node_name));
        }
    }
    bail!("cp-finish.sh configure did not emit GROUPCLOUD_CONFIGURE_RESULT")
}

#[derive(Debug, Serialize)]
struct FinishConfigurePayload {
    cluster_name: String,
    site: String,
    node_name: String,
    bootstrap_ssh_user: String,
    bootstrap_admin: String,
    bootstrap_admin_email: String,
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
    tailnet_provider: String,
    unmanaged_tailnet: bool,
    tailnet_auth_key: String,
    tailnet_login_server: String,
    tailscale_tailnet: String,
    tailscale_client_id: String,
    tailscale_client_secret: String,
    headscale_api_base: String,
    headscale_api_key: String,
    headscale_user: String,
}

#[derive(Debug, Serialize)]
struct FinishLockdownPayload {
    tailnet_ip: String,
    extra_ssh_listen_addresses: Vec<String>,
    extra_nft_input_rules: Vec<String>,
    lock_vendor_accounts: bool,
}

/// Implements `gcl clu finish <user@host>`: pure-Rust SSH bootstrap with tailnet verification gate.
pub async fn run_cluster_finish(opts: &ClusterFinishOptions) -> Result<ClusterFinishSummary> {
    let interactive = !opts.non_interactive && io::stdin().is_terminal();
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
        .unwrap_or_else(default_username);
    validate_member_name(&bootstrap_admin)
        .map_err(|e| anyhow::anyhow!("invalid admin username: {e}"))?;

    let mut bootstrap_admin_email = opts
        .email
        .clone()
        .or_else(|| {
            pending
                .as_ref()
                .and_then(|p| p.bootstrap_admin_email.clone())
        })
        .unwrap_or_default();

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

    let tailnet_provider = opts
        .tailnet_provider
        .clone()
        .or_else(|| pending.as_ref().map(|p| p.tailnet_provider.clone()))
        .unwrap_or_else(|| "tailscale".to_string());
    let unmanaged_tailnet = opts
        .unmanaged_tailnet
        .unwrap_or_else(|| pending.as_ref().is_some_and(|p| p.unmanaged_tailnet));
    let mut tailscale_tailnet = opts
        .tailnet
        .clone()
        .or_else(|| pending.as_ref().and_then(|p| p.tailscale_tailnet.clone()))
        .unwrap_or_default();
    let tailnet_login_server = opts
        .tailnet_login_server
        .clone()
        .or_else(|| {
            pending
                .as_ref()
                .and_then(|p| p.tailnet_login_server.clone())
        })
        .unwrap_or_default();
    let headscale_api_base = opts
        .headscale_api_base
        .clone()
        .or_else(|| pending.as_ref().and_then(|p| p.headscale_api_base.clone()))
        .unwrap_or_default();
    let headscale_user = opts
        .headscale_user
        .clone()
        .or_else(|| pending.as_ref().and_then(|p| p.headscale_user.clone()))
        .unwrap_or_else(|| "groupcloud".to_string());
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

    // Always upload the secret-free finish script (mode 0700, root:root).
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

    let (tailnet_ip, resolved_node_name) = if opts.lockdown_only {
        eprintln!("[gcl] --lockdown-only: reading current tailnet IP from remote host...");
        let ip_out = ssh
            .run_with_stdin("sudo tailscale ip -4 | head -n1", &[], false)
            .await
            .context("reading tailscale IPv4 address for --lockdown-only")?;
        let ip = ip_out.trim().to_string();
        if ip.is_empty() {
            bail!("remote host has no tailscale IPv4 address; run full `gcl clu finish` first");
        }
        (ip, node_name.clone())
    } else {
        // Optional dev/E2E local binary upload (no scp required).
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

        // Resolve Tailscale / Headscale credentials and mint a tagged CP auth key if needed.
        let mut tailscale_client_id = opts.tailscale_client_id.clone().unwrap_or_default();
        let mut tailscale_client_secret = opts.tailscale_client_secret.clone().unwrap_or_default();
        let headscale_api_key = opts.headscale_api_key.clone().unwrap_or_default();
        let mut tailnet_auth_key = opts.tailnet_auth_key.clone().unwrap_or_default();

        if tailnet_provider == "tailscale" {
            if unmanaged_tailnet {
                if tailnet_auth_key.is_empty() && interactive {
                    tailnet_auth_key =
                        prompt_line("Tailscale pre-auth key (unmanaged tailnet)", None)?;
                }
                if tailnet_auth_key.is_empty() {
                    bail!(
                        "missing --tailnet-auth-key (or GROUPCLOUD_TAILSCALE_AUTH_KEY) for unmanaged tailnet"
                    );
                }
            } else {
                if interactive
                    && (tailscale_tailnet.is_empty()
                        || tailscale_client_id.is_empty()
                        || tailscale_client_secret.is_empty())
                {
                    eprintln!(
                        "[gcl] Managed Tailscale mode requires a dedicated tailnet and OAuth client\n\
                         [gcl] with scopes: auth_keys (write), devices:core (write), policy_file (write).\n\
                         [gcl] (Use --unmanaged-tailnet to skip ACL management on a personal tailnet.)"
                    );
                }
                if tailscale_tailnet.is_empty() && interactive {
                    tailscale_tailnet = prompt_line("Tailscale tailnet (e.g. myorg.ts.net)", None)?;
                }
                if bootstrap_admin_email.is_empty() && interactive {
                    bootstrap_admin_email =
                        prompt_line("Admin Tailscale email (allowed in tailnet ACL)", None)?;
                }
                if tailscale_client_id.is_empty() && interactive {
                    tailscale_client_id = prompt_line("Tailscale OAuth client ID", None)?;
                }
                if tailscale_client_secret.is_empty() && interactive {
                    tailscale_client_secret = prompt_line("Tailscale OAuth client secret", None)?;
                }
                if tailscale_tailnet.is_empty()
                    || tailscale_client_id.is_empty()
                    || tailscale_client_secret.is_empty()
                {
                    bail!(
                        "Tailscale managed mode requires --tailnet, --tailscale-client-id, and --tailscale-client-secret (or pass --unmanaged-tailnet)"
                    );
                }
                if bootstrap_admin_email.is_empty() {
                    bail!(
                        "Tailscale managed mode requires --email <your-tailscale-email> so the tailnet ACL allows your devices to reach the control plane (or pass --unmanaged-tailnet)"
                    );
                }

                if tailnet_auth_key.is_empty() {
                    eprintln!(
                        "[gcl] Ensuring Tailscale tagOwners (tag:groupcloud-cp/node) and minting CP auth key..."
                    );
                    let provider = TailscaleSaasProvider::new(TailscaleConfig::new(
                        tailscale_tailnet.clone(),
                        tailscale_client_id.clone(),
                        tailscale_client_secret.clone(),
                    ))?;
                    let policy = TailnetPolicy::build(&PolicyInput {
                        member_identities: vec![bootstrap_admin_email.clone()],
                        admin_identities: vec![bootstrap_admin_email.clone()],
                        tag_owners: vec!["autogroup:admin".to_string()],
                    })?;
                    provider
                        .apply_acl_policy(&policy)
                        .await
                        .context("applying initial Tailscale ACL defining tag:groupcloud-cp")?;
                    let minted = provider
                        .mint_node_auth_key(
                            NodeRole::ControlPlane,
                            3600,
                            &format!("groupcloud bootstrap {cluster_name}/{node_name}"),
                        )
                        .await
                        .context("minting tag:groupcloud-cp Tailscale auth key")?;
                    tailnet_auth_key = minted.key;
                }
            }
        } else if tailnet_provider == "headscale" && tailnet_auth_key.is_empty() {
            if headscale_api_base.is_empty() || headscale_api_key.is_empty() {
                bail!("headscale mode requires --tailnet-auth-key or --headscale-api-base + --headscale-api-key");
            }
            let provider = HeadscaleProvider::new(HeadscaleConfig {
                api_base: headscale_api_base.clone(),
                login_server: tailnet_login_server.clone(),
                api_key: headscale_api_key.clone(),
                user: headscale_user.clone(),
            })?;
            if !unmanaged_tailnet {
                let member_id = if bootstrap_admin_email.is_empty() {
                    headscale_user.clone()
                } else {
                    bootstrap_admin_email.clone()
                };
                let policy = TailnetPolicy::build(&PolicyInput {
                    member_identities: vec![member_id.clone()],
                    admin_identities: vec![member_id],
                    tag_owners: vec![headscale_user.clone()],
                })?;
                provider
                    .apply_acl_policy(&policy)
                    .await
                    .context("applying initial Headscale ACL defining tag:groupcloud-cp")?;
            }
            let minted = provider
                .mint_node_auth_key(
                    NodeRole::ControlPlane,
                    3600,
                    &format!("groupcloud bootstrap {cluster_name}/{node_name}"),
                )
                .await
                .context("minting tag:groupcloud-cp Headscale preauth key")?;
            tailnet_auth_key = minted.key;
        }

        for (field, val) in [
            ("cluster_name", cluster_name.as_str()),
            ("bootstrap_ssh_user", ssh_user.as_str()),
            ("bootstrap_admin_email", bootstrap_admin_email.as_str()),
            ("k3s_install_url", k3s_install_url.as_str()),
            ("k3s_version", k3s_version.as_str()),
            ("release_base_url", release_base_url.as_str()),
            ("tailnet_provider", tailnet_provider.as_str()),
            ("tailnet_auth_key", tailnet_auth_key.as_str()),
            ("tailnet_login_server", tailnet_login_server.as_str()),
            ("tailscale_tailnet", tailscale_tailnet.as_str()),
            ("tailscale_client_id", tailscale_client_id.as_str()),
            ("tailscale_client_secret", tailscale_client_secret.as_str()),
            ("headscale_api_base", headscale_api_base.as_str()),
            ("headscale_api_key", headscale_api_key.as_str()),
            ("headscale_user", headscale_user.as_str()),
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
            bootstrap_admin_email,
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
            tailnet_provider,
            unmanaged_tailnet,
            tailnet_auth_key,
            tailnet_login_server,
            tailscale_tailnet,
            tailscale_client_id,
            tailscale_client_secret,
            headscale_api_base,
            headscale_api_key,
            headscale_user,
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
        .unwrap_or_else(|| tailnet_ip.clone());
    let gateway_port = opts.gateway_port_override.unwrap_or(22);

    let mut cli_cfg = CliConfig {
        gateway_host: gateway_host.clone(),
        gateway_user: "groupcloud".to_string(),
        gateway_port,
        ssh_identity: ssh_identity.clone(),
        ssh_extra_args: opts.ssh_extra_args.clone(),
        local_proxy_addr: "127.0.0.1:16443".to_string(),
        cluster_name: Some(cluster_name.clone()),
        default_namespace: Some(format!("gc-{bootstrap_admin}")),
    };

    // Tailnet Verification Gate: verify gateway RPC works BEFORE closing public SSH!
    if !opts.skip_tailnet_verify {
        eprintln!(
            "[gcl] Verifying gateway connectivity at groupcloud@{gateway_host}:{gateway_port} before closing public SSH..."
        );
        let mut verified = false;
        let mut last_err = String::new();
        for attempt in 1..=15 {
            match send_gateway_rpc(&cli_cfg, &GatewayRequest::Status).await {
                Ok(GatewayResponse::Status(st)) => {
                    cli_cfg.cluster_name = Some(st.cluster_name);
                    cli_cfg.default_namespace = Some(format!("gc-{}", st.caller));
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
                "control plane is configured at tailnet IP {tailnet_ip}, but gateway verification \
                 at groupcloud@{gateway_host}:{gateway_port} failed ({last_err}).\n\
                 Public SSH was LEFT OPEN to prevent lockout.\n\
                 Ensure Tailscale is running on this laptop on the same tailnet, then run:\n  \
                 gcl clu finish --lockdown-only {}",
                opts.target
            );
        }
        eprintln!("[gcl] Gateway verified at groupcloud@{gateway_host}:{gateway_port}!");
    }

    // Stage-2B lockdown: restrict sshd to tailnet, apply nftables drop-all, lock vendor accounts.
    let lockdown_payload = FinishLockdownPayload {
        tailnet_ip: tailnet_ip.clone(),
        extra_ssh_listen_addresses: opts.extra_ssh_listen.clone(),
        extra_nft_input_rules: opts.extra_nft_rules.clone(),
        lock_vendor_accounts: opts.lock_vendor_accounts,
    };
    let lockdown_bytes = serde_json::to_vec(&lockdown_payload)?;
    eprintln!("[gcl] Applying Stage-2B lockdown (tailnet-only SSH + nftables drop-all)...");
    ssh.run_with_stdin(
        "sudo /tmp/groupcloud-bootstrap/cp-finish.sh lockdown",
        &lockdown_bytes,
        true,
    )
    .await
    .context("running cp-finish.sh lockdown")?;

    // Save local CLI config + kubeconfig automatically.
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
        node_name: resolved_node_name,
        tailnet_ip,
        gateway_host,
        gateway_port,
        config_path: opts.config_path.clone(),
        kubeconfig_path: opts.kubeconfig_path.clone(),
    })
}
