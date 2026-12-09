use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{bail, Context, Result};
use groupcloud_types::{
    generate_secret_token, CpGatewayEndpoint, GatewayRequest, GatewayResponse, MemberEnrollRequest,
    MemberEnrollResponse,
};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};

use crate::config::CliConfig;

/// RAII guard that removes a temporary file when dropped.
pub struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Writes `bytes` atomically to `path` with mode `0o600` (on Unix), creating the sibling temp
/// file with `O_EXCL` (`create_new(true)`) and a CSPRNG suffix before writing any bytes so
/// secret material is never world-readable or vulnerable to symlink clobbering.
pub fn write_secret_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_file_atomic_with_mode(path, bytes, 0o600)
}

/// Atomically writes `bytes` to `path` via an `O_EXCL` sibling temp file with explicit Unix mode.
pub fn write_file_atomic_with_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid target path {}", path.display()))?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating dir {}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("groupcloud");
    let suffix = &generate_secret_token()[..16];
    let tmp_path = parent.join(format!(".{file_name}.{suffix}.tmp"));
    let guard = TempFileGuard::new(tmp_path.clone());

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut f = opts
        .open(&tmp_path)
        .with_context(|| format!("creating temp file {}", tmp_path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("writing temp file {}", tmp_path.display()))?;
    f.sync_all()
        .with_context(|| format!("syncing temp file {}", tmp_path.display()))?;
    drop(f);

    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("renaming {} -> {}", tmp_path.display(), path.display()))?;
    std::mem::forget(guard);
    Ok(())
}

fn write_secret_temp_file(prefix: &str, contents: &str) -> Result<TempFileGuard> {
    let suffix = &generate_secret_token()[..24];
    let path = std::env::temp_dir().join(format!("{prefix}-{}-{suffix}.tmp", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&path)
        .with_context(|| format!("creating temp file {}", path.display()))?;
    f.write_all(contents.as_bytes())
        .with_context(|| format!("writing temp file {}", path.display()))?;
    Ok(TempFileGuard::new(path))
}

fn known_hosts_line(endpoint: &CpGatewayEndpoint, host_pubkey: &str) -> String {
    if endpoint.port == 22 {
        format!("{} {host_pubkey}\n", endpoint.host)
    } else {
        format!("[{}]:{} {host_pubkey}\n", endpoint.host, endpoint.port)
    }
}

fn maybe_pin_known_hosts(
    endpoint: &CpGatewayEndpoint,
    ssh_extra_args: &[String],
) -> Result<Option<TempFileGuard>> {
    let has_kh_override = ssh_extra_args
        .iter()
        .any(|a| a.contains("UserKnownHostsFile") || a.contains("StrictHostKeyChecking"));
    if has_kh_override {
        return Ok(None);
    }
    endpoint
        .host_pubkey
        .as_deref()
        .map(|pk| write_secret_temp_file("gcl-kh", &known_hosts_line(endpoint, pk)))
        .transpose()
}

/// Builds an `ssh` `Command` targeting a specific control-plane `groupcloud` gateway endpoint.
pub fn build_ssh_command_for_endpoint(
    cfg: &CliConfig,
    endpoint: &CpGatewayEndpoint,
    remote_cmd: &str,
    pinned_known_hosts: Option<&Path>,
) -> Command {
    let mut cmd = Command::new("ssh");
    cmd.kill_on_drop(true)
        .arg("-T")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-p")
        .arg(endpoint.port.to_string());

    if let Some(kh) = pinned_known_hosts {
        cmd.arg("-o")
            .arg("StrictHostKeyChecking=yes")
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", kh.display()));
    }
    if let Some(ref identity) = cfg.ssh_identity {
        cmd.arg("-i")
            .arg(identity)
            .arg("-o")
            .arg("IdentitiesOnly=yes");
    }
    for extra in &cfg.ssh_extra_args {
        cmd.arg(extra);
    }

    cmd.arg("--")
        .arg(format!("{}@{}", cfg.gateway_user, endpoint.host))
        .arg(remote_cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Builds an `ssh` `Command` targeting the primary control-plane `groupcloud` gateway endpoint.
pub fn build_ssh_command(cfg: &CliConfig, remote_cmd: &str) -> Command {
    let ep = cfg
        .effective_gateways()
        .into_iter()
        .next()
        .unwrap_or_else(|| CpGatewayEndpoint {
            host: cfg.gateway_host.clone(),
            port: cfg.gateway_port,
            host_pubkey: None,
        });
    build_ssh_command_for_endpoint(cfg, &ep, remote_cmd, None)
}

async fn send_gateway_rpc_single(
    cfg: &CliConfig,
    endpoint: &CpGatewayEndpoint,
    req: &GatewayRequest,
) -> Result<GatewayResponse> {
    let kh_guard = maybe_pin_known_hosts(endpoint, &cfg.ssh_extra_args)?;

    let mut child = build_ssh_command_for_endpoint(
        cfg,
        endpoint,
        "rpc",
        kh_guard.as_ref().map(TempFileGuard::path),
    )
    .spawn()
    .context("spawning ssh client for gateway RPC")?;

    let mut stdin = child.stdin.take().context("missing ssh stdin")?;
    let payload = format!("{}\n", serde_json::to_string(req)?);
    stdin.write_all(payload.as_bytes()).await?;
    stdin.shutdown().await?;
    drop(stdin);

    let output = child.wait_with_output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "ssh gateway RPC to {}:{} failed (exit {:?}): {}",
            endpoint.host,
            endpoint.port,
            output.status.code(),
            stderr.trim()
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "empty response from gateway {}:{} (stderr: {})",
            endpoint.host,
            endpoint.port,
            stderr.trim()
        );
    }
    let resp: GatewayResponse =
        serde_json::from_str(line).with_context(|| format!("parsing gateway response: {line}"))?;
    Ok(resp)
}

/// Executes a single-shot `GatewayRequest` over `ssh -T groupcloud@<cp> rpc`, failing over
/// sequentially across all configured control-plane gateway endpoints if one is unreachable.
pub async fn send_gateway_rpc(cfg: &CliConfig, req: &GatewayRequest) -> Result<GatewayResponse> {
    let endpoints = cfg.effective_gateways();
    if endpoints.is_empty() {
        bail!("no control-plane gateway configured (run `gcl join <invite>` or `gcl init --gateway <host>`)");
    }

    let mut errors = Vec::new();
    for ep in &endpoints {
        match send_gateway_rpc_single(cfg, ep, req).await {
            Ok(resp) => return Ok(resp),
            Err(e) => errors.push(format!("{}:{} -> {e}", ep.host, ep.port)),
        }
    }
    bail!(
        "all {} control-plane gateway(s) failed:\n  {}",
        endpoints.len(),
        errors.join("\n  ")
    )
}

/// Redeems a single-use `gc1_` SSH invite over `ssh -T groupcloud@<cp> enroll` using the
/// ephemeral Ed25519 key from the invite, failing over across CP endpoints and pinning host keys.
pub async fn send_member_enroll_over_ssh(
    gateways: &[CpGatewayEndpoint],
    ephemeral_private_pem: &str,
    ssh_extra_args: &[String],
    req: &MemberEnrollRequest,
) -> Result<MemberEnrollResponse> {
    if gateways.is_empty() {
        bail!("invite contains no control-plane gateway endpoints");
    }
    let key_guard = write_secret_temp_file("gcl-invite-key", ephemeral_private_pem)?;
    let has_kh_override = ssh_extra_args
        .iter()
        .any(|a| a.contains("UserKnownHostsFile") || a.contains("StrictHostKeyChecking"));

    let mut errors = Vec::new();
    for ep in gateways {
        let kh_guard = maybe_pin_known_hosts(ep, ssh_extra_args)?;

        let mut cmd = Command::new("ssh");
        cmd.kill_on_drop(true)
            .arg("-T")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("ConnectTimeout=10")
            .arg("-i")
            .arg(&key_guard.path)
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-p")
            .arg(ep.port.to_string());
        if let Some(ref kh) = kh_guard {
            cmd.arg("-o")
                .arg("StrictHostKeyChecking=yes")
                .arg("-o")
                .arg(format!("UserKnownHostsFile={}", kh.path.display()));
        } else if !has_kh_override {
            cmd.arg("-o").arg("StrictHostKeyChecking=accept-new");
        }
        for extra in ssh_extra_args {
            cmd.arg(extra);
        }
        cmd.arg("--")
            .arg(format!("groupcloud@{}", ep.host))
            .arg("enroll")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{}:{} -> spawn failed: {e}", ep.host, ep.port));
                continue;
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let line = format!("{}\n", serde_json::to_string(req)?);
            let _ = stdin.write_all(line.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            errors.push(format!("{}:{} -> {}", ep.host, ep.port, stderr.trim()));
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let line = stdout.lines().next().unwrap_or("").trim();
        let parsed: MemberEnrollResponse = serde_json::from_str(line)
            .with_context(|| format!("parsing enrollment response from {}: {line}", ep.host))?;
        return Ok(parsed);
    }

    bail!(
        "member invite enrollment failed across all gateway(s):\n  {}",
        errors.join("\n  ")
    )
}

/// Active SSH child for `gcl proxy`, keeping any pinned temporary `known_hosts` file alive.
pub struct ProxySshSession {
    pub child: Child,
    pub endpoint: CpGatewayEndpoint,
    _known_hosts_guard: Option<TempFileGuard>,
}

/// Spawns `ssh -T groupcloud@<cp> k8s-proxy` for multiplexed Kubernetes API tunneling,
/// pinning the endpoint's SSH host key when configured and failing over across HA gateways.
pub async fn spawn_k8s_proxy_ssh(cfg: &CliConfig) -> Result<ProxySshSession> {
    let endpoints = cfg.effective_gateways();
    if endpoints.is_empty() {
        bail!("no control-plane gateway configured (run `gcl join <invite>` or `gcl init --gateway <host>`)");
    }

    // For multi-CP failover, probe endpoints with a lightweight Status RPC when multiple gateways
    // are configured so we connect `k8s-proxy` to the first reachable CP.
    let mut selected = endpoints[0].clone();
    if endpoints.len() > 1 {
        for ep in &endpoints {
            if send_gateway_rpc_single(cfg, ep, &GatewayRequest::Status)
                .await
                .is_ok()
            {
                selected = ep.clone();
                break;
            }
        }
    }

    let kh_guard = maybe_pin_known_hosts(&selected, &cfg.ssh_extra_args)?;
    let child = build_ssh_command_for_endpoint(
        cfg,
        &selected,
        "k8s-proxy",
        kh_guard.as_ref().map(TempFileGuard::path),
    )
    .stderr(Stdio::inherit())
    .spawn()
    .context("spawning ssh client for k8s-proxy")?;

    Ok(ProxySshSession {
        child,
        endpoint: selected,
        _known_hosts_guard: kh_guard,
    })
}
