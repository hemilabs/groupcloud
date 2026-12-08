use std::process::Stdio;

use anyhow::{bail, Context, Result};
use groupcloud_types::{GatewayRequest, GatewayResponse};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};

use crate::config::CliConfig;

/// Builds an `ssh` `Command` targeting the control-plane `groupcloud` gateway user.
pub fn build_ssh_command(cfg: &CliConfig, remote_cmd: &str) -> Command {
    let mut cmd = Command::new("ssh");
    cmd.kill_on_drop(true)
        .arg("-T")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-p")
        .arg(cfg.gateway_port.to_string());

    if let Some(ref identity) = cfg.ssh_identity {
        cmd.arg("-i")
            .arg(identity)
            .arg("-o")
            .arg("IdentitiesOnly=yes");
    }
    for extra in &cfg.ssh_extra_args {
        cmd.arg(extra);
    }

    cmd.arg(format!("{}@{}", cfg.gateway_user, cfg.gateway_host))
        .arg(remote_cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Executes a single-shot `GatewayRequest` over `ssh -T groupcloud@<cp> rpc`.
pub async fn send_gateway_rpc(cfg: &CliConfig, req: &GatewayRequest) -> Result<GatewayResponse> {
    let mut child = build_ssh_command(cfg, "rpc")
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
            "ssh gateway RPC failed (exit {:?}): {}",
            output.status.code(),
            stderr.trim()
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("empty response from gateway (stderr: {})", stderr.trim());
    }
    let resp: GatewayResponse =
        serde_json::from_str(line).with_context(|| format!("parsing gateway response: {line}"))?;
    Ok(resp)
}

/// Spawns `ssh -T groupcloud@<cp> k8s-proxy` for multiplexed Kubernetes API tunneling.
pub fn spawn_k8s_proxy_ssh(cfg: &CliConfig) -> Result<Child> {
    build_ssh_command(cfg, "k8s-proxy")
        .stderr(Stdio::inherit())
        .spawn()
        .context("spawning ssh client for k8s-proxy")
}
