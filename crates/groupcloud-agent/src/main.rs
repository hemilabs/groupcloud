use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use clap::Parser;
use groupcloud_types::{AgentSyncRequest, AgentSyncResponse};
use tracing::{info, warn};

use groupcloud_agent::config::AgentConfig;
use groupcloud_agent::os::{LinuxSystemBackend, SystemBackend};
use groupcloud_agent::reconciler::{normalize_k3s_version, LeaseReconciler};

#[derive(Debug, Parser)]
#[command(
    name = "groupcloud-agent",
    version,
    about = "groupcloud per-node lease and upgrade agent"
)]
struct Cli {
    #[arg(long, default_value = "/etc/groupcloud/agent.json")]
    config: PathBuf,
    #[arg(long, default_value = "/usr/local/bin/groupcloud-agent")]
    binary_path: PathBuf,
    /// Run a single sync + offline expiry pass and exit (useful for testing/diagnostics).
    #[arg(long, default_value_t = false)]
    once: bool,
}

fn detect_k3s_version() -> Option<String> {
    let out = std::process::Command::new("k3s")
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .next()
        .map(|l| normalize_k3s_version(l).to_string())
        .filter(|s| !s.is_empty())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "groupcloud_agent=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let cfg = AgentConfig::load(&cli.config)?;
    let backend = Arc::new(LinuxSystemBackend::new(cli.binary_path.clone()));
    let mut reconciler = LeaseReconciler::new(
        cfg.role,
        cfg.tailnet_ip.clone(),
        cfg.lease_cache_path(),
        env!("CARGO_PKG_VERSION").to_string(),
        backend.clone(),
    )?;

    // Always enforce offline expiry immediately on startup (e.g. after reboot while offline).
    if let Err(e) = reconciler.enforce_offline_expiry(Utc::now()) {
        warn!(error = %e, "startup offline expiry check failed");
    }

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .context("building HTTP client")?;
    let sync_url = format!("{}/agent/sync", cfg.control_plane_url.trim_end_matches('/'));

    let mut poll_tick = tokio::time::interval(Duration::from_secs(cfg.poll_interval_secs.max(1)));
    let mut watchdog_tick =
        tokio::time::interval(Duration::from_secs(cfg.watchdog_interval_secs.max(1)));

    info!(
        node = %cfg.node_name,
        role = ?cfg.role,
        sync_url = %sync_url,
        "starting groupcloud-agent"
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received shutdown signal, exiting groupcloud-agent");
                break;
            }
            _ = watchdog_tick.tick() => {
                if let Err(e) = reconciler.enforce_offline_expiry(Utc::now()) {
                    warn!(error = %e, "offline lease expiry watchdog error");
                }
            }
            _ = poll_tick.tick() => {
                let current_k3s = detect_k3s_version();
                reconciler.set_current_k3s_version(current_k3s.clone());
                let req = AgentSyncRequest {
                    node_name: cfg.node_name.clone(),
                    agent_version: env!("CARGO_PKG_VERSION").to_string(),
                    k3s_version: current_k3s,
                    active_leases: reconciler.active_lease_names(),
                    cleaned_leases: reconciler.cleaned_lease_names(),
                    reboot_required: reconciler.reboot_required(),
                    ssh_host_pubkey: None,
                    public_ip: None,
                    wg_endpoint: None,
                    behind_nat: None,
                    seen_member_wg_keys: vec![],
                };
                match http
                    .post(&sync_url)
                    .bearer_auth(&cfg.agent_token)
                    .json(&req)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        match resp.json::<AgentSyncResponse>().await {
                            Ok(sync_resp) => {
                                match reconciler.reconcile_from_server(&sync_resp, Utc::now()) {
                                    Ok(directives) => {
                                        if let Some(k3s_up) = directives.k3s_upgrade {
                                            info!(version = %k3s_up.target_version, "applying pinned k3s upgrade");
                                            let b = backend.clone();
                                            let ver = k3s_up.target_version.clone();
                                            let install_url = cfg.k3s_install_url.clone();
                                            match tokio::task::spawn_blocking(move || {
                                                b.apply_k3s_upgrade(&ver, &install_url)
                                            })
                                            .await
                                            {
                                                Ok(Ok(())) => {
                                                    info!(version = %k3s_up.target_version, "k3s upgrade completed");
                                                }
                                                Ok(Err(e)) => {
                                                    warn!(error = %e, version = %k3s_up.target_version, "k3s upgrade failed");
                                                }
                                                Err(e) => {
                                                    warn!(error = %e, "k3s upgrade task panicked");
                                                }
                                            }
                                        }
                                        if let Some(upgrade) = directives.agent_upgrade {
                                            info!(version = %upgrade.target_version, "downloading verified agent upgrade");
                                            if let Ok(bin_resp) = http.get(&upgrade.binary_url).send().await {
                                                if bin_resp.status().is_success() {
                                                    if let Ok(bytes) = bin_resp.bytes().await {
                                                        match reconciler.apply_upgrade(&bytes, &upgrade.sha256) {
                                                            Ok(()) => {
                                                                info!("upgrade applied; exiting for systemd restart");
                                                                return Ok(());
                                                            }
                                                            Err(e) => warn!(error = %e, "agent upgrade verification failed"),
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => warn!(error = %e, "failed reconciling server lease state"),
                                }
                            }
                            Err(e) => warn!(error = %e, "failed decoding AgentSyncResponse"),
                        }
                    }
                    Ok(resp) => {
                        warn!(status = %resp.status(), "control plane rejected /agent/sync");
                    }
                    Err(e) => {
                        // Control plane unreachable: offline watchdog continues enforcing lease expiry!
                        warn!(error = %e, "control plane unreachable; continuing offline watchdog");
                    }
                }

                if cli.once {
                    break;
                }
            }
        }
    }

    Ok(())
}
