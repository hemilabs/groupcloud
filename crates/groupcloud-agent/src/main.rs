use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use clap::Parser;
use groupcloud_types::{AgentSyncRequest, AgentSyncResponse, WgInterfaceConfig};
use tracing::{info, warn};

use groupcloud_agent::config::AgentConfig;
use groupcloud_agent::os::{LinuxSystemBackend, SystemBackend};
use groupcloud_agent::reconciler::{normalize_k3s_version, LeaseReconciler};

#[derive(Debug, Parser)]
#[command(
    name = "groupcloud-agent",
    version,
    about = "groupcloud per-node WireGuard, lease, and upgrade agent"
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

fn extract_url_scheme_and_port(base_url: &str) -> (&str, u16) {
    let (scheme, rest) = base_url.split_once("://").unwrap_or(("http", base_url));
    let host_port = rest.split('/').next().unwrap_or("");
    let port = host_port
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(8443);
    (scheme, port)
}

fn load_persisted_cp_urls(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default()
}

fn merge_cp_urls_from_wg(
    current: &mut Vec<String>,
    primary_url: &str,
    wg_cfg: &WgInterfaceConfig,
    persist_path: &Path,
) {
    let (scheme, port) = extract_url_scheme_and_port(primary_url);
    let mut changed = false;
    for peer in &wg_cfg.peers {
        if !peer.is_control_plane {
            continue;
        }
        if let Some(cp_ip) = peer.allowed_ips.iter().find_map(|c| c.strip_suffix("/32")) {
            let candidate = format!("{scheme}://{cp_ip}:{port}");
            if !current.contains(&candidate) {
                current.push(candidate);
                changed = true;
            }
        }
    }
    if changed {
        if let Ok(json) = serde_json::to_string_pretty(current) {
            if let Some(parent) = persist_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(persist_path, json);
        }
        info!(cp_urls = ?current, "updated control-plane failover URL list from WireGuard topology");
    }
}

async fn sync_with_failover(
    http: &reqwest::Client,
    cp_urls: &[String],
    token: &str,
    req: &AgentSyncRequest,
) -> Option<AgentSyncResponse> {
    for base in cp_urls {
        let sync_url = format!("{base}/agent/sync");
        match http
            .post(&sync_url)
            .bearer_auth(token)
            .json(req)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                match resp.json::<AgentSyncResponse>().await {
                    Ok(parsed) => return Some(parsed),
                    Err(e) => {
                        warn!(url = %sync_url, error = %e, "failed decoding AgentSyncResponse");
                    }
                }
            }
            Ok(resp) => {
                warn!(url = %sync_url, status = %resp.status(), "control plane rejected /agent/sync");
            }
            Err(e) => {
                warn!(url = %sync_url, error = %e, "control plane unreachable");
            }
        }
    }
    None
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
    reconciler.set_wireguard_paths(cfg.wg_interface.clone(), cfg.wg_private_key_path.clone());

    // Always enforce offline expiry immediately on startup (e.g. after reboot while offline).
    if let Err(e) = reconciler.enforce_offline_expiry(Utc::now()) {
        warn!(error = %e, "startup offline expiry check failed");
    }

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .context("building HTTP client")?;
    let cp_urls_cache_path = cfg.state_dir.join("cp_urls.json");
    let mut cp_urls = cfg.effective_control_plane_urls();
    for u in load_persisted_cp_urls(&cp_urls_cache_path) {
        if !u.is_empty() && !cp_urls.contains(&u) {
            cp_urls.push(u);
        }
    }

    let mut poll_tick = tokio::time::interval(Duration::from_secs(cfg.poll_interval_secs.max(1)));
    let mut watchdog_tick =
        tokio::time::interval(Duration::from_secs(cfg.watchdog_interval_secs.max(1)));

    info!(
        node = %cfg.node_name,
        role = ?cfg.role,
        cp_urls = ?cp_urls,
        wg_interface = %cfg.wg_interface,
        "starting groupcloud-agent"
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received shutdown signal, exiting groupcloud-agent");
                break;
            }
            _ = watchdog_tick.tick() => {
                let now = Utc::now();
                if let Err(e) = reconciler.enforce_offline_expiry(now) {
                    warn!(error = %e, "offline lease expiry watchdog error");
                }
                if let Err(e) = reconciler.reconcile_wg_relay_failover(now) {
                    warn!(error = %e, "WireGuard CP relay failover watchdog error");
                }
            }
            _ = poll_tick.tick() => {
                let now = Utc::now();
                let current_k3s = detect_k3s_version();
                reconciler.set_current_k3s_version(current_k3s.clone());
                let req = AgentSyncRequest {
                    node_name: cfg.node_name.clone(),
                    agent_version: env!("CARGO_PKG_VERSION").to_string(),
                    k3s_version: current_k3s,
                    active_leases: reconciler.active_lease_names(),
                    cleaned_leases: reconciler.cleaned_lease_names(),
                    reboot_required: reconciler.reboot_required(),
                    ssh_host_pubkey: reconciler.read_ssh_host_pubkey(),
                    public_ip: None,
                    wg_endpoint: None,
                    behind_nat: None,
                    seen_member_wg_keys: reconciler.seen_member_wg_keys(now),
                };

                if let Some(sync_resp) = sync_with_failover(&http, &cp_urls, &cfg.agent_token, &req).await {
                    if let Some(ref wg_cfg) = sync_resp.wg_config {
                        merge_cp_urls_from_wg(
                            &mut cp_urls,
                            &cfg.control_plane_url,
                            wg_cfg,
                            &cp_urls_cache_path,
                        );
                    }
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
                        Err(e) => warn!(error = %e, "failed reconciling server lease/WG state"),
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
