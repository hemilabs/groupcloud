use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::Duration;
use clap::{Parser, Subcommand};
use groupcloud_types::{
    JoinToken, Lease, ManagedNode, Member, MemberInvite, WgPeer, DEFAULT_MEMBER_WG_SUBNET,
    DEFAULT_NODE_WG_SUBNET, DEFAULT_STALE_DEVICE_DAYS, DEFAULT_WG_PORT,
};
use kube::config::Kubeconfig;
use kube::{Client, Config, CustomResourceExt};
use tokio::net::TcpListener;
use tracing::{info, warn};

use groupcloudd::gateway::{
    fetch_authorized_keys, run_invite_enroll_bridge, run_ssh_bridge, serve_unix_gateway,
    GatewayState,
};
use groupcloudd::k8s_proxy::K8sImpersonationProxy;
use groupcloudd::node_api;
use groupcloudd::service::{ControlPlaneBootstrap, GroupcloudService, ServiceConfig};
use groupcloudd::store::{KubeStateStore, MemoryStateStore, StateStore};

#[derive(Debug, Parser)]
#[command(
    name = "groupcloudd",
    version,
    about = "groupcloud control-plane daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the control-plane daemon (reconcilers, internal node API, Unix SSH gateway).
    Serve(Box<ServeArgs>),
    /// OpenSSH `AuthorizedKeysCommand` helper for the restricted `groupcloud` user.
    AuthKeys {
        #[arg(long, default_value = "/run/groupcloudd/gateway.sock")]
        socket: PathBuf,
        /// Optional username argument passed by sshd (`%u`).
        #[arg(default_value = "groupcloud")]
        _user: String,
    },
    /// OpenSSH `ForceCommand` bridge invoked by sshd for authenticated members or single-use invites.
    SshBridge {
        #[arg(long, default_value = "/run/groupcloudd/gateway.sock")]
        socket: PathBuf,
        #[arg(long)]
        member: Option<String>,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        invite: Option<String>,
    },
    /// Print all groupcloud Kubernetes CRD manifests as multi-document YAML.
    PrintCrds,
}

#[derive(Debug, Parser)]
struct ServeArgs {
    #[arg(long, env = "GROUPCLOUD_CLUSTER_NAME", default_value = "groupcloud")]
    cluster_name: String,
    #[arg(long, env = "GROUPCLOUD_NODE_LISTEN", default_value = "0.0.0.0:8443")]
    node_listen: SocketAddr,
    #[arg(
        long,
        env = "GROUPCLOUD_GATEWAY_SOCKET",
        default_value = "/run/groupcloudd/gateway.sock"
    )]
    gateway_socket: PathBuf,
    #[arg(long, env = "GROUPCLOUD_GATEWAY_SOCKET_MODE", default_value = "0660")]
    gateway_socket_mode: String,
    #[arg(
        long,
        env = "GROUPCLOUD_BRIDGE_BIN",
        default_value = "/usr/local/bin/groupcloudd"
    )]
    bridge_bin: String,
    #[arg(long, env = "GROUPCLOUD_ENROLL_URL")]
    enroll_url: String,
    #[arg(
        long,
        env = "GROUPCLOUD_K3S_URL",
        default_value = "https://127.0.0.1:6443"
    )]
    k3s_url: String,
    #[arg(
        long,
        env = "GROUPCLOUD_K3S_TOKEN",
        default_value = "",
        allow_hyphen_values = true
    )]
    k3s_token: String,
    #[arg(long, env = "GROUPCLOUD_K3S_TOKEN_FILE")]
    k3s_token_file: Option<PathBuf>,
    #[arg(
        long,
        env = "GROUPCLOUD_K3S_INSTALL_URL",
        default_value = "https://get.k3s.io"
    )]
    k3s_install_url: String,
    #[arg(long, env = "KUBECONFIG")]
    kubeconfig: Option<PathBuf>,
    /// Use in-memory store instead of Kubernetes (only for local smoke testing).
    #[arg(long, default_value_t = false)]
    in_memory: bool,
    #[arg(
        long,
        env = "GROUPCLOUD_AGENT_BINARIES_DIR",
        default_value = "/var/lib/groupcloudd/binaries"
    )]
    agent_binaries_dir: PathBuf,
    #[arg(
        long,
        env = "GROUPCLOUD_NODE_WG_SUBNET",
        default_value = DEFAULT_NODE_WG_SUBNET
    )]
    node_wg_subnet: String,
    #[arg(
        long,
        env = "GROUPCLOUD_MEMBER_WG_SUBNET",
        default_value = DEFAULT_MEMBER_WG_SUBNET
    )]
    member_wg_subnet: String,
    #[arg(long, env = "GROUPCLOUD_WG_PORT", default_value_t = DEFAULT_WG_PORT)]
    wg_port: u16,
    #[arg(long, env = "GROUPCLOUD_CP_SSH_PORT", default_value_t = 22)]
    cp_ssh_port: u16,
    #[arg(long, env = "GROUPCLOUD_BOOTSTRAP_ADMIN")]
    bootstrap_admin: Option<String>,
    #[arg(long, env = "GROUPCLOUD_BOOTSTRAP_ADMIN_KEY")]
    bootstrap_admin_key: Option<String>,
    #[arg(long, env = "GROUPCLOUD_BOOTSTRAP_ADMIN_KEY_FILE")]
    bootstrap_admin_key_file: Option<PathBuf>,
    #[arg(long, env = "GROUPCLOUD_CP_NODE_NAME")]
    cp_node_name: Option<String>,
    #[arg(long, env = "GROUPCLOUD_CP_SITE", default_value = "datacenter")]
    cp_site: String,
    #[arg(long, env = "GROUPCLOUD_CP_WG_IP", alias = "cp-tailnet-ip")]
    cp_wg_ip: Option<String>,
    #[arg(long, env = "GROUPCLOUD_CP_WG_PUBKEY")]
    cp_wg_pubkey: Option<String>,
    #[arg(long, env = "GROUPCLOUD_CP_WG_PUBKEY_FILE")]
    cp_wg_pubkey_file: Option<PathBuf>,
    #[arg(long, env = "GROUPCLOUD_CP_PUBLIC_IP")]
    cp_public_ip: Option<String>,
    #[arg(long, env = "GROUPCLOUD_CP_SSH_HOST_PUBKEY")]
    cp_ssh_host_pubkey: Option<String>,
    #[arg(long, env = "GROUPCLOUD_CP_SSH_HOST_PUBKEY_FILE")]
    cp_ssh_host_pubkey_file: Option<PathBuf>,
    #[arg(long, env = "GROUPCLOUD_CP_AGENT_TOKEN", allow_hyphen_values = true)]
    cp_agent_token: Option<String>,
    #[arg(long, env = "GROUPCLOUD_RECONCILE_INTERVAL_SECS", default_value_t = 10)]
    reconcile_interval_secs: u64,
    #[arg(long, env = "GROUPCLOUD_VANISH_GRACE_SECS", default_value_t = 86_400)]
    vanish_grace_secs: i64,
    #[arg(long, env = "GROUPCLOUD_MAX_LEASE_DAYS", default_value_t = 30)]
    max_lease_days: u32,
    #[arg(
        long,
        env = "GROUPCLOUD_STALE_DEVICE_DAYS",
        default_value_t = DEFAULT_STALE_DEVICE_DAYS
    )]
    stale_device_days: u32,
    #[arg(long, env = "GROUPCLOUD_ALERT_WEBHOOK_URL")]
    alert_webhook_url: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::AuthKeys { socket, .. } => {
            let output = fetch_authorized_keys(&socket).await?;
            print!("{output}");
            Ok(())
        }
        Command::SshBridge {
            socket,
            member,
            device,
            invite,
        } => {
            let orig = std::env::var("SSH_ORIGINAL_COMMAND").unwrap_or_default();
            let res = if let Some(invite_id) = invite {
                run_invite_enroll_bridge(&socket, &invite_id, &orig).await
            } else if let Some(member_name) = member {
                run_ssh_bridge(&socket, &member_name, device.as_deref(), &orig).await
            } else {
                Err(anyhow::anyhow!(
                    "ssh-bridge requires either --member or --invite"
                ))
            };
            match res {
                Ok(()) => std::process::exit(0),
                Err(e) => {
                    eprintln!("ssh-bridge error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Command::PrintCrds => {
            for crd in [
                Member::crd(),
                JoinToken::crd(),
                ManagedNode::crd(),
                Lease::crd(),
                MemberInvite::crd(),
                WgPeer::crd(),
            ] {
                println!("---\n{}", serde_yaml::to_string(&crd)?);
            }
            Ok(())
        }
        Command::Serve(args) => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "groupcloudd=info,groupcloud_wg=info".into()),
                )
                .init();
            run_serve(*args).await
        }
    }
}

fn validate_kube_config(cfg: &Config) -> Result<()> {
    if cfg.accept_invalid_certs {
        anyhow::bail!(
            "Kubernetes client config for {} enables insecure-skip-tls-verify, which is not permitted",
            cfg.cluster_url
        );
    }
    if cfg.cluster_url.scheme_str() != Some("https")
        || cfg.cluster_url.host().is_none_or(str::is_empty)
    {
        anyhow::bail!(
            "Kubernetes client cluster URL '{}' must use https://",
            cfg.cluster_url
        );
    }
    Ok(())
}

fn read_opt_trimmed_file(val: Option<&str>, file: Option<&std::path::Path>) -> Option<String> {
    if let Some(v) = val.filter(|s| !s.trim().is_empty()) {
        return Some(v.trim().to_string());
    }
    file.and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

async fn run_serve(args: ServeArgs) -> Result<()> {
    let socket_mode = u32::from_str_radix(args.gateway_socket_mode.trim_start_matches("0o"), 8)
        .context("parsing --gateway-socket-mode as octal")?;

    let k3s_token = if let Some(ref path) = args.k3s_token_file {
        std::fs::read_to_string(path)
            .with_context(|| format!("reading k3s token file {}", path.display()))?
            .trim()
            .to_string()
    } else {
        args.k3s_token.clone()
    };

    let (store, k8s_proxy): (Arc<dyn StateStore>, Option<Arc<K8sImpersonationProxy>>) = if args
        .in_memory
    {
        (Arc::new(MemoryStateStore::new()), None)
    } else {
        let cfg = if let Some(ref kc_path) = args.kubeconfig {
            let kc = Kubeconfig::read_from(kc_path)
                .with_context(|| format!("reading kubeconfig {}", kc_path.display()))?;
            Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default()).await?
        } else {
            Config::infer().await?
        };
        validate_kube_config(&cfg)?;
        let client = Client::try_from(cfg)?;
        let proxy = if let Some(ref kc_path) = args.kubeconfig {
            Some(Arc::new(K8sImpersonationProxy::from_kubeconfig_path(
                kc_path,
            )?))
        } else {
            None
        };
        (Arc::new(KubeStateStore::new(client)), proxy)
    };

    let svc_cfg = ServiceConfig {
        cluster_name: args.cluster_name.clone(),
        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
        enroll_base_url: args.enroll_url.clone(),
        k3s_server_url: args.k3s_url.clone(),
        k3s_join_token: k3s_token,
        k3s_install_url: args.k3s_install_url.clone(),
        agent_binaries_dir: args.agent_binaries_dir.clone(),
        node_wg_subnet: args.node_wg_subnet.clone(),
        member_wg_subnet: args.member_wg_subnet.clone(),
        wg_port: args.wg_port,
        cp_ssh_port: args.cp_ssh_port,
        max_lease_days: args.max_lease_days,
        stale_device_days: args.stale_device_days,
        vanish_grace_period: Duration::seconds(args.vanish_grace_secs),
        alert_webhook_url: args
            .alert_webhook_url
            .clone()
            .filter(|u| !u.trim().is_empty()),
        ..ServiceConfig::default()
    };

    let service = Arc::new(GroupcloudService::new(store, svc_cfg));
    service.ensure_crds().await?;

    if let Some(ref admin_user) = args.bootstrap_admin {
        let keys: Vec<String> = if let Some(ref k) = args.bootstrap_admin_key {
            vec![k.clone()]
        } else if let Some(ref f) = args.bootstrap_admin_key_file {
            std::fs::read_to_string(f)
                .with_context(|| format!("reading bootstrap admin key {}", f.display()))?
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_string)
                .collect()
        } else {
            anyhow::bail!(
                "--bootstrap-admin requires --bootstrap-admin-key or --bootstrap-admin-key-file"
            );
        };
        service
            .ensure_bootstrap_admin(admin_user, keys, None)
            .await?;
    }

    if let (Some(ref cp_name), Some(ref cp_ip), Some(ref cp_tok)) =
        (&args.cp_node_name, &args.cp_wg_ip, &args.cp_agent_token)
    {
        let owner = args.bootstrap_admin.as_deref().unwrap_or("admin");
        let wg_pubkey = read_opt_trimmed_file(
            args.cp_wg_pubkey.as_deref(),
            args.cp_wg_pubkey_file.as_deref(),
        )
        .unwrap_or_default();
        let ssh_host_pubkey = read_opt_trimmed_file(
            args.cp_ssh_host_pubkey.as_deref(),
            args.cp_ssh_host_pubkey_file.as_deref(),
        )
        .or_else(|| {
            std::fs::read_to_string("/etc/ssh/ssh_host_ed25519_key.pub")
                .ok()
                .and_then(|s| groupcloud_types::validate_ssh_public_key(&s).ok())
        });
        let public_ip = args
            .cp_public_ip
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let wg_endpoint = public_ip
            .as_ref()
            .map(|ip| format!("{ip}:{}", args.wg_port));

        service
            .ensure_control_plane_node(ControlPlaneBootstrap {
                node_name: cp_name.clone(),
                owner: owner.to_string(),
                site: args.cp_site.clone(),
                region: None,
                wg_ip: cp_ip.clone(),
                wg_public_key: wg_pubkey,
                public_ip,
                wg_endpoint,
                ssh_host_pubkey,
                agent_token: cp_tok.clone(),
            })
            .await?;
    }

    // Run initial reconciliation pass.
    if let Err(e) = service.reconcile_once(chrono::Utc::now()).await {
        warn!(error = %e, "initial reconciliation encountered an error");
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Periodic reconciler task.
    let rec_svc = service.clone();
    let mut rec_shutdown = shutdown_rx.clone();
    let rec_interval = std::time::Duration::from_secs(args.reconcile_interval_secs.max(1));
    let reconciler_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(rec_interval);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = rec_shutdown.changed() => break,
                _ = ticker.tick() => {
                    if let Err(e) = rec_svc.reconcile_once(chrono::Utc::now()).await {
                        warn!(error = %e, "reconciliation tick failed");
                    }
                }
            }
        }
    });

    // Unix socket gateway task.
    let gw_state = GatewayState {
        service: service.clone(),
        k8s_proxy,
        bridge_bin: args.bridge_bin.clone(),
        socket_path: args.gateway_socket.to_string_lossy().into_owned(),
    };
    let gw_socket = args.gateway_socket.clone();
    let gw_shutdown = shutdown_rx.clone();
    let gateway_handle = tokio::spawn(async move {
        if let Err(e) = serve_unix_gateway(gw_socket, socket_mode, gw_state, gw_shutdown).await {
            warn!(error = %e, "unix gateway exited with error");
        }
    });

    // WireGuard-only internal node API HTTP listener.
    let listener = TcpListener::bind(args.node_listen)
        .await
        .with_context(|| format!("binding node API on {}", args.node_listen))?;
    info!(addr = %args.node_listen, "listening on internal node API");

    let node_app = node_api::router(service);
    let mut http_shutdown = shutdown_rx.clone();
    axum::serve(listener, node_app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
            let _ = http_shutdown.changed().await;
        })
        .await?;

    let _ = reconciler_handle.await;
    let _ = gateway_handle.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_kube_config_accepts_verified_https() {
        let cfg = Config::new("https://127.0.0.1:6443".parse().expect("valid uri"));
        validate_kube_config(&cfg).expect("verified https config should pass");
    }

    #[test]
    fn validate_kube_config_rejects_accept_invalid_certs() {
        let mut cfg = Config::new("https://127.0.0.1:6443".parse().expect("valid uri"));
        cfg.accept_invalid_certs = true;
        let Err(err) = validate_kube_config(&cfg) else {
            panic!("expected accept_invalid_certs to be rejected");
        };
        assert!(
            err.to_string().contains("insecure-skip-tls-verify"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn validate_kube_config_rejects_plaintext_http() {
        let cfg = Config::new("http://10.0.0.5:8080".parse().expect("valid uri"));
        let Err(err) = validate_kube_config(&cfg) else {
            panic!("expected http:// cluster_url to be rejected");
        };
        assert!(
            err.to_string().contains("https://"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn validate_kube_config_rejects_hostless_https() {
        let cfg = Config::new("https://:6443".parse().expect("valid uri"));
        let Err(err) = validate_kube_config(&cfg) else {
            panic!("expected hostless https://:6443 cluster_url to be rejected");
        };
        assert!(
            err.to_string().contains("https://"),
            "unexpected error: {err:#}"
        );
    }

    #[tokio::test]
    async fn validate_kube_config_rejects_insecure_kubeconfig_yaml() {
        let kc = Kubeconfig::from_yaml(
            r"apiVersion: v1
kind: Config
current-context: default
contexts:
- name: default
  context:
    cluster: default
    user: default
clusters:
- name: default
  cluster:
    server: https://127.0.0.1:6443
    insecure-skip-tls-verify: true
users:
- name: default
  user:
    token: test-token
",
        )
        .expect("parse kubeconfig");
        let cfg = Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default())
            .await
            .expect("load config");
        let Err(err) = validate_kube_config(&cfg) else {
            panic!("expected insecure kubeconfig to fail validation");
        };
        assert!(
            err.to_string().contains("insecure-skip-tls-verify"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn serve_leading_hyphen_secret_flags_parse() {
        let cli = Cli::try_parse_from([
            "groupcloudd",
            "serve",
            "--enroll-url",
            "http://10.200.0.1:8443",
            "--k3s-token",
            "-k3s-token",
            "--cp-agent-token",
            "-agent-token",
        ])
        .expect("leading-hyphen secret flags should parse");
        let Command::Serve(args) = cli.command else {
            panic!("expected Command::Serve");
        };
        assert_eq!(args.k3s_token, "-k3s-token");
        assert_eq!(args.cp_agent_token.as_deref(), Some("-agent-token"));
    }
}
