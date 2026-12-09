use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use groupcloud_types::{
    GatewayRequest, GatewayResponse, HealthSeverity, LeaseTarget, DEFAULT_LEASE_DAYS,
};

use groupcloud::cluster::{
    run_cluster_finish, run_cluster_init, ClusterFinishOptions, ClusterInitOptions,
};
use groupcloud::config::CliConfig;
use groupcloud::proxy::run_ssh_k8s_proxy;
use groupcloud::ssh::send_gateway_rpc;
use groupcloud::zipfile::{write_zip_file, ZipEntry};

#[derive(Debug, Parser)]
#[command(name = "gcl", version, about = "groupcloud member and admin CLI")]
struct Cli {
    /// Path to CLI config JSON (defaults to ~/.config/groupcloud/config.json).
    #[arg(long, env = "GROUPCLOUD_CONFIG", global = true)]
    config: Option<PathBuf>,
    /// Override gateway host without modifying saved config.
    #[arg(long, env = "GROUPCLOUD_GATEWAY", global = true)]
    gateway: Option<String>,
    /// Override gateway SSH port.
    #[arg(long, env = "GROUPCLOUD_GATEWAY_PORT", global = true)]
    gateway_port: Option<u16>,
    /// Override SSH identity file (`-i`).
    #[arg(long, env = "GROUPCLOUD_SSH_IDENTITY", global = true)]
    identity: Option<PathBuf>,
    /// Output raw JSON responses instead of formatted tables.
    #[arg(long, global = true, default_value_t = false)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Bootstrap a new groupcloud cluster (alias: `clu`).
    #[command(visible_alias = "clu")]
    Cluster {
        #[command(subcommand)]
        action: ClusterCmd,
    },
    /// Configure local CLI connection to the control-plane SSH gateway and write kubeconfig.
    Init {
        #[arg(long)]
        gateway: String,
        #[arg(long, default_value = "groupcloud")]
        user: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        identity: Option<PathBuf>,
        #[arg(long = "ssh-arg", allow_hyphen_values = true)]
        ssh_args: Vec<String>,
        #[arg(long, default_value = "127.0.0.1:16443")]
        proxy_addr: String,
        /// Skip live gateway verification during init.
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
    /// Show cluster status and your identity/role.
    Status,
    /// Run a cluster health digest across nodes, versions, reboots, and leases.
    Doctor {
        /// Exit with code 2 when the cluster is degraded (useful for scripts/cron).
        #[arg(long, default_value_t = false)]
        exit_code: bool,
    },
    /// Print or write a kubeconfig pointing kubectl/Helm at `gcl proxy`.
    Kubeconfig {
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        proxy_addr: Option<String>,
    },
    /// Open a local Kubernetes API tunnel over the SSH gateway for kubectl and Helm.
    Proxy {
        #[arg(long)]
        listen: Option<String>,
    },
    /// Manage cluster members (admin).
    Member {
        #[command(subcommand)]
        action: MemberCmd,
    },
    /// Join, inspect, or retire cluster nodes.
    Node {
        #[command(subcommand)]
        action: NodeCmd,
    },
    /// Check out, renew, list, or release dev/admin SSH leases.
    Lease {
        #[command(subcommand)]
        action: LeaseCmd,
    },
    /// Roll out target agent and/or k3s versions across active cluster nodes (admin).
    Upgrade {
        /// Target groupcloud-agent version to roll out.
        #[arg(long)]
        agent_version: Option<String>,
        /// Target k3s version to roll out (e.g., `v1.32.1+k3s1`).
        #[arg(long)]
        k3s_version: Option<String>,
        /// Limit rollout to specific node name(s); repeatable. Defaults to all active nodes.
        #[arg(long = "node")]
        nodes: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ClusterCmd {
    /// Generate a secret-free Stage-1 cloud-init bundle (zip) for control-plane node #1.
    Init(Box<ClusterInitArgs>),
    /// Finish control-plane node #1 bootstrap over SSH (no Ansible required).
    Finish(Box<ClusterFinishArgs>),
}

#[derive(Debug, Args)]
struct ClusterInitArgs {
    /// Cluster name (defaults to `groupcloud`).
    #[arg(long)]
    cluster_name: Option<String>,
    /// Failure-domain site of node #1 (e.g. `ovh-gra`, `hetzner-fsn1`).
    #[arg(long)]
    site: Option<String>,
    /// Hostname for control-plane node #1 (defaults to `cp-1`).
    #[arg(long)]
    node_name: Option<String>,
    /// Initial admin username (defaults to current `$USER`).
    #[arg(long)]
    admin: Option<String>,
    /// Initial admin Tailscale email (used in tailnet ACLs).
    #[arg(long)]
    email: Option<String>,
    /// Inline admin SSH public key(s).
    #[arg(long = "ssh-key")]
    ssh_keys: Vec<String>,
    /// Path(s) to admin `.pub` SSH public key file(s) (auto-detected if omitted).
    #[arg(long = "ssh-key-file")]
    ssh_key_files: Vec<PathBuf>,
    /// Tailnet provider (`tailscale` or `headscale`).
    #[arg(long)]
    tailnet_provider: Option<String>,
    /// Tailscale tailnet name (e.g. `myorg.ts.net`).
    #[arg(long)]
    tailnet: Option<String>,
    /// Skip tailnet ACL management (recommended if reusing a personal tailnet).
    #[arg(long, default_value_t = false)]
    unmanaged_tailnet: bool,
    /// Optional custom tailnet login server URL (e.g. Headscale URL).
    #[arg(long)]
    tailnet_login_server: Option<String>,
    /// Optional Headscale API base URL.
    #[arg(long)]
    headscale_api_base: Option<String>,
    /// Optional Headscale user name.
    #[arg(long)]
    headscale_user: Option<String>,
    /// Release binaries base URL (defaults to latest hemilabs/groupcloud release; empty skips download).
    #[arg(long)]
    release_base_url: Option<String>,
    /// Custom k3s installer URL (defaults to `https://get.k3s.io`).
    #[arg(long)]
    k3s_install_url: Option<String>,
    /// Optional explicit k3s version override (omit to float upward on stable).
    #[arg(long)]
    k3s_version: Option<String>,
    /// Output zipfile path (defaults to `groupcloud-clu-init.zip`).
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,
    /// Path to save non-secret pending cluster state.
    #[arg(long)]
    state_file: Option<PathBuf>,
    /// Print only the raw Stage-1 cloud-init script to stdout instead of writing a zipfile.
    #[arg(long, default_value_t = false)]
    raw: bool,
    /// Do not prompt interactively; use defaults and CLI flags only.
    #[arg(long, default_value_t = false)]
    non_interactive: bool,
}

#[derive(Debug, Args)]
struct ClusterFinishArgs {
    /// SSH target for node #1 (`user@host`, or `host` defaulting to `ubuntu`).
    target: String,
    /// SSH port on the target server (default 22).
    #[arg(long, short = 'p', default_value_t = 22)]
    port: u16,
    /// Extra `ssh` command-line arguments (repeatable).
    #[arg(long = "ssh-arg", allow_hyphen_values = true)]
    ssh_args: Vec<String>,
    /// Path to pending cluster state written by `gcl clu init`.
    #[arg(long)]
    state_file: Option<PathBuf>,
    /// Override cluster name.
    #[arg(long)]
    cluster_name: Option<String>,
    /// Override node #1 site.
    #[arg(long)]
    site: Option<String>,
    /// Override node #1 hostname.
    #[arg(long)]
    node_name: Option<String>,
    /// Override initial admin username.
    #[arg(long)]
    admin: Option<String>,
    /// Override initial admin Tailscale email.
    #[arg(long)]
    email: Option<String>,
    /// Inline admin SSH public key(s).
    #[arg(long = "ssh-key")]
    ssh_keys: Vec<String>,
    /// Path(s) to admin `.pub` SSH public key file(s).
    #[arg(long = "ssh-key-file")]
    ssh_key_files: Vec<PathBuf>,
    /// Tailnet provider (`tailscale` or `headscale`).
    #[arg(long)]
    tailnet_provider: Option<String>,
    /// Tailscale tailnet name (e.g. `myorg.ts.net`).
    #[arg(long, env = "GROUPCLOUD_TAILSCALE_TAILNET")]
    tailnet: Option<String>,
    /// Skip tailnet ACL management (use when sharing a personal tailnet).
    #[arg(long, default_value_t = false)]
    unmanaged_tailnet: bool,
    /// Pre-auth key for tailnet enrollment (optional in managed mode; auto-minted via OAuth).
    #[arg(
        long,
        env = "GROUPCLOUD_TAILSCALE_AUTH_KEY",
        allow_hyphen_values = true
    )]
    tailnet_auth_key: Option<String>,
    /// Optional custom tailnet login server URL (e.g. Headscale URL).
    #[arg(long, env = "GROUPCLOUD_TAILNET_LOGIN_SERVER")]
    tailnet_login_server: Option<String>,
    /// Tailscale OAuth client ID (scopes: `auth_keys`, `devices:core`, `policy_file`).
    #[arg(
        long,
        env = "GROUPCLOUD_TAILSCALE_CLIENT_ID",
        allow_hyphen_values = true
    )]
    tailscale_client_id: Option<String>,
    /// Tailscale OAuth client secret.
    #[arg(
        long,
        env = "GROUPCLOUD_TAILSCALE_CLIENT_SECRET",
        allow_hyphen_values = true
    )]
    tailscale_client_secret: Option<String>,
    /// Headscale API base URL.
    #[arg(long, env = "GROUPCLOUD_HEADSCALE_API_BASE")]
    headscale_api_base: Option<String>,
    /// Headscale API key.
    #[arg(long, env = "GROUPCLOUD_HEADSCALE_API_KEY", allow_hyphen_values = true)]
    headscale_api_key: Option<String>,
    /// Headscale user name.
    #[arg(long, env = "GROUPCLOUD_HEADSCALE_USER")]
    headscale_user: Option<String>,
    /// Release binaries base URL override.
    #[arg(long)]
    release_base_url: Option<String>,
    /// Custom k3s installer URL override.
    #[arg(long)]
    k3s_install_url: Option<String>,
    /// Optional explicit k3s version override (omit to float upward on stable).
    #[arg(long)]
    k3s_version: Option<String>,
    /// Upload `groupcloudd` and `groupcloud-agent` from a local Linux build directory over SSH.
    #[arg(long)]
    local_bin_dir: Option<PathBuf>,
    /// Additional sshd `ListenAddress` entries to preserve after lockdown (repeatable).
    #[arg(long = "extra-ssh-listen")]
    extra_ssh_listen: Vec<String>,
    /// Additional nftables input rules to preserve after lockdown (repeatable).
    #[arg(long = "extra-nft-rule")]
    extra_nft_rules: Vec<String>,
    /// Keep vendor accounts (`ubuntu`, `debian`, etc.) unlocked after lockdown.
    #[arg(long, default_value_t = false)]
    keep_vendor_accounts: bool,
    /// Skip Stage-2A configure; verify tailnet gateway and apply Stage-2B lockdown only.
    #[arg(long, default_value_t = false)]
    lockdown_only: bool,
    /// Skip the pre-lockdown tailnet gateway verification check (NOT recommended in production).
    #[arg(long, default_value_t = false)]
    skip_tailnet_verify: bool,
    /// Do not prompt interactively; fail if required inputs are missing.
    #[arg(long, default_value_t = false)]
    non_interactive: bool,
}

#[derive(Debug, Subcommand)]
enum MemberCmd {
    /// Register a new member with one or more SSH public keys (admin).
    Add {
        username: String,
        /// Inline SSH public key string(s).
        #[arg(long = "ssh-key")]
        ssh_keys: Vec<String>,
        /// Path(s) to `.pub` SSH public key file(s).
        #[arg(long = "ssh-key-file")]
        ssh_key_files: Vec<PathBuf>,
        #[arg(long, default_value_t = false)]
        admin: bool,
        #[arg(long)]
        email: Option<String>,
    },
    /// Immediately revoke a member's access, leases, and workloads (admin).
    Remove { username: String },
    /// List cluster members.
    List,
}

#[derive(Debug, Subcommand)]
enum NodeCmd {
    /// Mint a single-use, short-lived cloud-init bundle (zip) for a new worker.
    #[command(visible_alias = "join")]
    Init {
        /// Declared failure-domain site (e.g., `ovh-gra`, `hetzner-fsn1`, `home`).
        #[arg(long, default_value = "datacenter")]
        site: String,
        /// Optional coarse geographic region (e.g., `eu`, `us-east`).
        #[arg(long)]
        region: Option<String>,
        /// Optional hostname hint for the new worker.
        #[arg(long)]
        name: Option<String>,
        /// Expiration time in hours (1..=168).
        #[arg(long)]
        ttl_hours: Option<u32>,
        /// Output zipfile path (defaults to `groupcloud-node-<name|token>.zip`).
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Print only the raw cloud-init script to stdout instead of writing a zipfile.
        #[arg(long, default_value_t = false)]
        raw: bool,
    },
    /// List all cluster nodes.
    List,
    /// Drain workloads and retire a node (owner or admin).
    Retire { node_name: String },
}

#[derive(Debug, Subcommand)]
enum LeaseCmd {
    /// Check out a time-bounded SSH login on a matching cluster box.
    Create(LeaseCreateArgs),
    /// Extend an active lease.
    Renew {
        lease_name: String,
        #[arg(long, default_value_t = DEFAULT_LEASE_DAYS)]
        days: u32,
    },
    /// Release a lease early and wipe the account from the box.
    Release { lease_name: String },
    /// List your leases (or all leases with `--all` for admins).
    List {
        #[arg(long, default_value_t = false)]
        all: bool,
    },
}

#[derive(Debug, Args)]
struct LeaseCreateArgs {
    /// Select any eligible box (default if no target flag is set).
    #[arg(long, default_value_t = false)]
    any: bool,
    /// Select one of your own contributed boxes.
    #[arg(long, default_value_t = false)]
    own: bool,
    /// Select a box in a specific region.
    #[arg(long)]
    region: Option<String>,
    /// Select a box in a specific site.
    #[arg(long)]
    site: Option<String>,
    /// Select a specific box by node name.
    #[arg(long)]
    node: Option<String>,
    /// Lease duration in days.
    #[arg(long, default_value_t = DEFAULT_LEASE_DAYS)]
    days: u32,
    /// Request a privileged sudo lease (admins only).
    #[arg(long, default_value_t = false)]
    admin: bool,
}

impl LeaseCreateArgs {
    fn resolve_target(&self) -> Result<LeaseTarget> {
        let count = usize::from(self.any)
            + usize::from(self.own)
            + usize::from(self.region.is_some())
            + usize::from(self.site.is_some())
            + usize::from(self.node.is_some());
        if count > 1 {
            bail!("specify at most one of --any, --own, --region, --site, or --node");
        }
        if self.own {
            return Ok(LeaseTarget::Own);
        }
        if let Some(ref r) = self.region {
            return Ok(LeaseTarget::Region(r.clone()));
        }
        if let Some(ref s) = self.site {
            return Ok(LeaseTarget::Site(s.clone()));
        }
        if let Some(ref n) = self.node {
            return Ok(LeaseTarget::Node(n.clone()));
        }
        Ok(LeaseTarget::Any)
    }
}

fn load_effective_config(cli: &Cli) -> Result<CliConfig> {
    let path = cli
        .config
        .clone()
        .unwrap_or_else(CliConfig::default_config_path);
    let mut cfg = if path.exists() {
        CliConfig::load(&path)?
    } else if let Some(ref gw) = cli.gateway {
        CliConfig {
            gateway_host: gw.clone(),
            gateway_user: "groupcloud".to_string(),
            gateway_port: cli.gateway_port.unwrap_or(22),
            ssh_identity: cli.identity.clone(),
            ssh_extra_args: vec![],
            local_proxy_addr: "127.0.0.1:16443".to_string(),
            cluster_name: None,
            default_namespace: None,
        }
    } else {
        CliConfig::load(&path)?
    };
    if let Some(ref gw) = cli.gateway {
        cfg.gateway_host.clone_from(gw);
    }
    if let Some(port) = cli.gateway_port {
        cfg.gateway_port = port;
    }
    if let Some(ref id) = cli.identity {
        cfg.ssh_identity = Some(id.clone());
    }
    Ok(cfg)
}

fn handle_error_response(resp: GatewayResponse) -> Result<GatewayResponse> {
    if let GatewayResponse::Error(err) = resp {
        bail!("gateway error [{}]: {}", err.code, err.message);
    }
    Ok(resp)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg_path = cli
        .config
        .clone()
        .unwrap_or_else(CliConfig::default_config_path);

    match &cli.command {
        Command::Cluster { action } => match action {
            ClusterCmd::Init(args) => {
                let summary = run_cluster_init(&ClusterInitOptions {
                    cluster_name: args.cluster_name.clone(),
                    site: args.site.clone(),
                    node_name: args.node_name.clone(),
                    admin: args.admin.clone(),
                    email: args.email.clone(),
                    ssh_keys: args.ssh_keys.clone(),
                    ssh_key_files: args.ssh_key_files.clone(),
                    identity: cli.identity.clone(),
                    tailnet_provider: args.tailnet_provider.clone(),
                    tailnet: args.tailnet.clone(),
                    unmanaged_tailnet: args.unmanaged_tailnet,
                    tailnet_login_server: args.tailnet_login_server.clone(),
                    headscale_api_base: args.headscale_api_base.clone(),
                    headscale_user: args.headscale_user.clone(),
                    release_base_url: args.release_base_url.clone(),
                    k3s_install_url: args.k3s_install_url.clone(),
                    k3s_version: args.k3s_version.clone(),
                    output: args.output.clone(),
                    state_file: args.state_file.clone(),
                    raw: args.raw,
                    non_interactive: args.non_interactive,
                })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else if args.raw {
                    print!("{}", summary.cloud_init_script);
                } else if let Some(ref zp) = summary.zip_path {
                    println!("Wrote cluster init bundle to {}", zp.display());
                    println!(
                        "  Cluster:  {} (node={}, site={}, admin={})",
                        summary.cluster_name,
                        summary.node_name,
                        summary.site,
                        summary.bootstrap_admin
                    );
                    println!("  Contains: cloud-init.sh (secret-free), README.txt");
                    println!("  State:    {}", summary.state_path.display());
                    println!("Next steps:");
                    println!("  1. Install Ubuntu LTS / Debian on server #1 with your SSH pubkey + cloud-init.sh.");
                    println!("  2. Run: gcl clu finish ubuntu@<server-ip-or-hostname>");
                }
                return Ok(());
            }
            ClusterCmd::Finish(args) => {
                let kc_path = if cli.config.is_some() {
                    cfg_path
                        .parent()
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .join("kubeconfig")
                } else {
                    CliConfig::default_kubeconfig_path()
                };
                let summary = run_cluster_finish(&ClusterFinishOptions {
                    target: args.target.clone(),
                    ssh_port: args.port,
                    ssh_identity: cli.identity.clone(),
                    ssh_extra_args: args.ssh_args.clone(),
                    state_file: args.state_file.clone(),
                    config_path: cfg_path.clone(),
                    kubeconfig_path: kc_path,
                    cluster_name: args.cluster_name.clone(),
                    site: args.site.clone(),
                    node_name: args.node_name.clone(),
                    admin: args.admin.clone(),
                    email: args.email.clone(),
                    ssh_keys: args.ssh_keys.clone(),
                    ssh_key_files: args.ssh_key_files.clone(),
                    tailnet_provider: args.tailnet_provider.clone(),
                    tailnet: args.tailnet.clone(),
                    unmanaged_tailnet: args.unmanaged_tailnet.then_some(true),
                    tailnet_auth_key: args.tailnet_auth_key.clone(),
                    tailnet_login_server: args.tailnet_login_server.clone(),
                    tailscale_client_id: args.tailscale_client_id.clone(),
                    tailscale_client_secret: args.tailscale_client_secret.clone(),
                    headscale_api_base: args.headscale_api_base.clone(),
                    headscale_api_key: args.headscale_api_key.clone(),
                    headscale_user: args.headscale_user.clone(),
                    release_base_url: args.release_base_url.clone(),
                    k3s_install_url: args.k3s_install_url.clone(),
                    k3s_version: args.k3s_version.clone(),
                    local_bin_dir: args.local_bin_dir.clone(),
                    extra_ssh_listen: args.extra_ssh_listen.clone(),
                    extra_nft_rules: args.extra_nft_rules.clone(),
                    gateway_host_override: cli.gateway.clone(),
                    gateway_port_override: cli.gateway_port,
                    lock_vendor_accounts: !args.keep_vendor_accounts,
                    lockdown_only: args.lockdown_only,
                    skip_tailnet_verify: args.skip_tailnet_verify,
                    non_interactive: args.non_interactive,
                })
                .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    println!(
                        "Cluster `{}` is ready! Node `{}` is live at tailnet IP {}.",
                        summary.cluster_name, summary.node_name, summary.tailnet_ip
                    );
                    println!("  Saved CLI config: {}", summary.config_path.display());
                    println!("  Wrote kubeconfig: {}", summary.kubeconfig_path.display());
                    println!("Next steps:");
                    println!("  gcl status                   # inspect cluster");
                    println!("  gcl node init                # add worker nodes #2+");
                    println!("  gcl lease create --days 3    # check out a dev SSH login");
                    println!(
                        "  gcl proxy & export KUBECONFIG={}",
                        summary.kubeconfig_path.display()
                    );
                }
                return Ok(());
            }
        },
        Command::Init {
            gateway,
            user,
            port,
            identity,
            ssh_args,
            proxy_addr,
            offline,
        } => {
            let mut cfg = CliConfig {
                gateway_host: gateway.clone(),
                gateway_user: user.clone(),
                gateway_port: *port,
                ssh_identity: identity.clone(),
                ssh_extra_args: ssh_args.clone(),
                local_proxy_addr: proxy_addr.clone(),
                cluster_name: None,
                default_namespace: None,
            };
            if !*offline {
                let resp =
                    handle_error_response(send_gateway_rpc(&cfg, &GatewayRequest::Status).await?)?;
                if let GatewayResponse::Status(st) = resp {
                    cfg.cluster_name = Some(st.cluster_name);
                    cfg.default_namespace = Some(format!("gc-{}", st.caller));
                }
            }
            cfg.save(&cfg_path)?;
            let kc_path = CliConfig::default_kubeconfig_path();
            if let Some(parent) = kc_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&kc_path, cfg.render_kubeconfig(None))?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&cfg)?);
            } else {
                println!("Saved config to {}", cfg_path.display());
                println!("Wrote kubeconfig to {}", kc_path.display());
                println!(
                    "Run `gcl proxy` and set `export KUBECONFIG={}` to use kubectl/helm.",
                    kc_path.display()
                );
            }
            return Ok(());
        }
        Command::Kubeconfig { output, proxy_addr } => {
            let cfg = load_effective_config(&cli)?;
            let yaml = cfg.render_kubeconfig(proxy_addr.as_deref());
            if let Some(ref out_path) = output {
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(out_path, &yaml)?;
                eprintln!("Wrote kubeconfig to {}", out_path.display());
            } else {
                print!("{yaml}");
            }
            return Ok(());
        }
        Command::Proxy { listen } => {
            let cfg = load_effective_config(&cli)?;
            let addr = listen.as_deref().unwrap_or(&cfg.local_proxy_addr);
            return run_ssh_k8s_proxy(&cfg, addr).await;
        }
        _ => {}
    }

    let cfg = load_effective_config(&cli)?;
    let doctor_exit_code = matches!(cli.command, Command::Doctor { exit_code: true });
    let node_zip_output = match &cli.command {
        Command::Node {
            action:
                NodeCmd::Init {
                    output,
                    name,
                    raw: false,
                    ..
                },
        } => Some((output.clone(), name.clone())),
        _ => None,
    };
    let (req, raw_script) = match &cli.command {
        Command::Status => (GatewayRequest::Status, false),
        Command::Doctor { .. } => (GatewayRequest::Doctor, false),
        Command::Member { action } => match action {
            MemberCmd::Add {
                username,
                ssh_keys,
                ssh_key_files,
                admin,
                email,
            } => {
                let mut all_keys = ssh_keys.clone();
                for f in ssh_key_files {
                    let content = std::fs::read_to_string(f)
                        .with_context(|| format!("reading SSH key file {}", f.display()))?;
                    for line in content.lines() {
                        let t = line.trim();
                        if !t.is_empty() && !t.starts_with('#') {
                            all_keys.push(t.to_string());
                        }
                    }
                }
                (
                    GatewayRequest::MemberAdd {
                        username: username.clone(),
                        ssh_public_keys: all_keys,
                        admin: *admin,
                        tailnet_email: email.clone(),
                        quota: None,
                    },
                    false,
                )
            }
            MemberCmd::Remove { username } => (
                GatewayRequest::MemberRemove {
                    username: username.clone(),
                },
                false,
            ),
            MemberCmd::List => (GatewayRequest::MemberList, false),
        },
        Command::Node { action } => match action {
            NodeCmd::Init {
                site,
                region,
                name,
                ttl_hours,
                raw,
                ..
            } => (
                GatewayRequest::NodeJoin {
                    role: groupcloud_types::NodeRole::Worker,
                    site: site.clone(),
                    region: region.clone(),
                    node_name_hint: name.clone(),
                    ttl_hours: *ttl_hours,
                },
                *raw,
            ),
            NodeCmd::List => (GatewayRequest::NodeList, false),
            NodeCmd::Retire { node_name } => (
                GatewayRequest::NodeRetire {
                    node_name: node_name.clone(),
                },
                false,
            ),
        },
        Command::Lease { action } => match action {
            LeaseCmd::Create(args) => (
                GatewayRequest::LeaseCreate {
                    target: args.resolve_target()?,
                    days: args.days,
                    privileged: args.admin,
                },
                false,
            ),
            LeaseCmd::Renew { lease_name, days } => (
                GatewayRequest::LeaseRenew {
                    lease_name: lease_name.clone(),
                    days: *days,
                },
                false,
            ),
            LeaseCmd::Release { lease_name } => (
                GatewayRequest::LeaseRelease {
                    lease_name: lease_name.clone(),
                },
                false,
            ),
            LeaseCmd::List { all } => (GatewayRequest::LeaseList { all: *all }, false),
        },
        Command::Upgrade {
            agent_version,
            k3s_version,
            nodes,
        } => {
            if agent_version.is_none() && k3s_version.is_none() {
                bail!("specify at least one of --agent-version or --k3s-version");
            }
            (
                GatewayRequest::ClusterUpgrade {
                    target_agent_version: agent_version.clone(),
                    target_k3s_version: k3s_version.clone(),
                    nodes: nodes.clone(),
                },
                false,
            )
        }
        Command::Cluster { .. }
        | Command::Init { .. }
        | Command::Kubeconfig { .. }
        | Command::Proxy { .. } => {
            unreachable!()
        }
    };

    let resp = handle_error_response(send_gateway_rpc(&cfg, &req).await?)?;
    let doctor_unhealthy = matches!(&resp, GatewayResponse::Doctor(report) if !report.healthy);
    if cli.json {
        let json = match &resp {
            GatewayResponse::Status(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Doctor(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Member(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Members(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::JoinSnippet(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Nodes(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Node(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Lease(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Leases(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Gateways(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Invite(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Invites(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Devices(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::WgPeer(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::WgPeers(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::WgClientConfig(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Ok { .. } | GatewayResponse::Error(_) => {
                serde_json::to_string_pretty(&resp)?
            }
        };
        println!("{json}");
        if doctor_exit_code && doctor_unhealthy {
            std::process::exit(2);
        }
        return Ok(());
    }

    if !cli.json && !raw_script {
        if let (GatewayResponse::JoinSnippet(snippet), Some((out_opt, name_hint))) =
            (&resp, node_zip_output)
        {
            let zip_path = out_opt.unwrap_or_else(|| {
                let stem = name_hint.as_deref().unwrap_or(&snippet.token_name);
                PathBuf::from(format!("groupcloud-node-{stem}.zip"))
            });
            let readme = format!(
                "groupcloud worker join bundle\n\
                 =============================\n\
                 Token:   {}\n\
                 Owner:   {}\n\
                 Site:    {}\n\
                 Expires: {}\n\n\
                 Next steps:\n\
                 1. Cloud/dedicated server (OVH, Hetzner, etc.):\n\
                    Paste `cloud-init.sh` into the provider's cloud-init / User Data field\n\
                    when installing a fresh Ubuntu LTS or Debian OS.\n\
                 2. Home machine (no cloud-init field):\n\
                    Copy `cloud-init.sh` to the fresh OS install and run:\n\
                      sudo bash cloud-init.sh\n\n\
                 Monitor admission from your laptop:\n\
                   gcl node list\n",
                snippet.token_name, snippet.owner, snippet.site, snippet.expires_at
            );
            write_zip_file(
                &zip_path,
                &[
                    ZipEntry {
                        name: "cloud-init.sh",
                        data: snippet.cloud_init_script.as_bytes(),
                        unix_mode: 0o755,
                    },
                    ZipEntry {
                        name: "README.txt",
                        data: readme.as_bytes(),
                        unix_mode: 0o644,
                    },
                ],
            )?;
            println!("Wrote worker join bundle to {}", zip_path.display());
            println!(
                "  Token:   {} (owner={}, site={}, expires={})",
                snippet.token_name, snippet.owner, snippet.site, snippet.expires_at
            );
            println!("  Contains: cloud-init.sh, README.txt");
            println!("  Next: unzip and paste cloud-init.sh into your provider's cloud-init field (or run `sudo bash cloud-init.sh` on a home box).");
            return Ok(());
        }
    }

    print_human_response(&resp, raw_script);
    if doctor_exit_code && doctor_unhealthy {
        std::process::exit(2);
    }
    Ok(())
}

fn print_human_response(resp: &GatewayResponse, raw_script: bool) {
    match resp {
        GatewayResponse::Status(s) => {
            println!("Cluster:       {}", s.cluster_name);
            println!(
                "Caller:        {} ({})",
                s.caller,
                if s.is_admin { "admin" } else { "member" }
            );
            println!("Daemon:        {}", s.daemon_version);
            println!("Members:       {}", s.member_count);
            println!("Nodes:         {}", s.node_count);
            println!("Active leases: {}", s.active_lease_count);
        }
        GatewayResponse::Doctor(report) => {
            println!(
                "Cluster health: {}",
                if report.healthy {
                    "HEALTHY"
                } else {
                    "DEGRADED"
                }
            );
            println!("Checked at:     {}", report.checked_at.to_rfc3339());
            if report.findings.is_empty() {
                println!("No issues found.");
            } else {
                println!("Findings ({}):", report.findings.len());
                for f in &report.findings {
                    let sev = match f.severity {
                        HealthSeverity::Info => "INFO",
                        HealthSeverity::Warning => "WARNING",
                        HealthSeverity::Critical => "CRITICAL",
                    };
                    println!("  [{sev:<8}] {}: {}", f.component, f.message);
                }
            }
        }
        GatewayResponse::Member(m) => {
            println!(
                "Member {} (uid={}, admin={}, ns={}, keys={})",
                m.username, m.uid, m.admin, m.namespace, m.key_count
            );
        }
        GatewayResponse::Members(list) => {
            println!(
                "{:<16} {:<7} {:<6} {:<18} {:<5} REVOKED",
                "USER", "UID", "ADMIN", "NAMESPACE", "KEYS"
            );
            for m in list {
                println!(
                    "{:<16} {:<7} {:<6} {:<18} {:<5} {}",
                    m.username, m.uid, m.admin, m.namespace, m.key_count, m.revoked
                );
            }
        }
        GatewayResponse::JoinSnippet(s) => {
            if raw_script {
                print!("{}", s.cloud_init_script);
            } else {
                eprintln!(
                    "# Single-use join snippet {} (owner={}, site={}, expires={})",
                    s.token_name, s.owner, s.site, s.expires_at
                );
                print!("{}", s.cloud_init_script);
            }
        }
        GatewayResponse::Node(n) => {
            println!(
                "Node {} (owner={}, site={}, role={:?}, ip={}, phase={:?})",
                n.node_name, n.owner, n.site, n.role, n.tailnet_ip, n.phase
            );
        }
        GatewayResponse::Nodes(list) => {
            println!(
                "{:<22} {:<12} {:<16} {:<14} {:<16} {:<10} REBOOT",
                "NODE", "OWNER", "SITE", "ROLE", "TAILNET_IP", "PHASE"
            );
            for n in list {
                println!(
                    "{:<22} {:<12} {:<16} {:<14} {:<16} {:<10} {}",
                    n.node_name,
                    n.owner,
                    n.site,
                    n.role.as_label_value(),
                    n.tailnet_ip,
                    format!("{:?}", n.phase),
                    if n.reboot_required { "required" } else { "no" }
                );
            }
        }
        GatewayResponse::Lease(l) => {
            println!("Lease:      {}", l.lease_name);
            println!(
                "Node:       {} ({})",
                l.node_name,
                l.tailnet_ip.as_deref().unwrap_or("-")
            );
            println!("User:       {} (uid={})", l.member, l.uid);
            println!("Privileged: {}", l.privileged);
            println!("Expires:    {}", l.expires_at);
            if let Some(ref ip) = l.tailnet_ip {
                println!("Connect:    ssh {}@{}", l.member, ip);
            }
        }
        GatewayResponse::Leases(list) => {
            println!(
                "{:<24} {:<12} {:<18} {:<16} {:<6} {:<10} EXPIRES",
                "LEASE", "MEMBER", "NODE", "TAILNET_IP", "ADMIN", "PHASE"
            );
            for l in list {
                println!(
                    "{:<24} {:<12} {:<18} {:<16} {:<6} {:<10} {}",
                    l.lease_name,
                    l.member,
                    l.node_name,
                    l.tailnet_ip.as_deref().unwrap_or("-"),
                    l.privileged,
                    format!("{:?}", l.phase),
                    l.expires_at.to_rfc3339()
                );
            }
        }
        GatewayResponse::Ok { message } => println!("{message}"),
        GatewayResponse::Error(err) => eprintln!("Error [{}]: {}", err.code, err.message),
        other => println!(
            "{}",
            serde_json::to_string_pretty(other).unwrap_or_default()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn clu_and_node_join_aliases_parse() {
        let clu_init =
            Cli::try_parse_from(["gcl", "clu", "init", "--non-interactive"]).expect("gcl clu init");
        assert!(matches!(
            clu_init.command,
            Command::Cluster {
                action: ClusterCmd::Init(_)
            }
        ));

        let clu_finish = Cli::try_parse_from(["gcl", "clu", "finish", "ubuntu@1.2.3.4"])
            .expect("gcl clu finish");
        assert!(matches!(
            clu_finish.command,
            Command::Cluster {
                action: ClusterCmd::Finish(_)
            }
        ));

        let node_init = Cli::try_parse_from(["gcl", "node", "init"]).expect("gcl node init");
        assert!(matches!(
            node_init.command,
            Command::Node {
                action: NodeCmd::Init { .. }
            }
        ));

        let node_join = Cli::try_parse_from(["gcl", "node", "join", "--site", "home", "--raw"])
            .expect("gcl node join alias");
        assert!(matches!(
            node_join.command,
            Command::Node {
                action: NodeCmd::Init { raw: true, .. }
            }
        ));
    }

    #[test]
    fn leading_hyphen_secrets_and_ssh_args_parse() {
        let hs_key = "-9GfZ81o2g.vai5h77w08V3oEqD6FIreg7Rr-c5Ft7w3I2igGCPMME";
        let finish = Cli::try_parse_from([
            "gcl",
            "clu",
            "finish",
            "ubuntu@127.0.0.1",
            "--tailnet-auth-key",
            "-tskey-auth-123",
            "--tailscale-client-id",
            "-client-id",
            "--tailscale-client-secret",
            "-client-secret",
            "--headscale-api-key",
            hs_key,
            "--ssh-arg",
            "-o",
            "--ssh-arg",
            "StrictHostKeyChecking=no",
        ])
        .expect("leading-hyphen secret and ssh-arg values should parse");
        let Command::Cluster {
            action: ClusterCmd::Finish(args),
        } = finish.command
        else {
            panic!("expected ClusterCmd::Finish");
        };
        assert_eq!(args.tailnet_auth_key.as_deref(), Some("-tskey-auth-123"));
        assert_eq!(args.tailscale_client_id.as_deref(), Some("-client-id"));
        assert_eq!(
            args.tailscale_client_secret.as_deref(),
            Some("-client-secret")
        );
        assert_eq!(args.headscale_api_key.as_deref(), Some(hs_key));
        assert_eq!(args.ssh_args, vec!["-o", "StrictHostKeyChecking=no"]);

        let init = Cli::try_parse_from([
            "gcl",
            "init",
            "--gateway",
            "100.64.0.1",
            "--ssh-arg",
            "-o",
            "--ssh-arg",
            "BatchMode=yes",
        ])
        .expect("gcl init --ssh-arg with leading hyphen should parse");
        let Command::Init { ssh_args, .. } = init.command else {
            panic!("expected Command::Init");
        };
        assert_eq!(ssh_args, vec!["-o", "BatchMode=yes"]);
    }
}
