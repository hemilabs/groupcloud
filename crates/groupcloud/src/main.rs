use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use groupcloud_types::{
    GatewayRequest, GatewayResponse, HealthSeverity, LeaseTarget, DEFAULT_LEASE_DAYS,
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
        #[arg(long = "ssh-arg")]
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
    /// Print or write a kubeconfig pointing kubectl/Helm at `groupcloud proxy`.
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
        Command::Init { .. } | Command::Kubeconfig { .. } | Command::Proxy { .. } => {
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
    }
}
