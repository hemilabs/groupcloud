use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use groupcloud_types::{
    decode_invite, ed25519_ssh_keypair_from_seed, generate_ed25519_ssh_keypair,
    generate_wg_keypair, validate_device_name, CpGatewayEndpoint, GatewayRequest, GatewayResponse,
    HealthSeverity, LeaseTarget, MemberEnrollRequest, NodeRole, DEFAULT_LEASE_DAYS,
    DEFAULT_STALE_DEVICE_DAYS,
};
use groupcloud_wg::render_member_wg_quick_conf;

use groupcloud::cluster::{
    run_cluster_finish, run_cluster_init, ClusterFinishOptions, ClusterInitOptions,
};
use groupcloud::config::CliConfig;
use groupcloud::proxy::run_ssh_k8s_proxy;
use groupcloud::self_update::{run_self_update, DEFAULT_SELF_UPDATE_BASE_URL};
use groupcloud::ssh::{send_gateway_rpc, send_member_enroll_over_ssh, write_secret_file_atomic};
use groupcloud::ssh_config::{
    ensure_user_ssh_include, lease_connect_addr, write_managed_ssh_files,
};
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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum NodeRoleArg {
    Worker,
    Cp,
}

impl From<NodeRoleArg> for NodeRole {
    fn from(r: NodeRoleArg) -> Self {
        match r {
            NodeRoleArg::Worker => Self::Worker,
            NodeRoleArg::Cp => Self::ControlPlane,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Bootstrap a new groupcloud cluster (alias: `clu`).
    #[command(visible_alias = "clu")]
    Cluster {
        #[command(subcommand)]
        action: ClusterCmd,
    },
    /// Redeem a single-use `gc1_...` invite string over SSH, generate a device key, and configure CLI/SSH/kubeconfig.
    Join {
        /// Single-use `gc1_...` invite string minted by an admin (`gcl member invite`).
        invite: String,
        /// Optional device name (defaults to local hostname).
        #[arg(long)]
        device: Option<String>,
        /// Extra `ssh` command-line arguments (repeatable).
        #[arg(long = "ssh-arg", allow_hyphen_values = true)]
        ssh_args: Vec<String>,
        /// Do not add an `Include` line to `~/.ssh/config`.
        #[arg(long, default_value_t = false)]
        no_ssh_config: bool,
        /// Overwrite an existing local device private key (`id_ed25519`) if present.
        #[arg(long, default_value_t = false)]
        force: bool,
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
    /// Run a cluster health digest across nodes, `WireGuard` mesh, versions, reboots, and leases.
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
    /// Manage cluster members and single-use invites (admin).
    Member {
        #[command(subcommand)]
        action: MemberCmd,
    },
    /// List or revoke enrolled SSH devices.
    Device {
        #[command(subcommand)]
        action: DeviceCmd,
    },
    /// Enroll, render, list, or revoke optional OS-level `WireGuard` configs for this member.
    Wg {
        #[command(subcommand)]
        action: WgCmd,
    },
    /// Join, inspect, or retire cluster nodes (workers or HA control planes).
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
    /// Download, SHA-256 verify, and atomically update the `gcl` binary from GitHub releases.
    SelfUpdate {
        /// Override release download base URL.
        #[arg(long, default_value = DEFAULT_SELF_UPDATE_BASE_URL)]
        release_base_url: String,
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
    /// Inline admin SSH public key(s).
    #[arg(long = "ssh-key")]
    ssh_keys: Vec<String>,
    /// Path(s) to admin `.pub` SSH public key file(s) (auto-detected if omitted).
    #[arg(long = "ssh-key-file")]
    ssh_key_files: Vec<PathBuf>,
    /// Cluster node `WireGuard` /16 subnet (default `10.200.0.0/16`).
    #[arg(long)]
    node_wg_subnet: Option<String>,
    /// Optional member `WireGuard` /16 subnet (default `10.201.0.0/16`).
    #[arg(long)]
    member_wg_subnet: Option<String>,
    /// `WireGuard` UDP listen port (default `51820`).
    #[arg(long)]
    wg_port: Option<u16>,
    /// `WireGuard` IPv4 address for control-plane node #1 (default `10.200.0.1`).
    #[arg(long)]
    cp_wg_ip: Option<String>,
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
    /// Inline admin SSH public key(s).
    #[arg(long = "ssh-key")]
    ssh_keys: Vec<String>,
    /// Path(s) to admin `.pub` SSH public key file(s).
    #[arg(long = "ssh-key-file")]
    ssh_key_files: Vec<PathBuf>,
    /// Override cluster node `WireGuard` /16 subnet.
    #[arg(long)]
    node_wg_subnet: Option<String>,
    /// Override optional member `WireGuard` /16 subnet.
    #[arg(long)]
    member_wg_subnet: Option<String>,
    /// Override `WireGuard` UDP listen port.
    #[arg(long)]
    wg_port: Option<u16>,
    /// Override CP-1 `WireGuard` IPv4 address.
    #[arg(long)]
    cp_wg_ip: Option<String>,
    /// Override CP-1 public IPv4/hostname advertised to workers and members.
    #[arg(long)]
    cp_public_ip: Option<String>,
    /// Auto-reap devices and member WG peers unseen for this many days (default 90).
    #[arg(long, default_value_t = DEFAULT_STALE_DEVICE_DAYS)]
    stale_device_days: u32,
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
    /// Skip Stage-2A configure; verify gateway and apply Stage-2B lockdown only.
    #[arg(long, default_value_t = false)]
    lockdown_only: bool,
    /// Skip pre-lockdown gateway verification check (NOT recommended in production).
    #[arg(long, default_value_t = false)]
    skip_gateway_verify: bool,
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
    },
    /// Mint a single-use `gc1_...` invite string for a new member or additional device (admin).
    Invite {
        username: String,
        /// Grant admin privileges if creating a new member.
        #[arg(long, default_value_t = false)]
        admin: bool,
        /// Invite TTL in hours (default 24, max 168).
        #[arg(long)]
        ttl_hours: Option<u32>,
    },
    /// List minted member invites (admin).
    Invites,
    /// Revoke an unredeemed member invite (admin).
    InviteRevoke { invite_id: String },
    /// Immediately revoke a member's access, leases, `WireGuard` peers, and workloads (admin).
    Remove { username: String },
    /// List cluster members.
    List,
}

#[derive(Debug, Subcommand)]
enum DeviceCmd {
    /// List enrolled SSH devices (your own by default; `--member` or `--all` for admins).
    List {
        #[arg(long)]
        member: Option<String>,
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Revoke an enrolled SSH device.
    Revoke {
        device_name: String,
        #[arg(long)]
        member: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum WgCmd {
    /// Generate a local `WireGuard` keypair, register it with the cluster, and output `wg-quick` config.
    Enroll {
        /// Device name for this `WireGuard` peer (defaults to local hostname).
        #[arg(long)]
        device: Option<String>,
        /// Also peer directly with public datacenter workers (skip CP hairpin for bulk traffic).
        #[arg(long, default_value_t = false)]
        direct: bool,
        /// Write `wg-quick` config to this path instead of stdout.
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
    },
    /// Fetch and render an updated `wg-quick` config for an already-enrolled `WireGuard` device.
    Config {
        /// Device name (defaults to local hostname).
        #[arg(long)]
        device: Option<String>,
        /// Include direct public-worker peers in addition to control planes.
        #[arg(long, default_value_t = false)]
        direct: bool,
        /// Write `wg-quick` config to this path instead of stdout.
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
    },
    /// List enrolled optional `WireGuard` peers.
    List {
        #[arg(long)]
        member: Option<String>,
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Revoke an optional `WireGuard` peer.
    Revoke {
        device_name: String,
        #[arg(long)]
        member: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum NodeCmd {
    /// Mint a single-use, short-lived `WireGuard` cloud-init bundle (zip) for a new worker or HA CP.
    #[command(visible_alias = "join")]
    Init {
        /// Node role (`worker` or `cp`; `cp` requires admin).
        #[arg(long, value_enum, default_value_t = NodeRoleArg::Worker)]
        role: NodeRoleArg,
        /// Declared failure-domain site (e.g., `ovh-gra`, `hetzner-fsn1`, `home`).
        #[arg(long, default_value = "datacenter")]
        site: String,
        /// Optional coarse geographic region (e.g., `eu`, `us-east`).
        #[arg(long)]
        region: Option<String>,
        /// Optional hostname hint for the new node.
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
    /// Select any eligible public-IP box (default if no target flag is set).
    #[arg(long, default_value_t = false)]
    any: bool,
    /// Select one of your own contributed boxes.
    #[arg(long, default_value_t = false)]
    own: bool,
    /// Select a public-IP box in a specific region.
    #[arg(long)]
    region: Option<String>,
    /// Select a box in a specific site (e.g., `--site home` for a home/NAT GPU box).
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

fn default_device_name() -> String {
    let raw = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "laptop".to_string());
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
    if trimmed.is_empty() {
        "laptop".to_string()
    } else {
        trimmed.chars().take(48).collect()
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
        let port = cli.gateway_port.unwrap_or(22);
        CliConfig {
            gateway_host: gw.clone(),
            gateway_user: "groupcloud".to_string(),
            gateway_port: port,
            gateways: vec![CpGatewayEndpoint {
                host: gw.clone(),
                port,
                host_pubkey: None,
            }],
            ssh_identity: cli.identity.clone(),
            ssh_extra_args: vec![],
            local_proxy_addr: "127.0.0.1:16443".to_string(),
            cluster_name: None,
            default_namespace: None,
            member: None,
        }
    } else {
        CliConfig::load(&path)?
    };
    if let Some(ref gw) = cli.gateway {
        let port = cli.gateway_port.unwrap_or(cfg.gateway_port);
        cfg.gateway_host.clone_from(gw);
        cfg.gateway_port = port;
        cfg.gateways = vec![CpGatewayEndpoint {
            host: gw.clone(),
            port,
            host_pubkey: None,
        }];
    } else if let Some(port) = cli.gateway_port {
        cfg.gateway_port = port;
        for ep in &mut cfg.gateways {
            ep.port = port;
        }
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

fn config_dir_for(cfg_path: &std::path::Path) -> PathBuf {
    cfg_path
        .parent()
        .map_or_else(CliConfig::default_config_dir, std::path::Path::to_path_buf)
}

async fn refresh_local_ssh_config_from_gateway(cfg: &CliConfig, cfg_path: &std::path::Path) {
    let Ok(GatewayResponse::Leases(leases)) =
        send_gateway_rpc(cfg, &GatewayRequest::LeaseList { all: false }).await
    else {
        return;
    };
    let member = cfg
        .member
        .as_deref()
        .or_else(|| {
            cfg.default_namespace
                .as_deref()
                .and_then(|ns| ns.strip_prefix("gc-"))
        })
        .unwrap_or("user");
    let dir = config_dir_for(cfg_path);
    let _ = write_managed_ssh_files(
        &dir.join("ssh_config"),
        &dir.join("known_hosts"),
        member,
        cfg.ssh_identity.as_deref(),
        &leases,
    );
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
                    ssh_keys: args.ssh_keys.clone(),
                    ssh_key_files: args.ssh_key_files.clone(),
                    identity: cli.identity.clone(),
                    node_wg_subnet: args.node_wg_subnet.clone(),
                    member_wg_subnet: args.member_wg_subnet.clone(),
                    wg_port: args.wg_port,
                    cp_wg_ip: args.cp_wg_ip.clone(),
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
                        "  Cluster:  {} (node={}, site={}, wg0={}, admin={})",
                        summary.cluster_name,
                        summary.node_name,
                        summary.site,
                        summary.cp_wg_ip,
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
                    config_dir_for(&cfg_path).join("kubeconfig")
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
                    ssh_keys: args.ssh_keys.clone(),
                    ssh_key_files: args.ssh_key_files.clone(),
                    node_wg_subnet: args.node_wg_subnet.clone(),
                    member_wg_subnet: args.member_wg_subnet.clone(),
                    wg_port: args.wg_port,
                    cp_wg_ip: args.cp_wg_ip.clone(),
                    cp_public_ip: args.cp_public_ip.clone(),
                    stale_device_days: args.stale_device_days,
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
                    skip_gateway_verify: args.skip_gateway_verify,
                    non_interactive: args.non_interactive,
                })
                .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    println!(
                        "Cluster `{}` is ready! Node `{}` is live (gateway={}:{}, wg0={}).",
                        summary.cluster_name,
                        summary.node_name,
                        summary.gateway_host,
                        summary.gateway_port,
                        summary.wg_ip
                    );
                    println!("  Saved CLI config: {}", summary.config_path.display());
                    println!("  Wrote kubeconfig: {}", summary.kubeconfig_path.display());
                    println!("Next steps:");
                    println!("  gcl status                   # inspect cluster");
                    println!("  gcl member invite alice      # invite a member (1-string join)");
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
        Command::Join {
            invite,
            device,
            ssh_args,
            no_ssh_config,
            force,
        } => {
            let payload = decode_invite(invite).context("decoding invite string")?;
            let dev_name = device.clone().unwrap_or_else(default_device_name);
            validate_device_name(&dev_name)
                .map_err(|e| anyhow::anyhow!("invalid --device name: {e}"))?;

            let cfg_dir = config_dir_for(&cfg_path);
            let device_key_path = cfg_dir.join("id_ed25519");
            let device_pub_path = cfg_dir.join("id_ed25519.pub");
            if device_key_path.exists() && !*force {
                bail!(
                    "refusing to overwrite existing device private key at {} (pass --force to replace it)",
                    device_key_path.display()
                );
            }

            // Generate a dedicated permanent Ed25519 device keypair in memory first;
            // only persist it after enrollment succeeds so a failed/expired invite never
            // clobbers an existing working key on disk.
            let device_kp =
                generate_ed25519_ssh_keypair(&format!("groupcloud-{}-{dev_name}", payload.cluster));

            let eph_kp = ed25519_ssh_keypair_from_seed(payload.seed, "groupcloud-invite");
            let enrolled = send_member_enroll_over_ssh(
                &payload.gateways,
                &eph_kp.private_pem,
                ssh_args,
                &MemberEnrollRequest {
                    device_name: dev_name,
                    ssh_public_key: device_kp.public_key.clone(),
                },
            )
            .await?;

            std::fs::create_dir_all(&cfg_dir)?;
            write_secret_file_atomic(&device_key_path, device_kp.private_pem.as_bytes())?;
            write_secret_file_atomic(
                &device_pub_path,
                format!("{}\n", device_kp.public_key).as_bytes(),
            )?;

            let primary = enrolled
                .gateways
                .first()
                .or_else(|| payload.gateways.first())
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no gateway endpoints returned"))?;

            let mut cli_cfg = CliConfig {
                gateway_host: primary.host,
                gateway_user: "groupcloud".to_string(),
                gateway_port: primary.port,
                gateways: if enrolled.gateways.is_empty() {
                    payload.gateways
                } else {
                    enrolled.gateways.clone()
                },
                ssh_identity: Some(device_key_path.clone()),
                ssh_extra_args: ssh_args.clone(),
                local_proxy_addr: "127.0.0.1:16443".to_string(),
                cluster_name: Some(enrolled.cluster_name.clone()),
                default_namespace: Some(enrolled.namespace.clone()),
                member: Some(enrolled.member.clone()),
            };
            cli_cfg.save(&cfg_path)?;

            let kc_path = cfg_dir.join("kubeconfig");
            std::fs::write(&kc_path, cli_cfg.render_kubeconfig(None))?;

            let ssh_cfg_path = cfg_dir.join("ssh_config");
            let kh_path = cfg_dir.join("known_hosts");
            write_managed_ssh_files(
                &ssh_cfg_path,
                &kh_path,
                &enrolled.member,
                Some(&device_key_path),
                &[],
            )?;
            let mut included_user_ssh = false;
            if !*no_ssh_config {
                if let Ok(home) = std::env::var("HOME") {
                    let user_ssh = PathBuf::from(home).join(".ssh").join("config");
                    included_user_ssh = ensure_user_ssh_include(&user_ssh, &ssh_cfg_path)?;
                }
            }

            // Refresh gateways via live status check.
            if let Ok(GatewayResponse::Status(st)) =
                send_gateway_rpc(&cli_cfg, &GatewayRequest::Status).await
            {
                if !st.gateways.is_empty() {
                    cli_cfg.merge_discovered_gateways(st.gateways);
                    let _ = cli_cfg.save(&cfg_path);
                }
            }

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&enrolled)?);
            } else {
                println!(
                    "Joined cluster `{}` as `{}` (device={}, admin={})!",
                    enrolled.cluster_name, enrolled.member, enrolled.device_name, enrolled.admin
                );
                println!("  Saved config:     {}", cfg_path.display());
                println!("  Wrote kubeconfig: {}", kc_path.display());
                println!("  Wrote ssh_config: {}", ssh_cfg_path.display());
                if included_user_ssh {
                    println!("  Added Include line to ~/.ssh/config");
                }
                println!("Next steps:");
                println!("  gcl status");
                println!("  gcl lease create --days 3 && ssh dev.gc");
                println!("  gcl proxy & export KUBECONFIG={}", kc_path.display());
            }
            return Ok(());
        }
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
                gateways: vec![CpGatewayEndpoint {
                    host: gateway.clone(),
                    port: *port,
                    host_pubkey: None,
                }],
                ssh_identity: identity.clone(),
                ssh_extra_args: ssh_args.clone(),
                local_proxy_addr: proxy_addr.clone(),
                cluster_name: None,
                default_namespace: None,
                member: None,
            };
            if !*offline {
                let resp =
                    handle_error_response(send_gateway_rpc(&cfg, &GatewayRequest::Status).await?)?;
                if let GatewayResponse::Status(st) = resp {
                    cfg.cluster_name = Some(st.cluster_name);
                    cfg.default_namespace = Some(format!("gc-{}", st.caller));
                    cfg.member = Some(st.caller);
                    if !st.gateways.is_empty() {
                        cfg.merge_discovered_gateways(st.gateways);
                    }
                }
            }
            cfg.save(&cfg_path)?;
            let kc_path = if cli.config.is_some() {
                config_dir_for(&cfg_path).join("kubeconfig")
            } else {
                CliConfig::default_kubeconfig_path()
            };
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
        Command::SelfUpdate { release_base_url } => {
            let exe = std::env::current_exe().context("locating current gcl binary")?;
            let msg = run_self_update(release_base_url, &exe).await?;
            println!("{msg}");
            return Ok(());
        }
        Command::Wg {
            action:
                WgCmd::Enroll {
                    device,
                    direct,
                    output,
                },
        } => {
            let cfg = load_effective_config(&cli)?;
            let dev_name = device.clone().unwrap_or_else(default_device_name);
            validate_device_name(&dev_name)
                .map_err(|e| anyhow::anyhow!("invalid --device name: {e}"))?;
            let wg_dir = config_dir_for(&cfg_path).join("wg");
            std::fs::create_dir_all(&wg_dir)?;
            let key_path = wg_dir.join(format!("{dev_name}.key"));

            let private_key = if key_path.exists() {
                std::fs::read_to_string(&key_path)?.trim().to_string()
            } else {
                let kp = generate_wg_keypair();
                write_secret_file_atomic(&key_path, format!("{}\n", kp.private_key).as_bytes())?;
                kp.private_key
            };
            let public_key = groupcloud_types::wg_public_from_private(&private_key)
                .map_err(|e| anyhow::anyhow!(e))?;

            let _ = handle_error_response(
                send_gateway_rpc(
                    &cfg,
                    &GatewayRequest::WgEnroll {
                        device_name: dev_name.clone(),
                        wg_public_key: public_key,
                        direct: *direct,
                    },
                )
                .await?,
            )?;
            let GatewayResponse::WgClientConfig(wg_cfg) = handle_error_response(
                send_gateway_rpc(
                    &cfg,
                    &GatewayRequest::WgConfig {
                        device_name: dev_name.clone(),
                        direct: *direct,
                    },
                )
                .await?,
            )?
            else {
                bail!("unexpected response from WgConfig");
            };

            let rendered = render_member_wg_quick_conf(&private_key, &wg_cfg);
            if let Some(out_path) = output {
                write_secret_file_atomic(out_path, rendered.as_bytes())?;
                if !cli.json {
                    eprintln!(
                        "Wrote optional WireGuard config for {} ({}) to {}",
                        dev_name,
                        wg_cfg.wg_ip,
                        out_path.display()
                    );
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&wg_cfg)?);
            } else if output.is_none() {
                print!("{rendered}");
            }
            return Ok(());
        }
        Command::Wg {
            action:
                WgCmd::Config {
                    device,
                    direct,
                    output,
                },
        } => {
            let cfg = load_effective_config(&cli)?;
            let dev_name = device.clone().unwrap_or_else(default_device_name);
            validate_device_name(&dev_name)
                .map_err(|e| anyhow::anyhow!("invalid --device name: {e}"))?;
            let key_path = config_dir_for(&cfg_path)
                .join("wg")
                .join(format!("{dev_name}.key"));
            let private_key = std::fs::read_to_string(&key_path).with_context(|| {
                format!(
                    "reading local WireGuard private key at {} (run `gcl wg enroll --device {dev_name}` first)",
                    key_path.display()
                )
            })?;
            let GatewayResponse::WgClientConfig(wg_cfg) = handle_error_response(
                send_gateway_rpc(
                    &cfg,
                    &GatewayRequest::WgConfig {
                        device_name: dev_name.clone(),
                        direct: *direct,
                    },
                )
                .await?,
            )?
            else {
                bail!("unexpected response from WgConfig");
            };
            let rendered = render_member_wg_quick_conf(&private_key, &wg_cfg);
            if let Some(out_path) = output {
                write_secret_file_atomic(out_path, rendered.as_bytes())?;
                if !cli.json {
                    eprintln!("Wrote WireGuard config to {}", out_path.display());
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&wg_cfg)?);
            } else if output.is_none() {
                print!("{rendered}");
            }
            return Ok(());
        }
        _ => {}
    }

    let cfg = load_effective_config(&cli)?;
    let doctor_exit_code = matches!(cli.command, Command::Doctor { exit_code: true });
    let should_refresh_ssh = matches!(cli.command, Command::Lease { .. });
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
                        tailnet_email: None,
                        quota: None,
                    },
                    false,
                )
            }
            MemberCmd::Invite {
                username,
                admin,
                ttl_hours,
            } => (
                GatewayRequest::MemberInvite {
                    username: username.clone(),
                    admin: *admin,
                    ttl_hours: *ttl_hours,
                },
                false,
            ),
            MemberCmd::Invites => (GatewayRequest::InviteList, false),
            MemberCmd::InviteRevoke { invite_id } => (
                GatewayRequest::InviteRevoke {
                    invite_id: invite_id.clone(),
                },
                false,
            ),
            MemberCmd::Remove { username } => (
                GatewayRequest::MemberRemove {
                    username: username.clone(),
                },
                false,
            ),
            MemberCmd::List => (GatewayRequest::MemberList, false),
        },
        Command::Device { action } => match action {
            DeviceCmd::List { member, all } => (
                GatewayRequest::DeviceList {
                    member: member.clone(),
                    all: *all,
                },
                false,
            ),
            DeviceCmd::Revoke {
                device_name,
                member,
            } => (
                GatewayRequest::DeviceRevoke {
                    member: member.clone(),
                    device_name: device_name.clone(),
                },
                false,
            ),
        },
        Command::Wg { action } => match action {
            WgCmd::List { member, all } => (
                GatewayRequest::WgList {
                    member: member.clone(),
                    all: *all,
                },
                false,
            ),
            WgCmd::Revoke {
                device_name,
                member,
            } => (
                GatewayRequest::WgRevoke {
                    member: member.clone(),
                    device_name: device_name.clone(),
                },
                false,
            ),
            WgCmd::Enroll { .. } | WgCmd::Config { .. } => unreachable!(),
        },
        Command::Node { action } => match action {
            NodeCmd::Init {
                role,
                site,
                region,
                name,
                ttl_hours,
                raw,
                ..
            } => (
                GatewayRequest::NodeJoin {
                    role: (*role).into(),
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
        | Command::Join { .. }
        | Command::Init { .. }
        | Command::Kubeconfig { .. }
        | Command::Proxy { .. }
        | Command::SelfUpdate { .. } => unreachable!(),
    };

    let resp = handle_error_response(send_gateway_rpc(&cfg, &req).await?)?;
    if should_refresh_ssh {
        refresh_local_ssh_config_from_gateway(&cfg, &cfg_path).await;
    }

    let doctor_unhealthy = matches!(&resp, GatewayResponse::Doctor(report) if !report.healthy);
    if cli.json {
        let json = match &resp {
            GatewayResponse::Status(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Doctor(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Gateways(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Member(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Members(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Invite(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Invites(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::Devices(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::WgPeer(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::WgPeers(v) => serde_json::to_string_pretty(v)?,
            GatewayResponse::WgClientConfig(v) => serde_json::to_string_pretty(v)?,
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
                "groupcloud {} join bundle (100% WireGuard)\n\
                 ==========================================\n\
                 Token:   {}\n\
                 Owner:   {}\n\
                 Role:    {}\n\
                 Site:    {}\n\
                 WG IP:   {}\n\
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
                snippet.role.as_label_value(),
                snippet.token_name,
                snippet.owner,
                snippet.role.as_label_value(),
                snippet.site,
                snippet.wg_ip,
                snippet.expires_at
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
            println!(
                "Wrote {} join bundle to {}",
                snippet.role.as_label_value(),
                zip_path.display()
            );
            println!(
                "  Token:   {} (owner={}, site={}, wg0={}, expires={})",
                snippet.token_name, snippet.owner, snippet.site, snippet.wg_ip, snippet.expires_at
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
            if !s.gateways.is_empty() {
                let gws: Vec<String> = s
                    .gateways
                    .iter()
                    .map(|g| format!("{}:{}", g.host, g.port))
                    .collect();
                println!("Gateways:      {}", gws.join(", "));
            }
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
        GatewayResponse::Gateways(list) => {
            for g in list {
                println!(
                    "{}:{} (host_key={})",
                    g.host,
                    g.port,
                    g.host_pubkey.as_deref().unwrap_or("unpinned")
                );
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
        GatewayResponse::Invite(inv) => {
            println!(
                "Invite {} for `{}` (admin={}, expires={}):",
                inv.invite_id,
                inv.member,
                inv.admin,
                inv.expires_at.to_rfc3339()
            );
            println!("  gcl join {}", inv.invite_string);
        }
        GatewayResponse::Invites(list) => {
            println!(
                "{:<18} {:<14} {:<6} {:<12} {:<9} {:<8} EXPIRES",
                "INVITE_ID", "MEMBER", "ADMIN", "ISSUED_BY", "CONSUMED", "REVOKED"
            );
            for inv in list {
                println!(
                    "{:<18} {:<14} {:<6} {:<12} {:<9} {:<8} {}",
                    inv.invite_id,
                    inv.member,
                    inv.admin,
                    inv.issued_by,
                    inv.consumed,
                    inv.revoked,
                    inv.expires_at.to_rfc3339()
                );
            }
        }
        GatewayResponse::Devices(list) => {
            println!(
                "{:<14} {:<20} {:<24} {:<22} LAST_SEEN",
                "MEMBER", "DEVICE", "FINGERPRINT", "ENROLLED_AT"
            );
            for d in list {
                println!(
                    "{:<14} {:<20} {:<24} {:<22} {}",
                    d.member,
                    d.name,
                    d.fingerprint,
                    d.enrolled_at.to_rfc3339(),
                    d.last_seen
                        .map_or_else(|| "-".to_string(), |t| t.to_rfc3339())
                );
            }
        }
        GatewayResponse::WgPeer(p) => {
            println!(
                "WireGuard peer {}/{} (wg_ip={}, direct={}, revoked={})",
                p.member, p.device_name, p.wg_ip, p.direct, p.revoked
            );
        }
        GatewayResponse::WgPeers(list) => {
            println!(
                "{:<14} {:<18} {:<15} {:<7} {:<8} LAST_SEEN",
                "MEMBER", "DEVICE", "WG_IP", "DIRECT", "REVOKED"
            );
            for p in list {
                println!(
                    "{:<14} {:<18} {:<15} {:<7} {:<8} {}",
                    p.member,
                    p.device_name,
                    p.wg_ip,
                    p.direct,
                    p.revoked,
                    p.last_seen
                        .map_or_else(|| "-".to_string(), |t| t.to_rfc3339())
                );
            }
        }
        GatewayResponse::WgClientConfig(c) => {
            println!(
                "WireGuard client config {}/{} (wg_ip={}, peers={})",
                c.member,
                c.device_name,
                c.wg_ip,
                c.peers.len()
            );
        }
        GatewayResponse::JoinSnippet(s) => {
            if raw_script {
                print!("{}", s.cloud_init_script);
            } else {
                eprintln!(
                    "# Single-use {} join snippet {} (owner={}, site={}, wg0={}, expires={})",
                    s.role.as_label_value(),
                    s.token_name,
                    s.owner,
                    s.site,
                    s.wg_ip,
                    s.expires_at
                );
                print!("{}", s.cloud_init_script);
            }
        }
        GatewayResponse::Node(n) => {
            println!(
                "Node {} (owner={}, site={}, role={:?}, wg={}, public={}, nat={}, phase={:?})",
                n.node_name,
                n.owner,
                n.site,
                n.role,
                n.tailnet_ip,
                n.public_ip.as_deref().unwrap_or("-"),
                n.behind_nat,
                n.phase
            );
        }
        GatewayResponse::Nodes(list) => {
            println!(
                "{:<20} {:<12} {:<14} {:<14} {:<14} {:<16} {:<9} REBOOT",
                "NODE", "OWNER", "SITE", "ROLE", "WG_IP", "PUBLIC_IP", "PHASE"
            );
            for n in list {
                println!(
                    "{:<20} {:<12} {:<14} {:<14} {:<14} {:<16} {:<9} {}",
                    n.node_name,
                    n.owner,
                    n.site,
                    n.role.as_label_value(),
                    n.tailnet_ip,
                    n.public_ip.as_deref().unwrap_or("nat"),
                    format!("{:?}", n.phase),
                    if n.reboot_required { "required" } else { "no" }
                );
            }
        }
        GatewayResponse::Lease(l) => {
            println!("Lease:      {}", l.lease_name);
            println!(
                "Node:       {} (wg={}, public={})",
                l.node_name,
                l.tailnet_ip.as_deref().unwrap_or("-"),
                l.public_ip.as_deref().unwrap_or("nat")
            );
            println!("User:       {} (uid={})", l.member, l.uid);
            println!("Privileged: {}", l.privileged);
            println!("Expires:    {}", l.expires_at);
            if let Some(addr) = lease_connect_addr(l) {
                if l.behind_nat {
                    println!(
                        "Connect:    ssh {}@{} (or `ssh {}.gc` — home/NAT node requires `gcl wg enroll`)",
                        l.member, addr, l.node_name
                    );
                } else {
                    println!(
                        "Connect:    ssh {}.gc  (or `ssh dev.gc` / `ssh {}@{}`)",
                        l.node_name, l.member, addr
                    );
                }
            }
        }
        GatewayResponse::Leases(list) => {
            println!(
                "{:<24} {:<12} {:<16} {:<16} {:<6} {:<10} EXPIRES",
                "LEASE", "MEMBER", "NODE", "SSH_ADDR", "ADMIN", "PHASE"
            );
            for l in list {
                println!(
                    "{:<24} {:<12} {:<16} {:<16} {:<6} {:<10} {}",
                    l.lease_name,
                    l.member,
                    l.node_name,
                    lease_connect_addr(l).unwrap_or("-"),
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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn clu_node_wg_device_and_join_commands_parse() {
        let clu_init =
            Cli::try_parse_from(["gcl", "clu", "init", "--non-interactive"]).expect("gcl clu init");
        assert!(matches!(
            clu_init.command,
            Command::Cluster {
                action: ClusterCmd::Init(_)
            }
        ));

        let clu_finish = Cli::try_parse_from([
            "gcl",
            "clu",
            "finish",
            "ubuntu@203.0.113.10",
            "--ssh-arg",
            "-o",
            "--ssh-arg",
            "StrictHostKeyChecking=no",
        ])
        .expect("gcl clu finish");
        let Command::Cluster {
            action: ClusterCmd::Finish(args),
        } = clu_finish.command
        else {
            panic!("expected Finish");
        };
        assert_eq!(args.ssh_args, vec!["-o", "StrictHostKeyChecking=no"]);

        let node_cp =
            Cli::try_parse_from(["gcl", "node", "init", "--role", "cp", "--site", "dc-2"])
                .expect("gcl node init --role cp");
        assert!(matches!(
            node_cp.command,
            Command::Node {
                action: NodeCmd::Init {
                    role: NodeRoleArg::Cp,
                    ..
                }
            }
        ));

        let wg_enroll = Cli::try_parse_from(["gcl", "wg", "enroll", "--direct"])
            .expect("gcl wg enroll --direct");
        assert!(matches!(
            wg_enroll.command,
            Command::Wg {
                action: WgCmd::Enroll { direct: true, .. }
            }
        ));

        let join =
            Cli::try_parse_from(["gcl", "join", "gc1_abc", "--no-ssh-config"]).expect("gcl join");
        assert!(matches!(
            join.command,
            Command::Join {
                no_ssh_config: true,
                ..
            }
        ));

        let self_up = Cli::try_parse_from(["gcl", "self-update"]).expect("gcl self-update");
        assert!(matches!(self_up.command, Command::SelfUpdate { .. }));
    }
}
