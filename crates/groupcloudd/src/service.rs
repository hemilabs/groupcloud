use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use groupcloud_types::{
    constant_time_eq_hex, encode_invite, generate_ed25519_ssh_keypair, generate_secret_token,
    generate_wg_keypair, sha256_bytes_hex, sha256_hex, validate_device_name, validate_endpoint,
    validate_host_or_ip, validate_lease_days, validate_member_name, validate_node_name,
    validate_site_name, validate_ssh_public_key, validate_version_string, validate_wg_public_key,
    AgentLeaseSpec, AgentSyncRequest, AgentSyncResponse, ClusterHealthReport, ClusterStatus,
    CpGatewayEndpoint, DeviceKey, DeviceSummary, EnrollRequest, EnrollResponse, GatewayError,
    GatewayRequest, GatewayResponse, HealthFinding, HealthSeverity, InvitePayload, InviteSummary,
    JoinToken, JoinTokenSpec, JoinTokenStatus, Lease, LeasePhase, LeaseSpec, LeaseStatus,
    LeaseSummary, LeaseTarget, ManagedNode, ManagedNodeSpec, ManagedNodeStatus, Member,
    MemberEnrollRequest, MemberEnrollResponse, MemberInvite, MemberInviteSpec, MemberInviteStatus,
    MemberSpec, MemberStatus, MemberSummary, MintedInvite, NodeJoinSnippet, NodePhase, NodeRole,
    NodeSummary, ResourceQuotaSpec, WgClientConfigResponse, WgPeer, WgPeerSpec, WgPeerStatus,
    WgPeerSummary, DEFAULT_INVITE_TTL_HOURS, DEFAULT_LEASE_DAYS, DEFAULT_MEMBER_WG_SUBNET,
    DEFAULT_NODE_WG_SUBNET, DEFAULT_STALE_DEVICE_DAYS, DEFAULT_WG_PORT, MAX_INVITE_TTL_HOURS,
    MAX_LEASE_DAYS, MAX_UID, MIN_UID,
};
use groupcloud_wg::{
    build_member_wg_client_config, plan_node_interface, verify_mesh_invariants, MemberWgPeer,
    MeshNode, MeshTopology, PendingWgPeer, Subnet16, WgError, DEFAULT_KEEPALIVE_SECS,
};
use thiserror::Error;
use tokio::sync::{watch, Mutex, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

use crate::join_script::{render_join_script, JoinScriptParams};
use crate::store::{StateStore, StoreError};

/// Parameters for registering a control-plane node at bootstrap.
#[derive(Debug, Clone)]
pub struct ControlPlaneBootstrap {
    pub node_name: String,
    pub owner: String,
    pub site: String,
    pub region: Option<String>,
    pub wg_ip: String,
    pub wg_public_key: String,
    pub public_ip: Option<String>,
    pub wg_endpoint: Option<String>,
    pub ssh_host_pubkey: Option<String>,
    pub agent_token: String,
}

/// Runtime configuration for `GroupcloudService`.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub cluster_name: String,
    pub daemon_version: String,
    pub enroll_base_url: String,
    pub k3s_server_url: String,
    pub k3s_join_token: String,
    pub k3s_install_url: String,
    pub agent_binaries_dir: PathBuf,
    pub node_wg_subnet: String,
    pub member_wg_subnet: String,
    pub wg_port: u16,
    pub cp_ssh_port: u16,
    pub max_lease_days: u32,
    pub default_join_token_ttl_hours: u32,
    pub default_invite_ttl_hours: u32,
    pub stale_device_days: u32,
    pub vanish_grace_period: Duration,
    pub alert_webhook_url: Option<String>,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            cluster_name: "groupcloud".to_string(),
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            enroll_base_url: "http://10.200.0.1:8443".to_string(),
            k3s_server_url: "https://10.200.0.1:6443".to_string(),
            k3s_join_token: String::new(),
            k3s_install_url: "https://get.k3s.io".to_string(),
            agent_binaries_dir: PathBuf::from("/var/lib/groupcloudd/binaries"),
            node_wg_subnet: DEFAULT_NODE_WG_SUBNET.to_string(),
            member_wg_subnet: DEFAULT_MEMBER_WG_SUBNET.to_string(),
            wg_port: DEFAULT_WG_PORT,
            cp_ssh_port: 22,
            max_lease_days: MAX_LEASE_DAYS,
            default_join_token_ttl_hours: 24,
            default_invite_ttl_hours: DEFAULT_INVITE_TTL_HOURS,
            stale_device_days: DEFAULT_STALE_DEVICE_DAYS,
            vanish_grace_period: Duration::hours(24),
            alert_webhook_url: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("wireguard mesh error: {0}")]
    Wg(#[from] WgError),
    #[error("internal error: {0}")]
    Internal(String),
}

impl ServiceError {
    fn to_gateway_error(&self) -> GatewayError {
        let code = match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::BadRequest(_) => "bad_request",
            Self::NotFound(_) => "not_found",
            Self::Store(_) | Self::Wg(_) | Self::Internal(_) => "internal",
        };
        GatewayError {
            code: code.to_string(),
            message: self.to_string(),
        }
    }
}

/// Tracks active live gateway sessions per member so revocation kills them immediately.
#[derive(Debug, Default, Clone)]
pub struct SessionRegistry {
    channels: Arc<RwLock<HashMap<String, watch::Sender<bool>>>>,
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a session cancellation receiver for `username`.
    pub async fn subscribe(&self, username: &str) -> watch::Receiver<bool> {
        let mut guard = self.channels.write().await;
        let tx = guard
            .entry(username.to_string())
            .or_insert_with(|| watch::channel(false).0);
        tx.subscribe()
    }

    /// Immediately signals all active sessions belonging to `username` to disconnect.
    pub async fn revoke(&self, username: &str) {
        let mut guard = self.channels.write().await;
        if let Some(tx) = guard.remove(username) {
            let _ = tx.send(true);
        }
    }
}

/// Core control-plane service implementing gateway RPCs, native `WireGuard` mesh orchestration,
/// single-use SSH invites, optional member `WireGuard` peers, agent sync, and reconcilers.
#[derive(Clone)]
pub struct GroupcloudService {
    store: Arc<dyn StateStore>,
    config: Arc<ServiceConfig>,
    sessions: SessionRegistry,
    /// Serializes single-use join token & member invite redemptions to eliminate TOCTOU races.
    enroll_lock: Arc<Mutex<()>>,
    /// Serializes `WireGuard` IPAM allocations across concurrent node join / member WG requests.
    wg_ipam_lock: Arc<Mutex<()>>,
    /// HTTP client used for optional degraded-cluster alert webhook dispatch.
    alert_http: reqwest::Client,
    /// Tracks the last alerted degraded finding fingerprint so webhooks fire only on transitions/changes.
    last_alert_fingerprint: Arc<Mutex<Option<String>>>,
}

impl GroupcloudService {
    pub fn new(store: Arc<dyn StateStore>, config: ServiceConfig) -> Self {
        let alert_http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self {
            store,
            config: Arc::new(config),
            sessions: SessionRegistry::new(),
            enroll_lock: Arc::new(Mutex::new(())),
            wg_ipam_lock: Arc::new(Mutex::new(())),
            alert_http,
            last_alert_fingerprint: Arc::new(Mutex::new(None)),
        }
    }

    pub fn sessions(&self) -> &SessionRegistry {
        &self.sessions
    }

    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    pub async fn ensure_crds(&self) -> Result<(), StoreError> {
        self.store.ensure_crds().await
    }

    fn node_subnet(&self) -> Result<Subnet16, ServiceError> {
        Ok(Subnet16::parse(&self.config.node_wg_subnet)?)
    }

    fn member_subnet(&self) -> Result<Subnet16, ServiceError> {
        Ok(Subnet16::parse(&self.config.member_wg_subnet)?)
    }

    /// Ensures a bootstrap admin member exists (used during initial cluster creation).
    pub async fn ensure_bootstrap_admin(
        &self,
        username: &str,
        ssh_public_keys: Vec<String>,
        tailnet_email: Option<String>,
    ) -> Result<Member, ServiceError> {
        if let Some(existing) = self.store.get_member(username).await? {
            return Ok(existing);
        }
        self.create_member_internal(username, ssh_public_keys, true, tailnet_email, None)
            .await
    }

    /// Ensures the local control-plane node is registered as a `ManagedNode` with its `WireGuard`
    /// identity and public gateway address.
    pub async fn ensure_control_plane_node(
        &self,
        cp: ControlPlaneBootstrap,
    ) -> Result<ManagedNode, ServiceError> {
        let node = ManagedNode::new(
            &cp.node_name,
            ManagedNodeSpec {
                node_name: cp.node_name.clone(),
                owner: cp.owner,
                site: cp.site,
                region: cp.region,
                role: NodeRole::ControlPlane,
                arch: Some(std::env::consts::ARCH.to_string()),
                tailnet_ip: cp.wg_ip,
                wg_public_key: cp.wg_public_key,
                public_ip: cp.public_ip,
                wg_endpoint: cp.wg_endpoint,
                ssh_host_pubkey: cp.ssh_host_pubkey,
                behind_nat: false,
                tailnet_device_id: None,
                agent_token_hash: sha256_hex(&cp.agent_token),
                retired: false,
                retired_at: None,
                target_agent_version: None,
                target_k3s_version: None,
            },
        );
        let saved = self.store.upsert_node(&node).await?;
        let mut active = saved;
        active.status = Some(ManagedNodeStatus {
            ready: true,
            last_heartbeat: Some(Utc::now()),
            agent_version: Some(self.config.daemon_version.clone()),
            k3s_version: None,
            reboot_required: false,
            phase: NodePhase::Active,
        });
        let updated = self.store.update_node_status(&active).await?;
        self.store.label_k8s_node(&updated).await?;
        Ok(updated)
    }

    /// Returns an active (non-revoked) `Member` by username, used by SSH gateway & K8s proxy.
    pub async fn get_active_member(&self, username: &str) -> Result<Option<Member>, ServiceError> {
        let Some(member) = self.store.get_member(username).await? else {
            return Ok(None);
        };
        if member.spec.revoked {
            return Ok(None);
        }
        Ok(Some(member))
    }

    /// Renders OpenSSH `AuthorizedKeysCommand` lines for the restricted `groupcloud` gateway user:
    /// both active member keys (with optional `--device` attribution) and active single-use
    /// ephemeral invite keys (`--invite`).
    pub async fn render_gateway_authorized_keys(
        &self,
        bridge_bin: &str,
        socket_path: &str,
    ) -> Result<String, ServiceError> {
        let members = self.store.list_members().await?;
        let mut lines = Vec::new();
        for member in members {
            if member.spec.revoked {
                continue;
            }
            let mut emitted_keys = HashSet::new();
            for dev in &member.spec.devices {
                if let Ok(normalized) = validate_ssh_public_key(&dev.ssh_public_key) {
                    if emitted_keys.insert(normalized.clone()) {
                        lines.push(format!(
                            "command=\"{bridge_bin} ssh-bridge --socket {socket_path} --member {} --device {}\",restrict {normalized}",
                            member.spec.username, dev.name
                        ));
                    }
                }
            }
            for key in &member.spec.ssh_public_keys {
                if let Ok(normalized) = validate_ssh_public_key(key) {
                    if emitted_keys.insert(normalized.clone()) {
                        lines.push(format!(
                            "command=\"{bridge_bin} ssh-bridge --socket {socket_path} --member {}\",restrict {normalized}",
                            member.spec.username
                        ));
                    }
                }
            }
        }

        // Emit active, unredeemed, non-revoked, non-expired single-use invite ephemeral keys.
        let now = Utc::now();
        for inv in self.store.list_invites().await? {
            let consumed = inv.status.as_ref().is_some_and(|s| s.consumed);
            if consumed || inv.spec.revoked || inv.spec.expires_at <= now {
                continue;
            }
            if let Ok(normalized) = validate_ssh_public_key(&inv.spec.ephemeral_ssh_pubkey) {
                lines.push(format!(
                    "command=\"{bridge_bin} ssh-bridge --socket {socket_path} --invite {}\",restrict {normalized}",
                    inv.spec.invite_id
                ));
            }
        }

        lines.sort();
        Ok(lines.join("\n") + if lines.is_empty() { "" } else { "\n" })
    }

    /// Dispatches a `GatewayRequest` authenticated as `caller`.
    pub async fn handle_gateway_rpc(
        &self,
        caller_name: &str,
        req: GatewayRequest,
    ) -> GatewayResponse {
        self.handle_gateway_rpc_with_device(caller_name, None, req)
            .await
    }

    /// Dispatches a `GatewayRequest` authenticated as `caller`, updating `last_seen` for `device`.
    pub async fn handle_gateway_rpc_with_device(
        &self,
        caller_name: &str,
        device_name: Option<&str>,
        req: GatewayRequest,
    ) -> GatewayResponse {
        match self
            .handle_gateway_rpc_inner(caller_name, device_name, req)
            .await
        {
            Ok(resp) => resp,
            Err(err) => GatewayResponse::Error(err.to_gateway_error()),
        }
    }

    /// Records `last_seen` on an enrolled SSH device (throttled to hourly CRD updates).
    pub async fn touch_member_device_last_seen(&self, caller: &Member, device_name: Option<&str>) {
        self.touch_device_last_seen(caller, device_name).await;
    }

    async fn touch_device_last_seen(&self, caller: &Member, device_name: Option<&str>) {
        let Some(dev_name) = device_name else {
            return;
        };
        let now = Utc::now();
        let needs_update = caller.spec.devices.iter().any(|d| {
            d.name == dev_name && d.last_seen.is_none_or(|ls| now - ls >= Duration::hours(1))
        });
        if !needs_update {
            return;
        }
        let mut updated = caller.clone();
        for d in &mut updated.spec.devices {
            if d.name == dev_name {
                d.last_seen = Some(now);
            }
        }
        let _ = self.store.replace_member(&updated).await;
    }

    async fn handle_gateway_rpc_inner(
        &self,
        caller_name: &str,
        device_name: Option<&str>,
        req: GatewayRequest,
    ) -> Result<GatewayResponse, ServiceError> {
        let caller = self.get_active_member(caller_name).await?.ok_or_else(|| {
            ServiceError::Unauthorized(format!("unknown or revoked member '{caller_name}'"))
        })?;
        self.touch_device_last_seen(&caller, device_name).await;

        match req {
            GatewayRequest::Status => self.rpc_status(&caller).await,
            GatewayRequest::Doctor => {
                let report = self.doctor(Utc::now()).await?;
                Ok(GatewayResponse::Doctor(report))
            }
            GatewayRequest::Gateways => {
                let gws = self.active_cp_gateways().await?;
                Ok(GatewayResponse::Gateways(gws))
            }
            GatewayRequest::MemberAdd {
                username,
                ssh_public_keys,
                admin,
                tailnet_email,
                quota,
            } => {
                require_admin(&caller)?;
                let member = self
                    .create_member_internal(&username, ssh_public_keys, admin, tailnet_email, quota)
                    .await?;
                Ok(GatewayResponse::Member(member_summary(&member)))
            }
            GatewayRequest::MemberInvite {
                username,
                admin,
                ttl_hours,
            } => {
                require_admin(&caller)?;
                let minted = self
                    .mint_member_invite(&caller, &username, admin, ttl_hours)
                    .await?;
                Ok(GatewayResponse::Invite(minted))
            }
            GatewayRequest::InviteList => {
                require_admin(&caller)?;
                let mut invites = self.store.list_invites().await?;
                invites.sort_by(|a, b| a.spec.invite_id.cmp(&b.spec.invite_id));
                Ok(GatewayResponse::Invites(
                    invites.iter().map(invite_summary).collect(),
                ))
            }
            GatewayRequest::InviteRevoke { invite_id } => {
                require_admin(&caller)?;
                self.revoke_invite(&invite_id).await?;
                Ok(GatewayResponse::Ok {
                    message: format!("invite '{invite_id}' revoked"),
                })
            }
            GatewayRequest::MemberRemove { username } => {
                require_admin(&caller)?;
                self.revoke_member(&username).await?;
                Ok(GatewayResponse::Ok {
                    message: format!(
                        "member '{username}' revoked; access, leases, WireGuard peers, and workloads terminated"
                    ),
                })
            }
            GatewayRequest::MemberList => {
                let mut members = self.store.list_members().await?;
                members.sort_by(|a, b| a.spec.username.cmp(&b.spec.username));
                Ok(GatewayResponse::Members(
                    members.iter().map(member_summary).collect(),
                ))
            }
            GatewayRequest::DeviceList { member, all } => {
                let devices = self.list_devices(&caller, member.as_deref(), all).await?;
                Ok(GatewayResponse::Devices(devices))
            }
            GatewayRequest::DeviceRevoke {
                member,
                device_name,
            } => {
                let target_member = self
                    .revoke_device(&caller, member.as_deref(), &device_name)
                    .await?;
                Ok(GatewayResponse::Ok {
                    message: format!("device '{device_name}' revoked for '{target_member}'"),
                })
            }
            GatewayRequest::WgEnroll {
                device_name,
                wg_public_key,
                direct,
            } => {
                let peer = self
                    .enroll_member_wg(&caller, &device_name, &wg_public_key, direct)
                    .await?;
                Ok(GatewayResponse::WgPeer(peer))
            }
            GatewayRequest::WgList { member, all } => {
                let peers = self.list_wg_peers(&caller, member.as_deref(), all).await?;
                Ok(GatewayResponse::WgPeers(peers))
            }
            GatewayRequest::WgRevoke {
                member,
                device_name,
            } => {
                let target = self
                    .revoke_member_wg(&caller, member.as_deref(), &device_name)
                    .await?;
                Ok(GatewayResponse::Ok {
                    message: format!("WireGuard peer '{device_name}' revoked for '{target}'"),
                })
            }
            GatewayRequest::WgConfig {
                device_name,
                direct,
            } => {
                let cfg = self
                    .member_wg_client_config(&caller, &device_name, direct)
                    .await?;
                Ok(GatewayResponse::WgClientConfig(cfg))
            }
            GatewayRequest::NodeJoin {
                role,
                site,
                region,
                node_name_hint,
                ttl_hours,
            } => {
                if role == NodeRole::ControlPlane {
                    require_admin(&caller)?;
                }
                let snippet = self
                    .mint_join_snippet(&caller, role, &site, region, node_name_hint, ttl_hours)
                    .await?;
                Ok(GatewayResponse::JoinSnippet(snippet))
            }
            GatewayRequest::NodeList => {
                let mut nodes = self.store.list_nodes().await?;
                nodes.sort_by(|a, b| a.spec.node_name.cmp(&b.spec.node_name));
                Ok(GatewayResponse::Nodes(
                    nodes.iter().map(node_summary).collect(),
                ))
            }
            GatewayRequest::NodeRetire { node_name } => {
                let summary = self.retire_node(&caller, &node_name).await?;
                Ok(GatewayResponse::Node(summary))
            }
            GatewayRequest::LeaseCreate {
                target,
                days,
                privileged,
            } => {
                let summary = self
                    .create_lease(&caller, &target, days, privileged)
                    .await?;
                Ok(GatewayResponse::Lease(summary))
            }
            GatewayRequest::LeaseRenew { lease_name, days } => {
                let summary = self.renew_lease(&caller, &lease_name, days).await?;
                Ok(GatewayResponse::Lease(summary))
            }
            GatewayRequest::LeaseRelease { lease_name } => {
                self.release_lease(&caller, &lease_name).await?;
                Ok(GatewayResponse::Ok {
                    message: format!("lease '{lease_name}' released"),
                })
            }
            GatewayRequest::LeaseList { all } => {
                if all {
                    require_admin(&caller)?;
                }
                let leases = self.list_leases(&caller, all).await?;
                Ok(GatewayResponse::Leases(leases))
            }
            GatewayRequest::ClusterUpgrade {
                target_agent_version,
                target_k3s_version,
                nodes,
            } => {
                require_admin(&caller)?;
                let scheduled = self
                    .schedule_cluster_upgrade(target_agent_version, target_k3s_version, &nodes)
                    .await?;
                Ok(GatewayResponse::Ok {
                    message: format!("scheduled upgrade on {scheduled} node(s)"),
                })
            }
        }
    }

    async fn active_cp_gateways(&self) -> Result<Vec<CpGatewayEndpoint>, ServiceError> {
        let mut nodes = self.store.list_nodes().await?;
        nodes.sort_by(|a, b| a.spec.node_name.cmp(&b.spec.node_name));
        let mut out = Vec::new();
        for n in nodes {
            if n.spec.role != NodeRole::ControlPlane || n.spec.retired {
                continue;
            }
            let host = n
                .spec
                .public_ip
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| n.spec.tailnet_ip.clone());
            if host.is_empty() {
                continue;
            }
            out.push(CpGatewayEndpoint {
                host,
                port: self.config.cp_ssh_port,
                host_pubkey: n.spec.ssh_host_pubkey.clone(),
            });
        }
        Ok(out)
    }

    async fn rpc_status(&self, caller: &Member) -> Result<GatewayResponse, ServiceError> {
        let members = self.store.list_members().await?;
        let nodes = self.store.list_nodes().await?;
        let leases = self.store.list_leases().await?;
        let gateways = self.active_cp_gateways().await?;
        let now = Utc::now();
        let active_members = members.iter().filter(|m| !m.spec.revoked).count();
        let active_nodes = nodes
            .iter()
            .filter(|n| {
                !n.spec.retired
                    && !matches!(
                        n.status.as_ref().map(|s| s.phase),
                        Some(NodePhase::Retired | NodePhase::Vanished)
                    )
            })
            .count();
        let active_leases = leases
            .iter()
            .filter(|l| !l.spec.released && l.spec.expires_at > now)
            .count();

        Ok(GatewayResponse::Status(ClusterStatus {
            caller: caller.spec.username.clone(),
            is_admin: caller.spec.admin,
            cluster_name: self.config.cluster_name.clone(),
            daemon_version: self.config.daemon_version.clone(),
            member_count: active_members,
            node_count: active_nodes,
            active_lease_count: active_leases,
            gateways,
        }))
    }

    async fn create_member_internal(
        &self,
        username: &str,
        ssh_public_keys: Vec<String>,
        admin: bool,
        tailnet_email: Option<String>,
        quota: Option<ResourceQuotaSpec>,
    ) -> Result<Member, ServiceError> {
        validate_member_name(username).map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        if ssh_public_keys.is_empty() {
            return Err(ServiceError::BadRequest(
                "at least one SSH public key is required".to_string(),
            ));
        }
        let mut normalized_keys = Vec::new();
        let mut seen_keys = HashSet::new();
        for raw in &ssh_public_keys {
            let norm = validate_ssh_public_key(raw)
                .map_err(|e| ServiceError::BadRequest(e.to_string()))?;
            if seen_keys.insert(norm.clone()) {
                normalized_keys.push(norm);
            }
        }

        let now = Utc::now();
        let devices: Vec<DeviceKey> = normalized_keys
            .iter()
            .enumerate()
            .map(|(idx, k)| DeviceKey {
                name: if idx == 0 {
                    "default".to_string()
                } else {
                    format!("key-{}", idx + 1)
                },
                ssh_public_key: k.clone(),
                enrolled_at: now,
                last_seen: Some(now),
            })
            .collect();

        // Allocate next monotonic unused UID in MIN_UID..=MAX_UID.
        let existing = self.store.list_members().await?;
        let used_uids: HashSet<u32> = existing.iter().map(|m| m.spec.uid).collect();
        let next_uid = (MIN_UID..=MAX_UID)
            .find(|u| !used_uids.contains(u))
            .ok_or_else(|| ServiceError::Internal("exhausted member UID range".to_string()))?;

        let mut member = Member::new(
            username,
            MemberSpec {
                username: username.to_string(),
                uid: next_uid,
                admin,
                ssh_public_keys: normalized_keys,
                devices,
                tailnet_email,
                quota: quota.unwrap_or_default(),
                revoked: false,
            },
        );
        let ns = member.namespace_name();
        member = self
            .store
            .create_member(&member)
            .await
            .map_err(|e| match e {
                StoreError::AlreadyExists { .. } => {
                    ServiceError::BadRequest(format!("member '{username}' already exists"))
                }
                other => ServiceError::Store(other),
            })?;
        self.store.sync_member_k8s_isolation(&member).await?;
        member.status = Some(MemberStatus {
            namespace: ns,
            ready: true,
            revoked_at: None,
        });
        let updated = self.store.update_member_status(&member).await?;
        info!(member = %username, uid = next_uid, admin, "created member");
        Ok(updated)
    }

    async fn mint_member_invite(
        &self,
        caller: &Member,
        username: &str,
        admin: bool,
        ttl_hours: Option<u32>,
    ) -> Result<MintedInvite, ServiceError> {
        validate_member_name(username).map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        if let Some(existing) = self.store.get_member(username).await? {
            if existing.spec.revoked {
                return Err(ServiceError::BadRequest(format!(
                    "member '{username}' is revoked"
                )));
            }
        }
        let gateways = self.active_cp_gateways().await?;
        if gateways.is_empty() {
            return Err(ServiceError::Internal(
                "cannot mint invite: no active control-plane gateway endpoints registered"
                    .to_string(),
            ));
        }

        let hours = ttl_hours
            .unwrap_or(self.config.default_invite_ttl_hours)
            .clamp(1, MAX_INVITE_TTL_HOURS);
        let expires_at = Utc::now() + Duration::hours(i64::from(hours));
        let invite_id = format!("inv-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let eph = generate_ed25519_ssh_keypair(&format!("groupcloud-invite-{invite_id}"));

        let payload = InvitePayload::v1(&self.config.cluster_name, gateways, eph.seed);
        let invite_string =
            encode_invite(&payload).map_err(|e| ServiceError::Internal(e.to_string()))?;

        let crd = MemberInvite::new(
            &invite_id,
            MemberInviteSpec {
                invite_id: invite_id.clone(),
                member: username.to_string(),
                admin,
                ephemeral_ssh_pubkey: eph.public_key,
                issued_by: caller.spec.username.clone(),
                expires_at,
                revoked: false,
            },
        );
        self.store.create_invite(&crd).await?;
        info!(invite = %invite_id, member = %username, admin, issued_by = %caller.spec.username, "minted single-use member invite");
        Ok(MintedInvite {
            invite_id,
            member: username.to_string(),
            admin,
            expires_at,
            invite_string,
        })
    }

    async fn revoke_invite(&self, invite_id: &str) -> Result<(), ServiceError> {
        let mut inv = self
            .store
            .get_invite(invite_id)
            .await?
            .ok_or_else(|| ServiceError::NotFound(format!("invite '{invite_id}' not found")))?;
        inv.spec.revoked = true;
        self.store.replace_invite(&inv).await?;
        Ok(())
    }

    /// Atomically redeems a single-use `MemberInvite` over the SSH gateway (`gcl join`).
    pub async fn handle_member_enroll(
        &self,
        invite_id: &str,
        req: MemberEnrollRequest,
    ) -> Result<MemberEnrollResponse, ServiceError> {
        let _guard = self.enroll_lock.lock().await;
        let now = Utc::now();

        let mut inv = self
            .store
            .get_invite(invite_id)
            .await?
            .ok_or_else(|| ServiceError::Unauthorized("invalid invite".to_string()))?;

        if inv.spec.revoked {
            return Err(ServiceError::Unauthorized(
                "invite has been revoked".to_string(),
            ));
        }
        if inv.status.as_ref().is_some_and(|s| s.consumed) {
            return Err(ServiceError::Unauthorized(
                "invite has already been used; ask your admin for a new invite".to_string(),
            ));
        }
        if inv.spec.expires_at <= now {
            return Err(ServiceError::Unauthorized(
                "invite has expired; ask your admin for a new invite".to_string(),
            ));
        }

        let device_name = sanitize_device_name(&req.device_name);
        validate_device_name(&device_name).map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        let norm_key = validate_ssh_public_key(&req.ssh_public_key)
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;

        // Validate member state and device-name uniqueness BEFORE consuming the invite
        // so correctable errors (like duplicate hostname/device) never burn a valid invite.
        let existing_member = self.store.get_member(&inv.spec.member).await?;
        if let Some(ref existing) = existing_member {
            if existing.spec.revoked {
                return Err(ServiceError::Forbidden(format!(
                    "member '{}' is revoked",
                    inv.spec.member
                )));
            }
            if existing.spec.devices.iter().any(|d| d.name == device_name) {
                return Err(ServiceError::BadRequest(format!(
                    "device '{device_name}' already exists for member '{}' (retry with --device <new-name>)",
                    inv.spec.member
                )));
            }
        }

        // Mark invite consumed immediately before mutating member state (serialized under
        // enroll_lock and protected by optimistic concurrency in update_invite_status).
        inv.status = Some(MemberInviteStatus {
            consumed: true,
            consumed_at: Some(now),
            enrolled_device: Some(device_name.clone()),
        });
        self.store.update_invite_status(&inv).await?;

        let member = if let Some(mut existing) = existing_member {
            existing.spec.devices.push(DeviceKey {
                name: device_name.clone(),
                ssh_public_key: norm_key.clone(),
                enrolled_at: now,
                last_seen: Some(now),
            });
            if !existing.spec.ssh_public_keys.contains(&norm_key) {
                existing.spec.ssh_public_keys.push(norm_key);
            }
            if inv.spec.admin && !existing.spec.admin {
                existing.spec.admin = true;
            }
            let saved = self.store.replace_member(&existing).await?;
            self.store.sync_member_k8s_isolation(&saved).await?;
            saved
        } else {
            let mut created = self
                .create_member_internal(
                    &inv.spec.member,
                    vec![norm_key],
                    inv.spec.admin,
                    None,
                    None,
                )
                .await?;
            if let Some(first) = created.spec.devices.first_mut() {
                first.name.clone_from(&device_name);
                created = self.store.replace_member(&created).await?;
            }
            created
        };

        let gateways = self.active_cp_gateways().await?;
        info!(
            invite = %invite_id,
            member = %member.spec.username,
            device = %device_name,
            "redeemed single-use member invite"
        );
        Ok(MemberEnrollResponse {
            cluster_name: self.config.cluster_name.clone(),
            member: member.spec.username.clone(),
            uid: member.spec.uid,
            admin: member.spec.admin,
            namespace: member.namespace_name(),
            device_name,
            gateways,
        })
    }

    async fn list_devices(
        &self,
        caller: &Member,
        target_member: Option<&str>,
        all: bool,
    ) -> Result<Vec<DeviceSummary>, ServiceError> {
        if all || target_member.is_some_and(|m| m != caller.spec.username) {
            require_admin(caller)?;
        }
        let members = self.store.list_members().await?;
        let mut out = Vec::new();
        for m in members {
            if m.spec.revoked {
                continue;
            }
            let include = if all {
                true
            } else if let Some(target) = target_member {
                m.spec.username == target
            } else {
                m.spec.username == caller.spec.username
            };
            if !include {
                continue;
            }
            for d in &m.spec.devices {
                out.push(DeviceSummary {
                    member: m.spec.username.clone(),
                    name: d.name.clone(),
                    fingerprint: ssh_key_short_fingerprint(&d.ssh_public_key),
                    enrolled_at: d.enrolled_at,
                    last_seen: d.last_seen,
                });
            }
        }
        out.sort_by(|a, b| a.member.cmp(&b.member).then(a.name.cmp(&b.name)));
        Ok(out)
    }

    async fn revoke_device(
        &self,
        caller: &Member,
        target_member: Option<&str>,
        device_name: &str,
    ) -> Result<String, ServiceError> {
        let username = target_member.unwrap_or(&caller.spec.username);
        if username != caller.spec.username {
            require_admin(caller)?;
        }

        let all_members = self.store.list_members().await?;
        let mut member = all_members
            .iter()
            .find(|m| m.spec.username == username)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("member '{username}' not found")))?;

        let Some(pos) = member
            .spec
            .devices
            .iter()
            .position(|d| d.name == device_name)
        else {
            return Err(ServiceError::NotFound(format!(
                "device '{device_name}' not found for member '{username}'"
            )));
        };

        // Safety guard: never allow revoking the last remaining SSH key across all active admins.
        if member.spec.admin {
            let total_admin_keys: usize = all_members
                .iter()
                .filter(|m| !m.spec.revoked && m.spec.admin)
                .map(|m| m.effective_ssh_keys().len())
                .sum();
            if total_admin_keys <= 1 {
                return Err(ServiceError::BadRequest(
                    "refusing to revoke the last active admin SSH device (would lock out the cluster)"
                        .to_string(),
                ));
            }
        }

        let removed = member.spec.devices.remove(pos);
        // Remove the revoked key from legacy ssh_public_keys if no other device uses it.
        if !member
            .spec
            .devices
            .iter()
            .any(|d| d.ssh_public_key == removed.ssh_public_key)
        {
            member
                .spec
                .ssh_public_keys
                .retain(|k| k != &removed.ssh_public_key);
        }
        self.store.replace_member(&member).await?;
        // Terminate any active k8s-proxy sessions held by the revoked device immediately.
        self.sessions.revoke(username).await;
        info!(member = %username, device = %device_name, "revoked member SSH device");
        Ok(username.to_string())
    }

    async fn enroll_member_wg(
        &self,
        caller: &Member,
        device_name: &str,
        wg_public_key: &str,
        direct: bool,
    ) -> Result<WgPeerSummary, ServiceError> {
        let dev = sanitize_device_name(device_name);
        validate_device_name(&dev).map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        let pubkey = validate_wg_public_key(wg_public_key)
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;

        let _ipam_guard = self.wg_ipam_lock.lock().await;
        let crd_name = wg_peer_crd_name(&caller.spec.username, &dev);
        let all_peers = self.store.list_wg_peers().await?;

        // Reject duplicate public keys owned by any active peer.
        if all_peers.iter().any(|p| {
            !p.spec.revoked
                && p.spec.wg_public_key == pubkey
                && p.metadata.name.as_deref() != Some(crd_name.as_str())
        }) {
            return Err(ServiceError::BadRequest(
                "WireGuard public key is already registered to another peer".to_string(),
            ));
        }

        let now = Utc::now();
        if let Some(mut existing) = self.store.get_wg_peer(&crd_name).await? {
            if !existing.spec.revoked {
                // Re-enrolling same device name updates pubkey / direct mode cleanly.
                existing.spec.wg_public_key = pubkey;
                existing.spec.direct = direct;
                let saved = self.store.replace_wg_peer(&existing).await?;
                return Ok(wg_peer_summary(&saved));
            }
            // Previously revoked device name: reuse its IP or allocate fresh and un-revoke.
            existing.spec.wg_public_key = pubkey;
            existing.spec.direct = direct;
            existing.spec.revoked = false;
            existing.spec.created_at = now;
            let mut saved = self.store.replace_wg_peer(&existing).await?;
            saved.status = Some(WgPeerStatus {
                last_seen: Some(now),
                revoked_at: None,
            });
            let saved = self.store.update_wg_peer_status(&saved).await?;
            return Ok(wg_peer_summary(&saved));
        }

        let member_subnet = self.member_subnet()?;
        let used: HashSet<Ipv4Addr> = all_peers
            .iter()
            .filter_map(|p| p.spec.wg_ip.parse::<Ipv4Addr>().ok())
            .collect();
        let allocated_ip = member_subnet.allocate_member_ip(&used)?;

        let mut peer = WgPeer::new(
            &crd_name,
            WgPeerSpec {
                member: caller.spec.username.clone(),
                device_name: dev.clone(),
                wg_ip: allocated_ip.to_string(),
                wg_public_key: pubkey,
                created_at: now,
                direct,
                revoked: false,
            },
        );
        peer = self.store.create_wg_peer(&peer).await?;
        peer.status = Some(WgPeerStatus {
            last_seen: Some(now),
            revoked_at: None,
        });
        let saved = self.store.update_wg_peer_status(&peer).await?;
        info!(
            member = %caller.spec.username,
            device = %dev,
            wg_ip = %allocated_ip,
            direct,
            "enrolled optional member WireGuard peer"
        );
        Ok(wg_peer_summary(&saved))
    }

    async fn list_wg_peers(
        &self,
        caller: &Member,
        target_member: Option<&str>,
        all: bool,
    ) -> Result<Vec<WgPeerSummary>, ServiceError> {
        if all || target_member.is_some_and(|m| m != caller.spec.username) {
            require_admin(caller)?;
        }
        let mut peers = self.store.list_wg_peers().await?;
        peers.retain(|p| {
            if all {
                true
            } else if let Some(target) = target_member {
                p.spec.member == target
            } else {
                p.spec.member == caller.spec.username
            }
        });
        peers.sort_by(|a, b| {
            a.spec
                .member
                .cmp(&b.spec.member)
                .then(a.spec.device_name.cmp(&b.spec.device_name))
        });
        Ok(peers.iter().map(wg_peer_summary).collect())
    }

    async fn revoke_member_wg(
        &self,
        caller: &Member,
        target_member: Option<&str>,
        device_name: &str,
    ) -> Result<String, ServiceError> {
        let username = target_member.unwrap_or(&caller.spec.username);
        if username != caller.spec.username {
            require_admin(caller)?;
        }
        let crd_name = wg_peer_crd_name(username, device_name);
        let mut peer = self.store.get_wg_peer(&crd_name).await?.ok_or_else(|| {
            ServiceError::NotFound(format!(
                "WireGuard peer '{device_name}' not found for member '{username}'"
            ))
        })?;
        peer.spec.revoked = true;
        let mut saved = self.store.replace_wg_peer(&peer).await?;
        let mut st = saved.status.clone().unwrap_or_default();
        st.revoked_at = Some(Utc::now());
        saved.status = Some(st);
        let _ = self.store.update_wg_peer_status(&saved).await;
        info!(member = %username, device = %device_name, "revoked member WireGuard peer");
        Ok(username.to_string())
    }

    async fn member_wg_client_config(
        &self,
        caller: &Member,
        device_name: &str,
        direct: bool,
    ) -> Result<WgClientConfigResponse, ServiceError> {
        let crd_name = wg_peer_crd_name(&caller.spec.username, device_name);
        let mut peer = self.store.get_wg_peer(&crd_name).await?.ok_or_else(|| {
            ServiceError::NotFound(format!(
                "WireGuard peer '{device_name}' not found; run `gcl wg enroll` first"
            ))
        })?;
        if peer.spec.revoked {
            return Err(ServiceError::Forbidden(format!(
                "WireGuard peer '{device_name}' has been revoked"
            )));
        }
        if direct != peer.spec.direct {
            peer.spec.direct = direct;
            peer = self.store.replace_wg_peer(&peer).await?;
        }
        let topo = self.build_mesh_topology(Utc::now()).await?;
        Ok(build_member_wg_client_config(
            &topo,
            &caller.spec.username,
            &peer.spec.device_name,
            &peer.spec.wg_ip,
            direct,
        )?)
    }

    async fn revoke_member(&self, username: &str) -> Result<(), ServiceError> {
        let mut member = self
            .store
            .get_member(username)
            .await?
            .ok_or_else(|| ServiceError::NotFound(format!("member '{username}' not found")))?;

        if member.spec.admin && !member.spec.revoked {
            let other_active_admin = self.store.list_members().await?.into_iter().any(|m| {
                m.spec.username != username
                    && m.spec.admin
                    && !m.spec.revoked
                    && !m.effective_ssh_keys().is_empty()
            });
            if !other_active_admin {
                return Err(ServiceError::BadRequest(
                    "refusing to revoke the last active admin member (would lock out the cluster)"
                        .to_string(),
                ));
            }
        }

        member.spec.revoked = true;
        let updated = self.store.replace_member(&member).await?;
        let mut with_status = updated;
        let mut status = with_status.status.clone().unwrap_or_default();
        status.ready = false;
        status.revoked_at = Some(Utc::now());
        with_status.status = Some(status);
        let updated = self.store.update_member_status(&with_status).await?;

        // 1. Kill live gateway/k8s-proxy sessions immediately.
        self.sessions.revoke(username).await;

        // 2. Revoke any pending invites for this member.
        for mut inv in self.store.list_invites().await? {
            if inv.spec.member == username && !inv.spec.revoked {
                inv.spec.revoked = true;
                let _ = self.store.replace_invite(&inv).await;
            }
        }

        // 3. Revoke all optional member WireGuard peers immediately.
        let now = Utc::now();
        for mut peer in self.store.list_wg_peers().await? {
            if peer.spec.member == username && !peer.spec.revoked {
                peer.spec.revoked = true;
                if let Ok(mut saved) = self.store.replace_wg_peer(&peer).await {
                    let mut st = saved.status.clone().unwrap_or_default();
                    st.revoked_at = Some(now);
                    saved.status = Some(st);
                    let _ = self.store.update_wg_peer_status(&saved).await;
                }
            }
        }

        // 4. Release all active leases for this member immediately.
        let leases = self.store.list_leases().await?;
        for mut lease in leases {
            if lease.spec.member == username && !lease.spec.released {
                lease.spec.released = true;
                let _ = self.store.replace_lease(&lease).await;
            }
        }

        // 5. Revoke K8s RBAC and terminate running workloads immediately.
        self.store.revoke_member_k8s_access(&updated).await?;

        // 6. Retire member's contributed worker nodes.
        let nodes = self.store.list_nodes().await?;
        for mut node in nodes {
            if node.spec.owner == username
                && node.spec.role == NodeRole::Worker
                && !node.spec.retired
            {
                node.spec.retired = true;
                node.spec.retired_at = Some(Utc::now());
                let _ = self.store.upsert_node(&node).await;
                let _ = self.drain_and_retire_node_resources(&node).await;
            }
        }

        info!(member = %username, "revoked member");
        Ok(())
    }

    async fn build_mesh_topology(&self, now: DateTime<Utc>) -> Result<MeshTopology, ServiceError> {
        let node_subnet = self.node_subnet()?;
        let member_subnet = self.member_subnet()?;
        let mut topo = MeshTopology::new(node_subnet, member_subnet);
        topo.listen_port = self.config.wg_port;

        for n in self.store.list_nodes().await? {
            let phase = n.status.as_ref().map_or_default(|s| s.phase);
            if n.spec.retired || matches!(phase, NodePhase::Retired | NodePhase::Vanished) {
                continue;
            }
            if n.spec.tailnet_ip.is_empty() {
                continue;
            }
            topo.nodes.push(MeshNode {
                node_name: n.spec.node_name,
                role: n.spec.role,
                wg_ip: n.spec.tailnet_ip,
                wg_public_key: n.spec.wg_public_key,
                wg_endpoint: n.spec.wg_endpoint,
                behind_nat: n.spec.behind_nat,
            });
        }

        // Include non-expired unredeemed JoinToken WG peers on CPs so fresh nodes can call `/enroll`.
        for t in self.store.list_join_tokens().await? {
            let consumed = t.status.as_ref().is_some_and(|s| s.consumed);
            if !consumed
                && t.spec.expires_at > now
                && !t.spec.wg_ip.is_empty()
                && !t.spec.wg_public_key.is_empty()
            {
                topo.pending_peers.push(PendingWgPeer {
                    wg_ip: t.spec.wg_ip,
                    wg_public_key: t.spec.wg_public_key,
                });
            }
        }

        // Include active (non-revoked) optional member WireGuard peers.
        let active_members: HashSet<String> = self
            .store
            .list_members()
            .await?
            .into_iter()
            .filter(|m| !m.spec.revoked)
            .map(|m| m.spec.username)
            .collect();
        for p in self.store.list_wg_peers().await? {
            if !p.spec.revoked && active_members.contains(&p.spec.member) {
                topo.member_peers.push(MemberWgPeer {
                    member: p.spec.member,
                    device_name: p.spec.device_name,
                    wg_ip: p.spec.wg_ip,
                    wg_public_key: p.spec.wg_public_key,
                    direct: p.spec.direct,
                });
            }
        }
        Ok(topo)
    }

    async fn render_cp_peers_conf_for_join(&self) -> Result<String, ServiceError> {
        let mut nodes = self.store.list_nodes().await?;
        nodes.sort_by(|a, b| a.spec.node_name.cmp(&b.spec.node_name));
        let mut out = String::new();
        for n in nodes {
            if n.spec.role != NodeRole::ControlPlane
                || n.spec.retired
                || n.spec.wg_public_key.is_empty()
            {
                continue;
            }
            let _ = writeln!(out, "[Peer]");
            let _ = writeln!(out, "PublicKey = {}", n.spec.wg_public_key);
            let _ = writeln!(out, "AllowedIPs = {}/32", n.spec.tailnet_ip);
            if let Some(ref ep) = n.spec.wg_endpoint {
                if !ep.is_empty() {
                    let _ = writeln!(out, "Endpoint = {ep}");
                }
            }
            let _ = writeln!(out, "PersistentKeepalive = {DEFAULT_KEEPALIVE_SECS}");
            out.push('\n');
        }
        Ok(out)
    }

    async fn mint_join_snippet(
        &self,
        caller: &Member,
        role: NodeRole,
        site: &str,
        region: Option<String>,
        node_name_hint: Option<String>,
        ttl_hours: Option<u32>,
    ) -> Result<NodeJoinSnippet, ServiceError> {
        validate_site_name(site).map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        if let Some(ref r) = region {
            validate_site_name(r).map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        }
        if let Some(ref hint) = node_name_hint {
            validate_node_name(hint).map_err(|e| ServiceError::BadRequest(e.to_string()))?;
            if let Some(existing) = self.store.get_node(hint).await? {
                if !existing.spec.retired {
                    return Err(ServiceError::BadRequest(format!(
                        "node '{hint}' already exists in cluster; retire it first or choose another name"
                    )));
                }
            }
        }
        if role == NodeRole::ControlPlane && site == "home" {
            return Err(ServiceError::BadRequest(
                "control-plane nodes must sit in a datacenter site, never 'home'".to_string(),
            ));
        }

        let now = Utc::now();
        let hours = ttl_hours
            .unwrap_or(self.config.default_join_token_ttl_hours)
            .clamp(1, 168);
        let expires_at = now + Duration::hours(i64::from(hours));

        let raw_token = generate_secret_token();
        let token_hash = sha256_hex(&raw_token);
        let token_name = format!("join-{}", Uuid::new_v4().simple());

        // Serialize WireGuard IPAM allocation to prevent duplicate IPs under concurrency.
        let _ipam_guard = self.wg_ipam_lock.lock().await;
        let node_subnet = self.node_subnet()?;
        let mut used_ips: HashSet<Ipv4Addr> = HashSet::new();
        for n in self.store.list_nodes().await? {
            if !n.spec.retired {
                if let Ok(ip) = n.spec.tailnet_ip.parse::<Ipv4Addr>() {
                    used_ips.insert(ip);
                }
            }
        }
        for t in self.store.list_join_tokens().await? {
            let consumed = t.status.as_ref().is_some_and(|s| s.consumed);
            if !consumed && t.spec.expires_at > now {
                if let Ok(ip) = t.spec.wg_ip.parse::<Ipv4Addr>() {
                    used_ips.insert(ip);
                }
            }
        }
        let wg_ip = node_subnet.allocate_node_ip(role, &used_ips)?.to_string();
        let keypair = generate_wg_keypair();
        let cp_peers_conf = self.render_cp_peers_conf_for_join().await?;

        // Only the public key + allocated IP are persisted in etcd; private key exists only
        // inside the single-use cloud-init script.
        let crd = JoinToken::new(
            &token_name,
            JoinTokenSpec {
                token_hash,
                owner: caller.spec.username.clone(),
                role,
                site: site.to_string(),
                region,
                node_name_hint: node_name_hint.clone(),
                wg_ip: wg_ip.clone(),
                wg_public_key: keypair.public_key,
                expires_at,
                tailnet_key_id: None,
            },
        );
        self.store.create_join_token(&crd).await?;

        let cloud_init_script = render_join_script(&JoinScriptParams {
            owner: &caller.spec.username,
            role,
            site,
            wg_private_key: &keypair.private_key,
            wg_ip: &wg_ip,
            wg_port: self.config.wg_port,
            node_wg_subnet: &self.config.node_wg_subnet,
            member_wg_subnet: &self.config.member_wg_subnet,
            cp_peers_conf: &cp_peers_conf,
            join_token: &raw_token,
            enroll_url: &self.config.enroll_base_url,
            node_name_hint: node_name_hint.as_deref(),
            k3s_install_url: &self.config.k3s_install_url,
        })
        .map_err(|e| ServiceError::Internal(e.to_string()))?;

        info!(
            token = %token_name,
            owner = %caller.spec.username,
            role = %role.as_label_value(),
            site = %site,
            wg_ip = %wg_ip,
            "minted WireGuard node join snippet"
        );
        Ok(NodeJoinSnippet {
            token_name,
            owner: caller.spec.username.clone(),
            role,
            site: site.to_string(),
            wg_ip,
            expires_at,
            cloud_init_script,
        })
    }

    /// Atomically redeems a single-use `JoinToken` over `wg0` during node bootstrap.
    pub async fn handle_enroll(&self, req: EnrollRequest) -> Result<EnrollResponse, ServiceError> {
        let _guard = self.enroll_lock.lock().await;

        let candidate_hash = sha256_hex(&req.join_token);
        let now = Utc::now();
        let tokens = self.store.list_join_tokens().await?;

        let mut matched = None;
        for token in tokens {
            if constant_time_eq_hex(&token.spec.token_hash, &candidate_hash) {
                matched = Some(token);
                break;
            }
        }
        let mut token =
            matched.ok_or_else(|| ServiceError::Unauthorized("invalid join token".to_string()))?;

        if token.status.as_ref().is_some_and(|s| s.consumed) {
            return Err(ServiceError::Unauthorized(
                "join token has already been consumed".to_string(),
            ));
        }
        if token.spec.expires_at <= now {
            return Err(ServiceError::Unauthorized(
                "join token has expired".to_string(),
            ));
        }

        // Verify the owner member has not been revoked in the meantime.
        if self.get_active_member(&token.spec.owner).await?.is_none() {
            return Err(ServiceError::Forbidden(
                "join token owner is no longer active".to_string(),
            ));
        }

        let raw_node_name = token
            .spec
            .node_name_hint
            .clone()
            .unwrap_or_else(|| sanitize_node_name(&req.hostname));
        validate_node_name(&raw_node_name).map_err(|e| ServiceError::BadRequest(e.to_string()))?;

        // Refuse to overwrite an active or pending ManagedNode (e.g. control plane or another member's box).
        if let Some(existing) = self.store.get_node(&raw_node_name).await? {
            if !existing.spec.retired {
                return Err(ServiceError::BadRequest(format!(
                    "node '{raw_node_name}' already exists in cluster"
                )));
            }
        }

        let arch = match req.arch.as_str() {
            "x86_64" | "amd64" => "x86_64",
            "aarch64" | "arm64" => "aarch64",
            other => {
                return Err(ServiceError::BadRequest(format!(
                    "unsupported architecture '{other}'"
                )));
            }
        };

        let (_, agent_sha256) = self.read_agent_binary_info(arch)?;
        let agent_token = generate_secret_token();
        let agent_token_hash = sha256_hex(&agent_token);

        let wg_ip = if token.spec.wg_ip.is_empty() {
            req.tailnet_ip.clone()
        } else {
            token.spec.wg_ip.clone()
        };
        // Re-check WireGuard IP uniqueness at enroll time (defense-in-depth across multi-CP IPAM).
        if self.store.list_nodes().await?.iter().any(|n| {
            !n.spec.retired && n.spec.node_name != raw_node_name && n.spec.tailnet_ip == wg_ip
        }) {
            return Err(ServiceError::BadRequest(format!(
                "WireGuard IP '{wg_ip}' is already assigned to another active node; mint a fresh join bundle"
            )));
        }
        let wg_public_key = match req.wg_public_key.as_deref() {
            Some(k) if !k.trim().is_empty() => {
                validate_wg_public_key(k).map_err(|e| ServiceError::BadRequest(e.to_string()))?
            }
            _ => token.spec.wg_public_key.clone(),
        };
        let ssh_host_pubkey = match req.ssh_host_pubkey.as_deref() {
            Some(k) if !k.trim().is_empty() => Some(
                validate_ssh_public_key(k).map_err(|e| ServiceError::BadRequest(e.to_string()))?,
            ),
            _ => None,
        };
        let public_ip = match req.public_ip.as_deref() {
            Some(ip) if !ip.trim().is_empty() => {
                Some(validate_host_or_ip(ip).map_err(|e| ServiceError::BadRequest(e.to_string()))?)
            }
            _ => None,
        };
        let wg_endpoint = match req.wg_endpoint.as_deref() {
            Some(ep) if !ep.trim().is_empty() => {
                Some(validate_endpoint(ep).map_err(|e| ServiceError::BadRequest(e.to_string()))?)
            }
            _ => None,
        };
        let behind_nat = req.behind_nat || token.spec.site == "home" || wg_endpoint.is_none();

        // Mark token consumed BEFORE returning credentials.
        token.status = Some(JoinTokenStatus {
            consumed: true,
            consumed_at: Some(now),
            consumed_by_node: Some(raw_node_name.clone()),
        });
        self.store.update_join_token_status(&token).await?;

        let mut node = ManagedNode::new(
            &raw_node_name,
            ManagedNodeSpec {
                node_name: raw_node_name.clone(),
                owner: token.spec.owner.clone(),
                site: token.spec.site.clone(),
                region: token.spec.region.clone(),
                role: token.spec.role,
                arch: Some(arch.to_string()),
                tailnet_ip: wg_ip,
                wg_public_key,
                public_ip,
                wg_endpoint,
                ssh_host_pubkey,
                behind_nat,
                tailnet_device_id: None,
                agent_token_hash,
                retired: false,
                retired_at: None,
                target_agent_version: None,
                target_k3s_version: None,
            },
        );
        node = self.store.upsert_node(&node).await?;
        node.status = Some(ManagedNodeStatus {
            ready: false,
            last_heartbeat: Some(now),
            agent_version: None,
            k3s_version: None,
            reboot_required: false,
            phase: NodePhase::Pending,
        });
        let node = self.store.update_node_status(&node).await?;
        let _ = self.store.label_k8s_node(&node).await;

        let base = self.config.enroll_base_url.trim_end_matches('/');
        let (daemon_binary_url, daemon_binary_sha256) = if token.spec.role == NodeRole::ControlPlane
        {
            if let Ok((_, d_sha)) = self.read_daemon_binary_info(arch) {
                (Some(format!("{base}/daemon/binary/{arch}")), Some(d_sha))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        info!(
            node = %raw_node_name,
            role = %token.spec.role.as_label_value(),
            owner = %token.spec.owner,
            site = %token.spec.site,
            behind_nat,
            "enrolled node"
        );
        let is_cp = token.spec.role == NodeRole::ControlPlane;
        Ok(EnrollResponse {
            node_name: raw_node_name,
            owner: token.spec.owner,
            role: token.spec.role,
            site: token.spec.site,
            region: token.spec.region,
            k3s_url: self.config.k3s_server_url.clone(),
            k3s_token: self.config.k3s_join_token.clone(),
            agent_token,
            agent_binary_url: format!("{base}/agent/binary/{arch}"),
            agent_binary_sha256: agent_sha256,
            daemon_binary_url,
            daemon_binary_sha256,
            cluster_name: is_cp.then(|| self.config.cluster_name.clone()),
            node_wg_subnet: is_cp.then(|| self.config.node_wg_subnet.clone()),
            member_wg_subnet: is_cp.then(|| self.config.member_wg_subnet.clone()),
            wg_port: is_cp.then_some(self.config.wg_port),
            cp_ssh_port: is_cp.then_some(self.config.cp_ssh_port),
            stale_device_days: is_cp.then_some(self.config.stale_device_days),
        })
    }

    /// Reads the path and SHA-256 hex digest of the pinned `groupcloud-agent` binary for `arch`.
    pub fn read_agent_binary_info(&self, arch: &str) -> Result<(PathBuf, String), ServiceError> {
        self.read_named_binary_info("groupcloud-agent", arch)
    }

    /// Reads the path and SHA-256 hex digest of the pinned `groupcloudd` binary for `arch`.
    pub fn read_daemon_binary_info(&self, arch: &str) -> Result<(PathBuf, String), ServiceError> {
        self.read_named_binary_info("groupcloudd", arch)
    }

    fn read_named_binary_info(
        &self,
        prefix: &str,
        arch: &str,
    ) -> Result<(PathBuf, String), ServiceError> {
        let arch_norm = match arch {
            "x86_64" | "amd64" => "x86_64",
            "aarch64" | "arm64" => "aarch64",
            other => {
                return Err(ServiceError::BadRequest(format!(
                    "unsupported arch '{other}'"
                )));
            }
        };
        let path = self
            .config
            .agent_binaries_dir
            .join(format!("{prefix}-{arch_norm}"));
        let bytes = std::fs::read(&path).map_err(|e| {
            ServiceError::Internal(format!("missing binary at {}: {e}", path.display()))
        })?;
        Ok((path, sha256_bytes_hex(&bytes)))
    }

    /// Authenticates a per-node agent and returns its desired lease, `WireGuard` mesh, and upgrade state.
    pub async fn handle_agent_sync(
        &self,
        bearer_token: &str,
        req: AgentSyncRequest,
    ) -> Result<AgentSyncResponse, ServiceError> {
        let mut node = self
            .store
            .get_node(&req.node_name)
            .await?
            .ok_or_else(|| ServiceError::Unauthorized("unknown node".to_string()))?;

        let provided_hash = sha256_hex(bearer_token);
        if !constant_time_eq_hex(&node.spec.agent_token_hash, &provided_hash) {
            return Err(ServiceError::Unauthorized(
                "invalid node agent token".to_string(),
            ));
        }

        let now = Utc::now();

        // Update node metadata reported by the agent (host key, detected public IP / NAT status).
        let mut spec_changed = false;
        if let Some(ref raw_hk) = req.ssh_host_pubkey {
            if let Ok(norm) = validate_ssh_public_key(raw_hk) {
                if node.spec.ssh_host_pubkey.as_deref() != Some(norm.as_str()) {
                    node.spec.ssh_host_pubkey = Some(norm);
                    spec_changed = true;
                }
            }
        }
        if let Some(ref pub_ip) = req.public_ip {
            if let Ok(valid_ip) = validate_host_or_ip(pub_ip) {
                if node.spec.public_ip.as_deref() != Some(valid_ip.as_str()) {
                    node.spec.public_ip = Some(valid_ip);
                    spec_changed = true;
                }
            }
        }
        if let Some(ref ep) = req.wg_endpoint {
            if let Ok(norm_ep) = validate_endpoint(ep) {
                if node.spec.wg_endpoint.as_deref() != Some(norm_ep.as_str()) {
                    node.spec.wg_endpoint = Some(norm_ep);
                    spec_changed = true;
                }
            }
        }
        if let Some(bn) = req.behind_nat {
            if node.spec.role == NodeRole::Worker && node.spec.behind_nat != bn {
                node.spec.behind_nat = bn;
                spec_changed = true;
            }
        }
        if spec_changed {
            node = self.store.upsert_node(&node).await?;
        }

        // Update `last_seen` for optional member WireGuard peers seen active by a control plane.
        if node.spec.role == NodeRole::ControlPlane && !req.seen_member_wg_keys.is_empty() {
            let seen_set: HashSet<&str> =
                req.seen_member_wg_keys.iter().map(String::as_str).collect();
            for mut peer in self.store.list_wg_peers().await? {
                if !peer.spec.revoked && seen_set.contains(peer.spec.wg_public_key.as_str()) {
                    let stale_ts = peer
                        .status
                        .as_ref()
                        .and_then(|s| s.last_seen)
                        .is_none_or(|ls| now - ls >= Duration::hours(1));
                    if stale_ts {
                        let mut st = peer.status.clone().unwrap_or_default();
                        st.last_seen = Some(now);
                        peer.status = Some(st);
                        let _ = self.store.update_wg_peer_status(&peer).await;
                    }
                }
            }
        }

        let next_phase = if node.spec.retired {
            NodePhase::Retired
        } else {
            NodePhase::Active
        };
        node.status = Some(ManagedNodeStatus {
            ready: !node.spec.retired,
            last_heartbeat: Some(now),
            agent_version: Some(req.agent_version),
            k3s_version: req.k3s_version,
            reboot_required: req.reboot_required,
            phase: next_phase,
        });
        let node = self.store.update_node_status(&node).await?;
        let _ = self.store.label_k8s_node(&node).await;

        let members = self.store.list_members().await?;
        let active_members: HashMap<String, &Member> = members
            .iter()
            .filter(|m| !m.spec.revoked)
            .map(|m| (m.spec.username.clone(), m))
            .collect();

        let mut admin_ssh_keys: Vec<String> = members
            .iter()
            .filter(|m| !m.spec.revoked && m.spec.admin)
            .flat_map(Member::effective_ssh_keys)
            .collect();
        admin_ssh_keys.sort();
        admin_ssh_keys.dedup();

        // Update lease statuses from agent reports and compute desired active leases.
        let leases = self.store.list_leases().await?;
        let mut desired_leases = Vec::new();

        for mut lease in leases {
            if lease.spec.node_name != node.spec.node_name {
                continue;
            }
            let lease_name = lease.metadata.name.clone().unwrap_or_default();
            let member_active = active_members.get(&lease.spec.member).copied();
            let is_valid = !node.spec.retired
                && !lease.spec.released
                && lease.spec.expires_at > now
                && member_active.is_some();

            if is_valid {
                let keys = member_active.map_or_else(
                    || lease.spec.ssh_public_keys.clone(),
                    Member::effective_ssh_keys,
                );
                desired_leases.push(AgentLeaseSpec {
                    lease_name: lease_name.clone(),
                    username: lease.spec.member.clone(),
                    uid: lease.spec.uid,
                    privileged: lease.spec.privileged,
                    ssh_public_keys: keys,
                    expires_at: lease.spec.expires_at,
                });
                if req.active_leases.contains(&lease_name) {
                    let mut st = lease.status.clone().unwrap_or_default();
                    if st.phase != LeasePhase::Active {
                        st.phase = LeasePhase::Active;
                        st.activated_at.get_or_insert(now);
                        lease.status = Some(st);
                        let _ = self.store.update_lease_status(&lease).await;
                    }
                }
            } else if req.cleaned_leases.contains(&lease_name) {
                let mut st = lease.status.clone().unwrap_or_default();
                let terminal = if lease.spec.released {
                    LeasePhase::Released
                } else {
                    LeasePhase::Expired
                };
                if st.cleaned_at.is_none() || st.phase != terminal {
                    st.phase = terminal;
                    st.cleaned_at = Some(now);
                    lease.status = Some(st);
                    let _ = self.store.update_lease_status(&lease).await;
                }
            }
        }

        let (target_agent_url, target_agent_sha256) = if node.spec.target_agent_version.is_some() {
            let arch = node.spec.arch.as_deref().unwrap_or("x86_64");
            if let Ok((_, sha)) = self.read_agent_binary_info(arch) {
                let base = self.config.enroll_base_url.trim_end_matches('/');
                (Some(format!("{base}/agent/binary/{arch}")), Some(sha))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        // Plan desired WireGuard peer table for this node.
        let wg_config = if !node.spec.retired && !node.spec.wg_public_key.is_empty() {
            match self.build_mesh_topology(now).await {
                Ok(topo) => plan_node_interface(&topo, &node.spec.node_name).ok(),
                Err(e) => {
                    warn!(node = %node.spec.node_name, error = %e, "failed building WireGuard topology");
                    None
                }
            }
        } else {
            None
        };

        let public_ssh_enabled = node.spec.role == NodeRole::ControlPlane || !node.spec.behind_nat;

        Ok(AgentSyncResponse {
            server_time: now,
            role: node.spec.role,
            tailnet_ip: node.spec.tailnet_ip,
            public_ssh_enabled,
            desired_leases,
            admin_ssh_keys,
            wg_config,
            target_agent_version: node.spec.target_agent_version,
            target_agent_url,
            target_agent_sha256,
            target_k3s_version: node.spec.target_k3s_version,
        })
    }

    async fn retire_node(
        &self,
        caller: &Member,
        node_name: &str,
    ) -> Result<NodeSummary, ServiceError> {
        let mut node = self
            .store
            .get_node(node_name)
            .await?
            .ok_or_else(|| ServiceError::NotFound(format!("node '{node_name}' not found")))?;

        if !caller.spec.admin && node.spec.owner != caller.spec.username {
            return Err(ServiceError::Forbidden(
                "only the node owner or an admin can retire a node".to_string(),
            ));
        }
        if node.spec.role == NodeRole::ControlPlane && !caller.spec.admin {
            return Err(ServiceError::Forbidden(
                "only an admin can retire a control-plane node".to_string(),
            ));
        }

        node.spec.retired = true;
        node.spec.retired_at = Some(Utc::now());
        let saved = self.store.upsert_node(&node).await?;
        let retired = self.drain_and_retire_node_resources(&saved).await?;
        Ok(node_summary(&retired))
    }

    async fn drain_and_retire_node_resources(
        &self,
        node: &ManagedNode,
    ) -> Result<ManagedNode, ServiceError> {
        // Release active leases on this node.
        let leases = self.store.list_leases().await?;
        for mut lease in leases {
            if lease.spec.node_name == node.spec.node_name && !lease.spec.released {
                lease.spec.released = true;
                let _ = self.store.replace_lease(&lease).await;
            }
        }

        self.store
            .drain_and_remove_k8s_node(&node.spec.node_name)
            .await?;

        let mut updated = node.clone();
        let mut st = updated.status.clone().unwrap_or_default();
        st.ready = false;
        st.phase = NodePhase::Retired;
        updated.status = Some(st);
        Ok(self.store.update_node_status(&updated).await?)
    }

    async fn create_lease(
        &self,
        caller: &Member,
        target: &LeaseTarget,
        days: u32,
        privileged: bool,
    ) -> Result<LeaseSummary, ServiceError> {
        let effective_days = if days == 0 { DEFAULT_LEASE_DAYS } else { days };
        validate_lease_days(effective_days, self.config.max_lease_days)
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;

        if privileged && !caller.spec.admin {
            return Err(ServiceError::Forbidden(
                "only admins may request a privileged lease".to_string(),
            ));
        }

        let nodes = self.store.list_nodes().await?;
        let leases = self.store.list_leases().await?;
        let now = Utc::now();

        let candidates: Vec<&ManagedNode> = nodes
            .iter()
            .filter(|n| {
                let is_active = !n.spec.retired
                    && matches!(n.status.as_ref().map(|s| s.phase), Some(NodePhase::Active));
                if !is_active {
                    return false;
                }
                match target {
                    // Default targets exclude home/NAT nodes so dev leases land on public-IP boxes.
                    LeaseTarget::Any => !n.spec.behind_nat,
                    LeaseTarget::Region(r) => {
                        !n.spec.behind_nat && n.spec.region.as_deref() == Some(r.as_str())
                    }
                    LeaseTarget::Site(s) => n.spec.site == *s,
                    LeaseTarget::Own => n.spec.owner == caller.spec.username,
                    LeaseTarget::Node(name) => n.spec.node_name == *name,
                }
            })
            .collect();

        if candidates.is_empty() {
            return Err(ServiceError::NotFound(
                "no active eligible node matches the requested lease target".to_string(),
            ));
        }

        // Prefer public-IP nodes, then fewer active leases, caller's own nodes, workers over CPs.
        let mut lease_counts: HashMap<&str, usize> = HashMap::new();
        for l in &leases {
            if !l.spec.released && l.spec.expires_at > now {
                *lease_counts.entry(l.spec.node_name.as_str()).or_default() += 1;
            }
        }
        let chosen = candidates
            .into_iter()
            .min_by_key(|n| {
                (
                    n.spec.behind_nat,
                    lease_counts
                        .get(n.spec.node_name.as_str())
                        .copied()
                        .unwrap_or(0),
                    n.spec.owner != caller.spec.username,
                    n.spec.role == NodeRole::ControlPlane,
                    n.spec.node_name.clone(),
                )
            })
            .ok_or_else(|| ServiceError::NotFound("no matching node".to_string()))?;

        let lease_name = format!(
            "lease-{}-{}",
            caller.spec.username,
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let expires_at = now + Duration::days(i64::from(effective_days));
        let mut lease = Lease::new(
            &lease_name,
            LeaseSpec {
                member: caller.spec.username.clone(),
                uid: caller.spec.uid,
                node_name: chosen.spec.node_name.clone(),
                privileged,
                ssh_public_keys: caller.effective_ssh_keys(),
                expires_at,
                released: false,
            },
        );
        lease = self.store.create_lease(&lease).await?;
        lease.status = Some(LeaseStatus {
            phase: LeasePhase::Pending,
            activated_at: None,
            cleaned_at: None,
        });
        let lease = self.store.update_lease_status(&lease).await?;

        info!(
            lease = %lease_name,
            member = %caller.spec.username,
            node = %chosen.spec.node_name,
            privileged,
            days = effective_days,
            behind_nat = chosen.spec.behind_nat,
            "created lease"
        );
        Ok(lease_summary(&lease, Some(chosen)))
    }

    async fn renew_lease(
        &self,
        caller: &Member,
        lease_name: &str,
        days: u32,
    ) -> Result<LeaseSummary, ServiceError> {
        validate_lease_days(days, self.config.max_lease_days)
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;

        let mut lease = self
            .store
            .get_lease(lease_name)
            .await?
            .ok_or_else(|| ServiceError::NotFound(format!("lease '{lease_name}' not found")))?;

        if !caller.spec.admin && lease.spec.member != caller.spec.username {
            return Err(ServiceError::Forbidden(
                "cannot renew another member's lease".to_string(),
            ));
        }
        let now = Utc::now();
        if lease.spec.released || lease.spec.expires_at <= now {
            return Err(ServiceError::BadRequest(
                "cannot renew an expired or released lease".to_string(),
            ));
        }

        lease.spec.expires_at = now + Duration::days(i64::from(days));
        let updated = self.store.replace_lease(&lease).await?;
        let node = self.store.get_node(&updated.spec.node_name).await?;
        Ok(lease_summary(&updated, node.as_ref()))
    }

    async fn release_lease(&self, caller: &Member, lease_name: &str) -> Result<(), ServiceError> {
        let mut lease = self
            .store
            .get_lease(lease_name)
            .await?
            .ok_or_else(|| ServiceError::NotFound(format!("lease '{lease_name}' not found")))?;

        if !caller.spec.admin && lease.spec.member != caller.spec.username {
            return Err(ServiceError::Forbidden(
                "cannot release another member's lease".to_string(),
            ));
        }
        lease.spec.released = true;
        self.store.replace_lease(&lease).await?;
        Ok(())
    }

    async fn list_leases(
        &self,
        caller: &Member,
        all: bool,
    ) -> Result<Vec<LeaseSummary>, ServiceError> {
        let leases = self.store.list_leases().await?;
        let nodes = self.store.list_nodes().await?;
        let node_map: HashMap<String, ManagedNode> = nodes
            .into_iter()
            .map(|n| (n.spec.node_name.clone(), n))
            .collect();

        let mut out: Vec<LeaseSummary> = leases
            .iter()
            .filter(|l| all || l.spec.member == caller.spec.username)
            .map(|l| lease_summary(l, node_map.get(&l.spec.node_name)))
            .collect();
        out.sort_by(|a, b| a.lease_name.cmp(&b.lease_name));
        Ok(out)
    }

    async fn schedule_cluster_upgrade(
        &self,
        target_agent_version: Option<String>,
        target_k3s_version: Option<String>,
        requested_nodes: &[String],
    ) -> Result<usize, ServiceError> {
        let agent_ver = match target_agent_version {
            Some(ref v) => Some(
                validate_version_string(v).map_err(|e| ServiceError::BadRequest(e.to_string()))?,
            ),
            None => None,
        };
        let k3s_ver = match target_k3s_version {
            Some(ref v) => Some(
                validate_version_string(v).map_err(|e| ServiceError::BadRequest(e.to_string()))?,
            ),
            None => None,
        };
        if agent_ver.is_none() && k3s_ver.is_none() {
            return Err(ServiceError::BadRequest(
                "at least one of target_agent_version or target_k3s_version must be provided"
                    .to_string(),
            ));
        }

        let all_nodes = self.store.list_nodes().await?;
        let mut by_name: HashMap<String, ManagedNode> = all_nodes
            .into_iter()
            .map(|n| (n.spec.node_name.clone(), n))
            .collect();

        let is_eligible = |n: &ManagedNode| {
            !n.spec.retired
                && !matches!(
                    n.status.as_ref().map(|s| s.phase),
                    Some(NodePhase::Retired | NodePhase::Vanished)
                )
        };

        let mut target_names: Vec<String> = if requested_nodes.is_empty() {
            by_name
                .values()
                .filter(|n| is_eligible(n))
                .map(|n| n.spec.node_name.clone())
                .collect()
        } else {
            let mut seen = HashSet::new();
            let mut selected = Vec::new();
            for name in requested_nodes {
                if !seen.insert(name.clone()) {
                    continue;
                }
                let node = by_name
                    .get(name)
                    .ok_or_else(|| ServiceError::NotFound(format!("node '{name}' not found")))?;
                if !is_eligible(node) {
                    return Err(ServiceError::BadRequest(format!(
                        "node '{name}' is retired or vanished and cannot be upgraded"
                    )));
                }
                selected.push(name.clone());
            }
            selected
        };
        target_names.sort();

        for name in &target_names {
            if let Some(mut node) = by_name.remove(name) {
                if let Some(ref v) = agent_ver {
                    node.spec.target_agent_version = Some(v.clone());
                }
                if let Some(ref v) = k3s_ver {
                    node.spec.target_k3s_version = Some(v.clone());
                }
                self.store.upsert_node(&node).await?;
            }
        }

        info!(
            nodes = target_names.len(),
            target_agent = ?agent_ver,
            target_k3s = ?k3s_ver,
            "scheduled fleet upgrade"
        );
        Ok(target_names.len())
    }

    /// Runs one full reconciliation pass across members, invites, join tokens, nodes, leases,
    /// and stale device / `WireGuard` peer reaping.
    pub async fn reconcile_once(&self, now: DateTime<Utc>) -> Result<(), ServiceError> {
        // 1. Reconcile members (namespace, Pod Security baseline, RBAC, ResourceQuota).
        for member in self.store.list_members().await? {
            if member.spec.revoked {
                self.store.revoke_member_k8s_access(&member).await?;
            } else {
                self.store.sync_member_k8s_isolation(&member).await?;
            }
        }

        // 2. Reconcile expired unredeemed join tokens (automatically prunes pending WG peers).
        for mut token in self.store.list_join_tokens().await? {
            let consumed = token.status.as_ref().is_some_and(|s| s.consumed);
            if !consumed && token.spec.expires_at <= now {
                token.status = Some(JoinTokenStatus {
                    consumed: true,
                    consumed_at: Some(now),
                    consumed_by_node: Some("<expired>".to_string()),
                });
                let _ = self.store.update_join_token_status(&token).await;
            }
        }

        // 3. Reconcile leases past expiration.
        for mut lease in self.store.list_leases().await? {
            let phase = lease.status.as_ref().map_or_default(|s| s.phase);
            if lease.spec.expires_at <= now
                && !matches!(phase, LeasePhase::Expired | LeasePhase::Released)
            {
                let mut st = lease.status.clone().unwrap_or_default();
                st.phase = if lease.spec.released {
                    LeasePhase::Released
                } else {
                    LeasePhase::Expired
                };
                lease.status = Some(st);
                let _ = self.store.update_lease_status(&lease).await;
            }
        }

        // 4. Reconcile nodes (labels, retired drain, vanished grace period).
        for mut node in self.store.list_nodes().await? {
            let phase = node.status.as_ref().map_or_default(|s| s.phase);
            if node.spec.retired && phase != NodePhase::Retired {
                let _ = self.drain_and_retire_node_resources(&node).await;
                continue;
            }
            if !node.spec.retired && phase != NodePhase::Vanished {
                let _ = self.store.label_k8s_node(&node).await;
                if node.spec.role == NodeRole::Worker {
                    if let Some(last_hb) = node.status.as_ref().and_then(|s| s.last_heartbeat) {
                        if now - last_hb > self.config.vanish_grace_period {
                            warn!(node = %node.spec.node_name, "worker node exceeded vanish grace period; removing");
                            let _ = self
                                .store
                                .drain_and_remove_k8s_node(&node.spec.node_name)
                                .await;
                            let mut st = node.status.clone().unwrap_or_default();
                            st.ready = false;
                            st.phase = NodePhase::Vanished;
                            node.status = Some(st);
                            let _ = self.store.update_node_status(&node).await;
                        }
                    }
                }
            }
        }

        // 5. Auto-reap stale member devices & optional WireGuard peers unseen for > stale_device_days.
        if self.config.stale_device_days > 0 {
            self.reap_stale_devices_and_wg_peers(now).await?;
        }

        // 6. Dispatch deduplicated degraded-health webhook alert if configured.
        if self.config.alert_webhook_url.is_some() {
            if let Err(e) = self.maybe_dispatch_alert_webhook(now).await {
                warn!(error = %e, "failed evaluating degraded alert webhook");
            }
        }
        Ok(())
    }

    async fn reap_stale_devices_and_wg_peers(
        &self,
        now: DateTime<Utc>,
    ) -> Result<(), ServiceError> {
        let cutoff = now - Duration::days(i64::from(self.config.stale_device_days));
        let members = self.store.list_members().await?;

        // Track remaining active admin SSH keys so the reaper NEVER locks out the last admin.
        let mut remaining_admin_keys: usize = members
            .iter()
            .filter(|m| !m.spec.revoked && m.spec.admin)
            .map(|m| m.effective_ssh_keys().len())
            .sum();

        for mut member in members {
            if member.spec.revoked || member.spec.devices.is_empty() {
                continue;
            }
            let mut kept = Vec::with_capacity(member.spec.devices.len());
            let mut reaped_keys = Vec::new();
            for dev in member.spec.devices {
                let last = dev.last_seen.unwrap_or(dev.enrolled_at);
                let is_stale = last <= cutoff;
                if is_stale {
                    if member.spec.admin && remaining_admin_keys <= 1 {
                        warn!(
                            member = %member.spec.username,
                            device = %dev.name,
                            "skipping auto-reap of last remaining active admin device"
                        );
                        kept.push(dev);
                    } else {
                        if member.spec.admin {
                            remaining_admin_keys = remaining_admin_keys.saturating_sub(1);
                        }
                        info!(
                            member = %member.spec.username,
                            device = %dev.name,
                            last_seen = %last,
                            "auto-reaped stale SSH device"
                        );
                        reaped_keys.push(dev.ssh_public_key);
                    }
                } else {
                    kept.push(dev);
                }
            }
            if !reaped_keys.is_empty() {
                member.spec.devices = kept;
                for rk in reaped_keys {
                    if !member.spec.devices.iter().any(|d| d.ssh_public_key == rk) {
                        member.spec.ssh_public_keys.retain(|k| k != &rk);
                    }
                }
                let _ = self.store.replace_member(&member).await;
            }
        }

        for mut peer in self.store.list_wg_peers().await? {
            if peer.spec.revoked {
                continue;
            }
            let last = peer
                .status
                .as_ref()
                .and_then(|s| s.last_seen)
                .unwrap_or(peer.spec.created_at);
            if last <= cutoff {
                peer.spec.revoked = true;
                if let Ok(mut saved) = self.store.replace_wg_peer(&peer).await {
                    let mut st = saved.status.clone().unwrap_or_default();
                    st.revoked_at = Some(now);
                    saved.status = Some(st);
                    let _ = self.store.update_wg_peer_status(&saved).await;
                }
                info!(
                    member = %peer.spec.member,
                    device = %peer.spec.device_name,
                    last_seen = %last,
                    "auto-reaped stale optional WireGuard peer"
                );
            }
        }
        Ok(())
    }

    /// Evaluates cluster health across nodes, heartbeats, reboot flags, version drift,
    /// vanished nodes, `WireGuard` mesh invariants, admin device count, and expiring leases.
    pub async fn doctor(&self, now: DateTime<Utc>) -> Result<ClusterHealthReport, ServiceError> {
        let mut nodes = self.store.list_nodes().await?;
        nodes.sort_by(|a, b| a.spec.node_name.cmp(&b.spec.node_name));
        let mut leases = self.store.list_leases().await?;
        leases.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        let members = self.store.list_members().await?;

        let mut findings = Vec::new();
        let stale_threshold = Duration::minutes(5);
        let lease_expiry_warn = Duration::hours(24);

        // Verify WireGuard mesh invariants.
        if let Ok(topo) = self.build_mesh_topology(now).await {
            if let Err(err) = verify_mesh_invariants(&topo) {
                findings.push(HealthFinding {
                    severity: HealthSeverity::Critical,
                    component: "wireguard/mesh".to_string(),
                    message: err.to_string(),
                });
            }
        }

        // Check active admin SSH devices & upcoming stale-device expiry warnings.
        let active_admin_keys: usize = members
            .iter()
            .filter(|m| !m.spec.revoked && m.spec.admin)
            .map(|m| m.effective_ssh_keys().len())
            .sum();
        if active_admin_keys == 0 && !members.is_empty() {
            findings.push(HealthFinding {
                severity: HealthSeverity::Critical,
                component: "auth/admins".to_string(),
                message: "no active admin SSH keys remain on the cluster".to_string(),
            });
        }
        if self.config.stale_device_days > 14 {
            let warn_cutoff =
                now - Duration::days(i64::from(self.config.stale_device_days.saturating_sub(14)));
            for m in &members {
                if m.spec.revoked {
                    continue;
                }
                for d in &m.spec.devices {
                    let last = d.last_seen.unwrap_or(d.enrolled_at);
                    if last <= warn_cutoff {
                        findings.push(HealthFinding {
                            severity: HealthSeverity::Info,
                            component: format!("device/{}/{}", m.spec.username, d.name),
                            message: format!(
                                "device approaching {}d stale auto-revoke threshold (last seen {})",
                                self.config.stale_device_days,
                                last.to_rfc3339()
                            ),
                        });
                    }
                }
            }
        }

        for node in &nodes {
            let name = &node.spec.node_name;
            let component = format!("node/{name}");
            let st = node.status.as_ref();
            let phase = st.map_or_default(|s| s.phase);

            if phase == NodePhase::Vanished {
                findings.push(HealthFinding {
                    severity: HealthSeverity::Critical,
                    component,
                    message: "node has vanished after exceeding grace period".to_string(),
                });
                continue;
            }
            if node.spec.retired || phase == NodePhase::Retired {
                continue;
            }

            let ready = st.is_some_and(|s| s.ready);
            if !ready {
                findings.push(HealthFinding {
                    severity: HealthSeverity::Critical,
                    component: component.clone(),
                    message: format!("node is not ready (phase={phase:?})"),
                });
            }

            match st.and_then(|s| s.last_heartbeat) {
                Some(hb) if now - hb > stale_threshold => {
                    findings.push(HealthFinding {
                        severity: HealthSeverity::Critical,
                        component: component.clone(),
                        message: "agent heartbeat is stale (> 5m)".to_string(),
                    });
                }
                None => {
                    findings.push(HealthFinding {
                        severity: HealthSeverity::Critical,
                        component: component.clone(),
                        message: "node has never reported an agent heartbeat".to_string(),
                    });
                }
                Some(_) => {}
            }

            if st.is_some_and(|s| s.reboot_required) {
                findings.push(HealthFinding {
                    severity: HealthSeverity::Warning,
                    component: component.clone(),
                    message: "kernel/security reboot required (/var/run/reboot-required present)"
                        .to_string(),
                });
            }

            if let Some(ref target_agent) = node.spec.target_agent_version {
                let current = st.and_then(|s| s.agent_version.as_deref());
                if current != Some(target_agent.as_str()) {
                    findings.push(HealthFinding {
                        severity: HealthSeverity::Warning,
                        component: component.clone(),
                        message: format!(
                            "agent version drift: current={}, target={target_agent}",
                            current.unwrap_or("unknown")
                        ),
                    });
                }
            }

            if let Some(ref target_k3s) = node.spec.target_k3s_version {
                let current = st.and_then(|s| s.k3s_version.as_deref());
                if current.map(normalize_k3s_version) != Some(normalize_k3s_version(target_k3s)) {
                    findings.push(HealthFinding {
                        severity: HealthSeverity::Warning,
                        component,
                        message: format!(
                            "k3s version drift: current={}, target={target_k3s}",
                            current.unwrap_or("unknown")
                        ),
                    });
                }
            }
        }

        for lease in &leases {
            let phase = lease.status.as_ref().map_or_default(|s| s.phase);
            let is_active = !lease.spec.released
                && lease.spec.expires_at > now
                && !matches!(phase, LeasePhase::Expired | LeasePhase::Released);
            if is_active && lease.spec.expires_at - now <= lease_expiry_warn {
                let lease_name = lease.metadata.name.as_deref().unwrap_or("unknown");
                findings.push(HealthFinding {
                    severity: HealthSeverity::Info,
                    component: format!("lease/{lease_name}"),
                    message: format!(
                        "active lease for '{}' on '{}' expires within 24h",
                        lease.spec.member, lease.spec.node_name
                    ),
                });
            }
        }

        let healthy = !findings.iter().any(|f| {
            matches!(
                f.severity,
                HealthSeverity::Warning | HealthSeverity::Critical
            )
        });

        Ok(ClusterHealthReport {
            healthy,
            checked_at: now,
            findings,
        })
    }

    async fn maybe_dispatch_alert_webhook(&self, now: DateTime<Utc>) -> Result<(), ServiceError> {
        let Some(ref webhook_url) = self.config.alert_webhook_url else {
            return Ok(());
        };
        let report = self.doctor(now).await?;
        let degraded_findings: Vec<&HealthFinding> = report
            .findings
            .iter()
            .filter(|f| {
                matches!(
                    f.severity,
                    HealthSeverity::Warning | HealthSeverity::Critical
                )
            })
            .collect();

        if report.healthy || degraded_findings.is_empty() {
            let mut guard = self.last_alert_fingerprint.lock().await;
            *guard = None;
            return Ok(());
        }

        let fingerprint = serde_json::to_string(&degraded_findings)
            .map_err(|e| ServiceError::Internal(format!("serializing alert fingerprint: {e}")))?;

        {
            let guard = self.last_alert_fingerprint.lock().await;
            if guard.as_deref() == Some(fingerprint.as_str()) {
                return Ok(());
            }
        }

        let payload = serde_json::json!({
            "cluster": self.config.cluster_name,
            "status": "degraded",
            "checked_at": report.checked_at,
            "findings": degraded_findings,
        });

        match self
            .alert_http
            .post(webhook_url)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let mut guard = self.last_alert_fingerprint.lock().await;
                *guard = Some(fingerprint);
                info!(
                    webhook = %webhook_url,
                    findings = degraded_findings.len(),
                    "dispatched degraded cluster alert webhook"
                );
            }
            Ok(resp) => {
                warn!(
                    webhook = %webhook_url,
                    status = %resp.status(),
                    "alert webhook returned non-success status"
                );
            }
            Err(e) => {
                warn!(
                    webhook = %webhook_url,
                    error = %e,
                    "failed sending degraded cluster alert webhook"
                );
            }
        }
        Ok(())
    }
}

fn require_admin(caller: &Member) -> Result<(), ServiceError> {
    if caller.spec.admin {
        Ok(())
    } else {
        Err(ServiceError::Forbidden(
            "this operation requires admin privileges".to_string(),
        ))
    }
}

fn sanitize_node_name(raw: &str) -> String {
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
    let truncated: String = trimmed.chars().take(63).collect();
    let final_name = truncated.trim_end_matches('-');
    if final_name.is_empty() {
        format!("node-{}", &Uuid::new_v4().simple().to_string()[..8])
    } else {
        final_name.to_string()
    }
}

fn sanitize_device_name(raw: &str) -> String {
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
    let truncated: String = trimmed.chars().take(63).collect();
    let final_name = truncated.trim_end_matches('-');
    if final_name.is_empty() {
        format!("dev-{}", &Uuid::new_v4().simple().to_string()[..6])
    } else {
        final_name.to_string()
    }
}

fn wg_peer_crd_name(member: &str, device_name: &str) -> String {
    let raw = format!("{member}-{device_name}");
    sanitize_device_name(&raw)
}

fn ssh_key_short_fingerprint(key: &str) -> String {
    format!("sha256:{}", &sha256_hex(key)[..16])
}

fn member_summary(m: &Member) -> MemberSummary {
    MemberSummary {
        username: m.spec.username.clone(),
        uid: m.spec.uid,
        admin: m.spec.admin,
        namespace: m.namespace_name(),
        key_count: m.effective_ssh_keys().len(),
        tailnet_email: m.spec.tailnet_email.clone(),
        revoked: m.spec.revoked,
    }
}

fn invite_summary(inv: &MemberInvite) -> InviteSummary {
    let st = inv.status.as_ref();
    InviteSummary {
        invite_id: inv.spec.invite_id.clone(),
        member: inv.spec.member.clone(),
        admin: inv.spec.admin,
        issued_by: inv.spec.issued_by.clone(),
        expires_at: inv.spec.expires_at,
        consumed: st.is_some_and(|s| s.consumed),
        revoked: inv.spec.revoked,
        enrolled_device: st.and_then(|s| s.enrolled_device.clone()),
    }
}

fn wg_peer_summary(p: &WgPeer) -> WgPeerSummary {
    WgPeerSummary {
        member: p.spec.member.clone(),
        device_name: p.spec.device_name.clone(),
        wg_ip: p.spec.wg_ip.clone(),
        wg_public_key: p.spec.wg_public_key.clone(),
        created_at: p.spec.created_at,
        direct: p.spec.direct,
        last_seen: p.status.as_ref().and_then(|s| s.last_seen),
        revoked: p.spec.revoked,
    }
}

fn normalize_k3s_version(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("k3s version ") {
        rest.split_whitespace().next().unwrap_or(trimmed)
    } else {
        trimmed.split_whitespace().next().unwrap_or(trimmed)
    }
}

fn node_summary(n: &ManagedNode) -> NodeSummary {
    let st = n.status.as_ref();
    NodeSummary {
        node_name: n.spec.node_name.clone(),
        owner: n.spec.owner.clone(),
        site: n.spec.site.clone(),
        region: n.spec.region.clone(),
        role: n.spec.role,
        tailnet_ip: n.spec.tailnet_ip.clone(),
        public_ip: n.spec.public_ip.clone(),
        behind_nat: n.spec.behind_nat,
        ssh_host_pubkey: n.spec.ssh_host_pubkey.clone(),
        phase: st.map_or_default(|s| s.phase),
        ready: st.is_some_and(|s| s.ready),
        agent_version: st.and_then(|s| s.agent_version.clone()),
        last_heartbeat: st.and_then(|s| s.last_heartbeat),
        reboot_required: st.is_some_and(|s| s.reboot_required),
    }
}

fn lease_summary(l: &Lease, node: Option<&ManagedNode>) -> LeaseSummary {
    LeaseSummary {
        lease_name: l.metadata.name.clone().unwrap_or_default(),
        member: l.spec.member.clone(),
        uid: l.spec.uid,
        node_name: l.spec.node_name.clone(),
        tailnet_ip: node.map(|n| n.spec.tailnet_ip.clone()),
        public_ip: node.and_then(|n| n.spec.public_ip.clone()),
        behind_nat: node.is_some_and(|n| n.spec.behind_nat),
        ssh_host_pubkey: node.and_then(|n| n.spec.ssh_host_pubkey.clone()),
        privileged: l.spec.privileged,
        phase: l.status.as_ref().map_or_default(|s| s.phase),
        expires_at: l.spec.expires_at,
    }
}
