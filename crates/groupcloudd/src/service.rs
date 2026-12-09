use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use groupcloud_tailnet::{PolicyInput, TailnetPolicy, TailnetProvider};
use groupcloud_types::{
    constant_time_eq_hex, generate_secret_token, sha256_bytes_hex, sha256_hex, validate_lease_days,
    validate_member_name, validate_node_name, validate_site_name, validate_ssh_public_key,
    validate_version_string, AgentLeaseSpec, AgentSyncRequest, AgentSyncResponse,
    ClusterHealthReport, ClusterStatus, EnrollRequest, EnrollResponse, GatewayError,
    GatewayRequest, GatewayResponse, HealthFinding, HealthSeverity, JoinToken, JoinTokenSpec,
    JoinTokenStatus, Lease, LeasePhase, LeaseSpec, LeaseStatus, LeaseSummary, LeaseTarget,
    ManagedNode, ManagedNodeSpec, ManagedNodeStatus, Member, MemberSpec, MemberStatus,
    MemberSummary, NodeJoinSnippet, NodePhase, NodeRole, NodeSummary, ResourceQuotaSpec,
    MAX_LEASE_DAYS, MAX_UID, MIN_UID,
};
use thiserror::Error;
use tokio::sync::{watch, Mutex, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

use crate::join_script::{render_join_script, JoinScriptParams};
use crate::store::{StateStore, StoreError};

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
    pub max_lease_days: u32,
    pub default_join_token_ttl_hours: u32,
    pub vanish_grace_period: Duration,
    pub unmanaged_tailnet: bool,
    pub tailnet_tag_owners: Vec<String>,
    pub alert_webhook_url: Option<String>,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            cluster_name: "groupcloud".to_string(),
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            enroll_base_url: "http://127.0.0.1:8443".to_string(),
            k3s_server_url: "https://127.0.0.1:6443".to_string(),
            k3s_join_token: String::new(),
            k3s_install_url: "https://get.k3s.io".to_string(),
            agent_binaries_dir: PathBuf::from("/var/lib/groupcloudd/binaries"),
            max_lease_days: MAX_LEASE_DAYS,
            default_join_token_ttl_hours: 24,
            vanish_grace_period: Duration::hours(24),
            unmanaged_tailnet: false,
            tailnet_tag_owners: vec![],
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
    #[error("tailnet error: {0}")]
    Tailnet(#[from] groupcloud_tailnet::TailnetError),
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
            Self::Store(_) | Self::Tailnet(_) | Self::Internal(_) => "internal",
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

/// Core control-plane service implementing gateway RPCs, node enrollment, agent sync, and reconcilers.
#[derive(Clone)]
pub struct GroupcloudService {
    store: Arc<dyn StateStore>,
    tailnet: Arc<dyn TailnetProvider>,
    config: Arc<ServiceConfig>,
    sessions: SessionRegistry,
    /// Serializes single-use join token redemption to eliminate TOCTOU races.
    enroll_lock: Arc<Mutex<()>>,
    /// HTTP client used for optional degraded-cluster alert webhook dispatch.
    alert_http: reqwest::Client,
    /// Tracks the last alerted degraded finding fingerprint so webhooks fire only on transitions/changes.
    last_alert_fingerprint: Arc<Mutex<Option<String>>>,
}

impl GroupcloudService {
    pub fn new(
        store: Arc<dyn StateStore>,
        tailnet: Arc<dyn TailnetProvider>,
        config: ServiceConfig,
    ) -> Self {
        let alert_http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self {
            store,
            tailnet,
            config: Arc::new(config),
            sessions: SessionRegistry::new(),
            enroll_lock: Arc::new(Mutex::new(())),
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
        let member = self
            .create_member_internal(username, ssh_public_keys, true, tailnet_email, None)
            .await?;
        Ok(member)
    }

    /// Ensures the local control-plane node is registered as a `ManagedNode` so it can hold
    /// leases and report heartbeats.
    pub async fn ensure_control_plane_node(
        &self,
        node_name: &str,
        owner: &str,
        site: &str,
        region: Option<String>,
        tailnet_ip: &str,
        agent_token: &str,
    ) -> Result<ManagedNode, ServiceError> {
        let node = ManagedNode::new(
            node_name,
            ManagedNodeSpec {
                node_name: node_name.to_string(),
                owner: owner.to_string(),
                site: site.to_string(),
                region,
                role: NodeRole::ControlPlane,
                arch: Some(std::env::consts::ARCH.to_string()),
                tailnet_ip: tailnet_ip.to_string(),
                wg_public_key: String::new(),
                public_ip: None,
                wg_endpoint: None,
                ssh_host_pubkey: None,
                behind_nat: false,
                tailnet_device_id: None,
                agent_token_hash: sha256_hex(agent_token),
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

    /// Renders OpenSSH `AuthorizedKeysCommand` lines for the restricted `groupcloud` gateway user.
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
            for key in &member.spec.ssh_public_keys {
                if let Ok(normalized) = validate_ssh_public_key(key) {
                    lines.push(format!(
                        "command=\"{bridge_bin} ssh-bridge --socket {socket_path} --member {}\",restrict {normalized}",
                        member.spec.username
                    ));
                }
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
        match self.handle_gateway_rpc_inner(caller_name, req).await {
            Ok(resp) => resp,
            Err(err) => GatewayResponse::Error(err.to_gateway_error()),
        }
    }

    async fn handle_gateway_rpc_inner(
        &self,
        caller_name: &str,
        req: GatewayRequest,
    ) -> Result<GatewayResponse, ServiceError> {
        let caller = self.get_active_member(caller_name).await?.ok_or_else(|| {
            ServiceError::Unauthorized(format!("unknown or revoked member '{caller_name}'"))
        })?;

        match req {
            GatewayRequest::Status => self.rpc_status(&caller).await,
            GatewayRequest::Doctor => {
                let report = self.doctor(Utc::now()).await?;
                Ok(GatewayResponse::Doctor(report))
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
                let _ = self.reconcile_tailnet_policy().await;
                Ok(GatewayResponse::Member(member_summary(&member)))
            }
            GatewayRequest::MemberRemove { username } => {
                require_admin(&caller)?;
                self.revoke_member(&username).await?;
                Ok(GatewayResponse::Ok {
                    message: format!(
                        "member '{username}' revoked; access, leases, and workloads terminated"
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
            GatewayRequest::NodeJoin {
                role: _,
                site,
                region,
                node_name_hint,
                ttl_hours,
            } => {
                let snippet = self
                    .mint_join_snippet(&caller, &site, region, node_name_hint, ttl_hours)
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
            _ => Err(ServiceError::BadRequest(
                "operation not yet enabled in this phase".to_string(),
            )),
        }
    }

    async fn rpc_status(&self, caller: &Member) -> Result<GatewayResponse, ServiceError> {
        let members = self.store.list_members().await?;
        let nodes = self.store.list_nodes().await?;
        let leases = self.store.list_leases().await?;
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
            gateways: vec![],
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
                devices: vec![],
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

    async fn revoke_member(&self, username: &str) -> Result<(), ServiceError> {
        let mut member = self
            .store
            .get_member(username)
            .await?
            .ok_or_else(|| ServiceError::NotFound(format!("member '{username}' not found")))?;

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

        // 2. Release all active leases for this member immediately.
        let leases = self.store.list_leases().await?;
        for mut lease in leases {
            if lease.spec.member == username && !lease.spec.released {
                lease.spec.released = true;
                let _ = self.store.replace_lease(&lease).await;
            }
        }

        // 3. Revoke K8s RBAC and terminate running workloads immediately.
        self.store.revoke_member_k8s_access(&updated).await?;

        // 4. Retire member's contributed worker nodes.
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

        // 5. Reconcile tailnet policy so member is removed from group:members.
        let _ = self.reconcile_tailnet_policy().await;
        info!(member = %username, "revoked member");
        Ok(())
    }

    async fn mint_join_snippet(
        &self,
        caller: &Member,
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
        }

        let hours = ttl_hours
            .unwrap_or(self.config.default_join_token_ttl_hours)
            .clamp(1, 168);
        let ttl_secs = u64::from(hours) * 3600;
        let expires_at = Utc::now() + Duration::hours(i64::from(hours));

        let raw_token = generate_secret_token();
        let token_hash = sha256_hex(&raw_token);
        let token_name = format!("join-{}", Uuid::new_v4().simple());

        let minted_ts = self
            .tailnet
            .mint_node_auth_key(
                NodeRole::Worker,
                ttl_secs,
                &format!(
                    "groupcloud join owner={} site={}",
                    caller.spec.username, site
                ),
            )
            .await?;

        let crd = JoinToken::new(
            &token_name,
            JoinTokenSpec {
                token_hash,
                owner: caller.spec.username.clone(),
                role: NodeRole::Worker,
                site: site.to_string(),
                region,
                node_name_hint: node_name_hint.clone(),
                wg_ip: String::new(),
                wg_public_key: String::new(),
                expires_at,
                tailnet_key_id: Some(minted_ts.id),
            },
        );
        self.store.create_join_token(&crd).await?;

        let cloud_init_script = render_join_script(&JoinScriptParams {
            owner: &caller.spec.username,
            site,
            tailnet_auth_key: &minted_ts.key,
            tailnet_login_server: minted_ts
                .login_server
                .as_deref()
                .or_else(|| self.tailnet.login_server()),
            join_token: &raw_token,
            enroll_url: &self.config.enroll_base_url,
            node_name_hint: node_name_hint.as_deref(),
            k3s_install_url: &self.config.k3s_install_url,
        })
        .map_err(|e| ServiceError::Internal(e.to_string()))?;

        info!(token = %token_name, owner = %caller.spec.username, site = %site, "minted node join snippet");
        Ok(NodeJoinSnippet {
            token_name,
            owner: caller.spec.username.clone(),
            role: NodeRole::Worker,
            site: site.to_string(),
            wg_ip: String::new(),
            expires_at,
            cloud_init_script,
        })
    }

    /// Atomically redeems a single-use `JoinToken` over the tailnet during node bootstrap.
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
                role: NodeRole::Worker,
                arch: Some(arch.to_string()),
                tailnet_ip: req.tailnet_ip,
                wg_public_key: req.wg_public_key.unwrap_or_default(),
                public_ip: req.public_ip,
                wg_endpoint: req.wg_endpoint,
                ssh_host_pubkey: req.ssh_host_pubkey,
                behind_nat: req.behind_nat,
                tailnet_device_id: req.tailnet_device_id,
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
        info!(node = %raw_node_name, owner = %token.spec.owner, site = %token.spec.site, "enrolled worker node");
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
            daemon_binary_url: None,
            daemon_binary_sha256: None,
        })
    }

    /// Reads the path and SHA-256 hex digest of the pinned `groupcloud-agent` binary for `arch`.
    pub fn read_agent_binary_info(&self, arch: &str) -> Result<(PathBuf, String), ServiceError> {
        let filename = match arch {
            "x86_64" | "amd64" => "groupcloud-agent-x86_64",
            "aarch64" | "arm64" => "groupcloud-agent-aarch64",
            other => {
                return Err(ServiceError::BadRequest(format!(
                    "unsupported arch '{other}'"
                )));
            }
        };
        let path = self.config.agent_binaries_dir.join(filename);
        let bytes = std::fs::read(&path).map_err(|e| {
            ServiceError::Internal(format!("missing agent binary at {}: {e}", path.display()))
        })?;
        Ok((path, sha256_bytes_hex(&bytes)))
    }

    /// Authenticates a per-node agent and returns its desired lease & upgrade state.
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
            .flat_map(|m| m.spec.ssh_public_keys.iter().cloned())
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
                    |m| m.spec.ssh_public_keys.clone(),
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

        Ok(AgentSyncResponse {
            server_time: now,
            role: node.spec.role,
            tailnet_ip: node.spec.tailnet_ip,
            public_ssh_enabled: node.spec.role == NodeRole::ControlPlane || !node.spec.behind_nat,
            desired_leases,
            admin_ssh_keys,
            wg_config: None,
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

        if let Some(ref dev_id) = node.spec.tailnet_device_id {
            if let Err(e) = self.tailnet.remove_device(dev_id).await {
                warn!(node = %node.spec.node_name, error = %e, "failed to remove tailnet device during retire");
            }
        }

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
        validate_lease_days(days, self.config.max_lease_days)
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
                    LeaseTarget::Any => true,
                    LeaseTarget::Region(r) => n.spec.region.as_deref() == Some(r.as_str()),
                    LeaseTarget::Site(s) => n.spec.site == *s,
                    LeaseTarget::Own => n.spec.owner == caller.spec.username,
                    LeaseTarget::Node(name) => n.spec.node_name == *name,
                }
            })
            .collect();

        if candidates.is_empty() {
            return Err(ServiceError::NotFound(
                "no active node matches the requested lease target".to_string(),
            ));
        }

        // Prefer nodes with fewer active leases; break ties by preferring the caller's own nodes,
        // then workers over control-plane nodes, then lexicographic node name.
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
        let expires_at = now + Duration::days(i64::from(days));
        let mut lease = Lease::new(
            &lease_name,
            LeaseSpec {
                member: caller.spec.username.clone(),
                uid: caller.spec.uid,
                node_name: chosen.spec.node_name.clone(),
                privileged,
                ssh_public_keys: caller.spec.ssh_public_keys.clone(),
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

        info!(lease = %lease_name, member = %caller.spec.username, node = %chosen.spec.node_name, privileged, days, "created lease");
        Ok(lease_summary(&lease, Some(chosen.spec.tailnet_ip.clone())))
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
        let ip = self
            .store
            .get_node(&updated.spec.node_name)
            .await?
            .map(|n| n.spec.tailnet_ip);
        Ok(lease_summary(&updated, ip))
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
        let node_ips: HashMap<String, String> = nodes
            .into_iter()
            .map(|n| (n.spec.node_name, n.spec.tailnet_ip))
            .collect();

        let mut out: Vec<LeaseSummary> = leases
            .iter()
            .filter(|l| all || l.spec.member == caller.spec.username)
            .map(|l| lease_summary(l, node_ips.get(&l.spec.node_name).cloned()))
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

    /// Runs one full reconciliation pass across members, join tokens, nodes, leases, and tailnet ACLs.
    pub async fn reconcile_once(&self, now: DateTime<Utc>) -> Result<(), ServiceError> {
        // 1. Reconcile members (namespace, Pod Security baseline, RBAC, ResourceQuota).
        for member in self.store.list_members().await? {
            if member.spec.revoked {
                self.store.revoke_member_k8s_access(&member).await?;
            } else {
                self.store.sync_member_k8s_isolation(&member).await?;
            }
        }

        // 2. Reconcile expired unredeemed join tokens (revoke unused tailnet auth keys).
        for mut token in self.store.list_join_tokens().await? {
            let consumed = token.status.as_ref().is_some_and(|s| s.consumed);
            if !consumed && token.spec.expires_at <= now {
                if let Some(ref key_id) = token.spec.tailnet_key_id {
                    let _ = self.tailnet.revoke_auth_key(key_id).await;
                }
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
                            if let Some(ref dev_id) = node.spec.tailnet_device_id {
                                let _ = self.tailnet.remove_device(dev_id).await;
                            }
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

        // 5. Reconcile tailnet ACL policy.
        self.reconcile_tailnet_policy().await?;

        // 6. Dispatch deduplicated degraded-health webhook alert if configured.
        if self.config.alert_webhook_url.is_some() {
            if let Err(e) = self.maybe_dispatch_alert_webhook(now).await {
                warn!(error = %e, "failed evaluating degraded alert webhook");
            }
        }
        Ok(())
    }

    /// Evaluates cluster health across nodes, heartbeats, reboot flags, version drift,
    /// vanished nodes, and soon-expiring leases.
    pub async fn doctor(&self, now: DateTime<Utc>) -> Result<ClusterHealthReport, ServiceError> {
        let mut nodes = self.store.list_nodes().await?;
        nodes.sort_by(|a, b| a.spec.node_name.cmp(&b.spec.node_name));
        let mut leases = self.store.list_leases().await?;
        leases.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));

        let mut findings = Vec::new();
        let stale_threshold = Duration::minutes(5);
        let lease_expiry_warn = Duration::hours(24);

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

    pub async fn reconcile_tailnet_policy(&self) -> Result<(), ServiceError> {
        if self.config.unmanaged_tailnet {
            return Ok(());
        }
        let members = self.store.list_members().await?;
        let mut member_identities = Vec::new();
        let mut admin_identities = Vec::new();
        for m in members {
            if m.spec.revoked {
                continue;
            }
            if let Some(email) = m.spec.tailnet_email {
                if m.spec.admin {
                    admin_identities.push(email.clone());
                }
                member_identities.push(email);
            }
        }
        let policy = TailnetPolicy::build(&PolicyInput {
            member_identities,
            admin_identities,
            tag_owners: self.config.tailnet_tag_owners.clone(),
        })?;
        self.tailnet.apply_acl_policy(&policy).await?;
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

fn member_summary(m: &Member) -> MemberSummary {
    MemberSummary {
        username: m.spec.username.clone(),
        uid: m.spec.uid,
        admin: m.spec.admin,
        namespace: m.namespace_name(),
        key_count: m.spec.ssh_public_keys.len(),
        tailnet_email: m.spec.tailnet_email.clone(),
        revoked: m.spec.revoked,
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

fn lease_summary(l: &Lease, tailnet_ip: Option<String>) -> LeaseSummary {
    LeaseSummary {
        lease_name: l.metadata.name.clone().unwrap_or_default(),
        member: l.spec.member.clone(),
        uid: l.spec.uid,
        node_name: l.spec.node_name.clone(),
        tailnet_ip,
        public_ip: None,
        behind_nat: false,
        ssh_host_pubkey: None,
        privileged: l.spec.privileged,
        phase: l.status.as_ref().map_or_default(|s| s.phase),
        expires_at: l.spec.expires_at,
    }
}
