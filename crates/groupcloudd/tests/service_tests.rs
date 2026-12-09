use std::sync::Arc;

use base64::Engine;
use chrono::{Duration, Utc};
use groupcloud_types::{
    decode_invite, generate_wg_keypair, AgentSyncRequest, EnrollRequest, GatewayRequest,
    GatewayResponse, HealthSeverity, LeaseTarget, MemberEnrollRequest, NodePhase, NodeRole,
    MIN_UID,
};
use groupcloudd::service::{ControlPlaneBootstrap, GroupcloudService, ServiceConfig};
use groupcloudd::store::{MemoryStateStore, StateStore};

fn make_ed25519_key(seed: u8) -> String {
    let mut wire = Vec::new();
    let alg = b"ssh-ed25519";
    wire.extend_from_slice(&u32::try_from(alg.len()).expect("len").to_be_bytes());
    wire.extend_from_slice(alg);
    let key = [seed; 32];
    wire.extend_from_slice(&u32::try_from(key.len()).expect("len").to_be_bytes());
    wire.extend_from_slice(&key);
    format!(
        "ssh-ed25519 {} user-{seed}@laptop",
        base64::engine::general_purpose::STANDARD.encode(wire)
    )
}

fn setup_service() -> (GroupcloudService, Arc<MemoryStateStore>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin_path = tmp.path().join("groupcloud-agent-x86_64");
    std::fs::write(&bin_path, b"fake-agent-binary-bytes").expect("write agent bin");
    let daemon_path = tmp.path().join("groupcloudd-x86_64");
    std::fs::write(&daemon_path, b"fake-daemon-binary-bytes").expect("write daemon bin");

    let store = Arc::new(MemoryStateStore::new());
    let cfg = ServiceConfig {
        cluster_name: "test-cluster".to_string(),
        enroll_base_url: "http://10.200.0.1:8443".to_string(),
        k3s_server_url: "https://10.200.0.1:6443".to_string(),
        k3s_join_token: "k3s-secret-token".to_string(),
        agent_binaries_dir: tmp.path().to_path_buf(),
        vanish_grace_period: Duration::minutes(10),
        ..ServiceConfig::default()
    };
    let svc = GroupcloudService::new(store.clone(), cfg);
    (svc, store, tmp)
}

async fn bootstrap_cp1(svc: &GroupcloudService) {
    svc.ensure_control_plane_node(ControlPlaneBootstrap {
        node_name: "cp-1".to_string(),
        owner: "alice".to_string(),
        site: "dc-1".to_string(),
        region: Some("us-east".to_string()),
        wg_ip: "10.200.0.1".to_string(),
        wg_public_key: generate_wg_keypair().public_key,
        public_ip: Some("203.0.113.1".to_string()),
        wg_endpoint: Some("203.0.113.1:51820".to_string()),
        ssh_host_pubkey: Some(make_ed25519_key(99)),
        agent_token: "cp-1-token".to_string(),
    })
    .await
    .expect("bootstrap cp-1");
}

fn extract_join_token(script: &str) -> String {
    for line in script.lines() {
        if let Some(rest) = line.strip_prefix("JOIN_TOKEN='") {
            return rest.trim_end_matches('\'').to_string();
        }
    }
    panic!("JOIN_TOKEN not found in rendered script");
}

#[tokio::test]
async fn member_lifecycle_authorization_and_instant_revocation() {
    let (svc, store, _tmp) = setup_service();

    let admin = svc
        .ensure_bootstrap_admin(
            "alice",
            vec![make_ed25519_key(1)],
            Some("alice@example.com".to_string()),
        )
        .await
        .expect("bootstrap admin");
    assert_eq!(admin.spec.uid, MIN_UID);
    assert!(admin.spec.admin);

    // Admin adds non-admin member bob.
    let resp = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberAdd {
                username: "bob".to_string(),
                ssh_public_keys: vec![make_ed25519_key(2)],
                admin: false,
                tailnet_email: Some("bob@example.com".to_string()),
                quota: None,
            },
        )
        .await;
    let GatewayResponse::Member(bob) = resp else {
        panic!("expected Member response, got {resp:?}");
    };
    assert_eq!(bob.uid, MIN_UID + 1);
    assert!(!bob.admin);
    assert_eq!(bob.namespace, "gc-bob");

    // Verify non-admin namespace enforces Pod Security baseline (true in mock map).
    let synced = store.snapshot_synced_namespaces().await;
    assert_eq!(synced.get("gc-bob"), Some(&true));
    assert_eq!(synced.get("gc-alice"), Some(&false));

    // Non-admin bob cannot add another member.
    let denied = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::MemberAdd {
                username: "mallory".to_string(),
                ssh_public_keys: vec![make_ed25519_key(3)],
                admin: false,
                tailnet_email: None,
                quota: None,
            },
        )
        .await;
    assert!(matches!(denied, GatewayResponse::Error(e) if e.code == "forbidden"));

    // AuthorizedKeysCommand includes both alice and bob with restrict + ForceCommand.
    let auth_keys = svc
        .render_gateway_authorized_keys(
            "/usr/local/bin/groupcloudd",
            "/run/groupcloudd/gateway.sock",
        )
        .await
        .expect("render keys");
    assert!(auth_keys.contains("--member alice --device default\",restrict ssh-ed25519"));
    assert!(auth_keys.contains("--member bob --device default\",restrict ssh-ed25519"));

    // Register a live session for bob, then revoke bob.
    let mut bob_session = svc.sessions().subscribe("bob").await;
    let revoked_resp = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberRemove {
                username: "bob".to_string(),
            },
        )
        .await;
    assert!(matches!(revoked_resp, GatewayResponse::Ok { .. }));

    // Live session must be signaled immediately.
    bob_session.changed().await.expect("revocation signal");
    assert!(*bob_session.borrow());

    // Bob is immediately gone from AuthorizedKeysCommand, K8s access, tailnet ACL, and RPC.
    let auth_keys_after = svc
        .render_gateway_authorized_keys(
            "/usr/local/bin/groupcloudd",
            "/run/groupcloudd/gateway.sock",
        )
        .await
        .expect("render keys");
    assert!(!auth_keys_after.contains("--member bob"));
    assert!(store
        .snapshot_revoked_members()
        .await
        .contains(&"bob".to_string()));
    assert!(matches!(
        svc.handle_gateway_rpc("bob", GatewayRequest::Status).await,
        GatewayResponse::Error(e) if e.code == "unauthorized"
    ));
}

#[tokio::test]
async fn join_enroll_single_use_and_lease_lifecycle() {
    let (svc, store, _tmp) = setup_service();

    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");
    let _ = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberAdd {
                username: "bob".to_string(),
                ssh_public_keys: vec![make_ed25519_key(2)],
                admin: false,
                tailnet_email: None,
                quota: None,
            },
        )
        .await;

    // Bob requests a join snippet for his home worker.
    let GatewayResponse::JoinSnippet(snippet) = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::NodeJoin {
                role: NodeRole::Worker,
                site: "home".to_string(),
                region: Some("us-east".to_string()),
                node_name_hint: Some("bob-gpu-01".to_string()),
                ttl_hours: Some(2),
            },
        )
        .await
    else {
        panic!("expected JoinSnippet");
    };
    assert!(snippet.cloud_init_script.len() < 16_384);
    assert!(snippet.cloud_init_script.contains("WG_IP='10.200.1.1'"));
    assert_eq!(snippet.wg_ip, "10.200.1.1");

    let raw_token = extract_join_token(&snippet.cloud_init_script);
    let enrolled = svc
        .handle_enroll(EnrollRequest {
            join_token: raw_token.clone(),
            hostname: "ignored-host".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: "100.64.0.10".to_string(),
            tailnet_device_id: Some("dev-10".to_string()),
            ..EnrollRequest::default()
        })
        .await
        .expect("enroll");
    assert_eq!(enrolled.node_name, "bob-gpu-01");
    assert_eq!(enrolled.owner, "bob");
    assert_eq!(enrolled.site, "home");
    assert_eq!(enrolled.k3s_token, "k3s-secret-token");

    // Replay of the same JoinToken MUST fail.
    let replay = svc
        .handle_enroll(EnrollRequest {
            join_token: raw_token,
            hostname: "evil".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: "100.64.0.99".to_string(),
            ..EnrollRequest::default()
        })
        .await;
    assert!(replay.is_err());

    // Node labels recorded in K8s store.
    assert_eq!(
        store.snapshot_labeled_nodes().await.get("bob-gpu-01"),
        Some(&("bob".to_string(), "home".to_string()))
    );

    // Wrong agent bearer token is rejected.
    let bad_sync = svc
        .handle_agent_sync(
            "wrong-token",
            AgentSyncRequest {
                node_name: "bob-gpu-01".to_string(),
                agent_version: "0.1.0".to_string(),
                ..AgentSyncRequest::default()
            },
        )
        .await;
    assert!(bad_sync.is_err());

    // Legitimate agent sync activates the node and receives admin keys.
    let sync = svc
        .handle_agent_sync(
            &enrolled.agent_token,
            AgentSyncRequest {
                node_name: "bob-gpu-01".to_string(),
                agent_version: "0.1.0".to_string(),
                k3s_version: Some("v1.31.4+k3s1".to_string()),
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("sync");
    assert_eq!(sync.desired_leases.len(), 0);
    assert_eq!(sync.admin_ssh_keys.len(), 1);

    // Non-admin bob cannot request a privileged lease.
    let priv_denied = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::LeaseCreate {
                target: LeaseTarget::Own,
                days: 3,
                privileged: true,
            },
        )
        .await;
    assert!(matches!(priv_denied, GatewayResponse::Error(e) if e.code == "forbidden"));

    // Regular dev lease on bob's own node succeeds.
    let GatewayResponse::Lease(lease) = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::LeaseCreate {
                target: LeaseTarget::Own,
                days: 3,
                privileged: false,
            },
        )
        .await
    else {
        panic!("expected Lease");
    };
    assert_eq!(lease.node_name, "bob-gpu-01");
    assert_eq!(lease.tailnet_ip.as_deref(), Some("10.200.1.1"));
    assert!(lease.behind_nat);
    assert!(!lease.privileged);

    // Admin alice can check out a privileged lease on bob's worker.
    let GatewayResponse::Lease(admin_lease) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::LeaseCreate {
                target: LeaseTarget::Node("bob-gpu-01".to_string()),
                days: 1,
                privileged: true,
            },
        )
        .await
    else {
        panic!("expected admin Lease");
    };
    assert!(admin_lease.privileged);

    // Next agent sync delivers both active leases.
    let sync2 = svc
        .handle_agent_sync(
            &enrolled.agent_token,
            AgentSyncRequest {
                node_name: "bob-gpu-01".to_string(),
                agent_version: "0.1.0".to_string(),
                active_leases: vec![lease.lease_name.clone()],
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("sync2");
    assert_eq!(sync2.desired_leases.len(), 2);

    // Releasing bob's lease removes it from desired_leases immediately.
    let rel = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::LeaseRelease {
                lease_name: lease.lease_name.clone(),
            },
        )
        .await;
    assert!(matches!(rel, GatewayResponse::Ok { .. }));

    let sync3 = svc
        .handle_agent_sync(
            &enrolled.agent_token,
            AgentSyncRequest {
                node_name: "bob-gpu-01".to_string(),
                agent_version: "0.1.0".to_string(),
                active_leases: vec![admin_lease.lease_name.clone()],
                cleaned_leases: vec![lease.lease_name],
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("sync3");
    assert_eq!(sync3.desired_leases.len(), 1);
    assert_eq!(sync3.desired_leases[0].username, "alice");
}

#[tokio::test]
async fn reconciler_handles_vanished_node_and_expired_join_token() {
    let (svc, store, _tmp) = setup_service();
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");

    // Mint two join tokens: redeem one, leave the other unredeemed to expire.
    let GatewayResponse::JoinSnippet(s1) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::NodeJoin {
                role: NodeRole::Worker,
                site: "hetzner-fsn1".to_string(),
                region: Some("eu".to_string()),
                node_name_hint: Some("worker-eu-1".to_string()),
                ttl_hours: Some(1),
            },
        )
        .await
    else {
        panic!("expected snippet");
    };
    let _ = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::NodeJoin {
                role: NodeRole::Worker,
                site: "hetzner-fsn1".to_string(),
                region: None,
                node_name_hint: Some("never-joined".to_string()),
                ttl_hours: Some(1),
            },
        )
        .await;

    let enrolled = svc
        .handle_enroll(EnrollRequest {
            join_token: extract_join_token(&s1.cloud_init_script),
            hostname: "worker-eu-1".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: "100.64.0.20".to_string(),
            tailnet_device_id: Some("dev-eu-1".to_string()),
            ..EnrollRequest::default()
        })
        .await
        .expect("enroll");
    let _ = svc
        .handle_agent_sync(
            &enrolled.agent_token,
            AgentSyncRequest {
                node_name: "worker-eu-1".to_string(),
                agent_version: "0.1.0".to_string(),
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("sync");

    // Fast-forward 2 hours -> exceeds 10m vanish grace period AND 1h token TTL.
    svc.reconcile_once(Utc::now() + Duration::hours(2))
        .await
        .expect("reconcile");

    let GatewayResponse::Nodes(nodes) = svc
        .handle_gateway_rpc("alice", GatewayRequest::NodeList)
        .await
    else {
        panic!("expected Nodes");
    };
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].phase, NodePhase::Vanished);
    assert!(store
        .snapshot_drained_nodes()
        .await
        .contains(&"worker-eu-1".to_string()));
    // The unredeemed join token must be marked consumed (<expired>) so its pending WG peer is pruned.
    let tokens = store.list_join_tokens().await.expect("tokens");
    assert!(tokens.iter().any(|t| t
        .status
        .as_ref()
        .and_then(|s| s.consumed_by_node.as_deref())
        == Some("<expired>")));
}

#[tokio::test]
async fn doctor_detects_all_health_findings_and_reports_reboot_required() {
    let (svc, store, _tmp) = setup_service();
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");

    // Enroll two workers: worker-1 (healthy initially) and worker-2 (vanished later).
    let enroll_worker = |name: &str, ip: &str| {
        let svc = svc.clone();
        let name = name.to_string();
        let ip = ip.to_string();
        async move {
            let GatewayResponse::JoinSnippet(s) = svc
                .handle_gateway_rpc(
                    "alice",
                    GatewayRequest::NodeJoin {
                        role: NodeRole::Worker,
                        site: "hetzner-fsn1".to_string(),
                        region: Some("eu".to_string()),
                        node_name_hint: Some(name.clone()),
                        ttl_hours: Some(1),
                    },
                )
                .await
            else {
                panic!("expected JoinSnippet");
            };
            svc.handle_enroll(EnrollRequest {
                join_token: extract_join_token(&s.cloud_init_script),
                hostname: name,
                arch: "x86_64".to_string(),
                tailnet_ip: ip,
                ..EnrollRequest::default()
            })
            .await
            .expect("enroll")
        }
    };

    let w1 = enroll_worker("worker-1", "100.64.0.11").await;
    let w2 = enroll_worker("worker-2", "100.64.0.12").await;

    // Sync both nodes cleanly.
    for (w, ver) in [(&w1, "v1.31.4+k3s1"), (&w2, "v1.31.4+k3s1")] {
        svc.handle_agent_sync(
            &w.agent_token,
            AgentSyncRequest {
                node_name: w.node_name.clone(),
                agent_version: "0.1.0".to_string(),
                k3s_version: Some(ver.to_string()),
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("sync");
    }

    // Healthy cluster digest via GatewayRequest::Doctor.
    let GatewayResponse::Doctor(healthy_report) = svc
        .handle_gateway_rpc("alice", GatewayRequest::Doctor)
        .await
    else {
        panic!("expected Doctor response");
    };
    assert!(healthy_report.healthy);
    assert_eq!(healthy_report.findings, Vec::new());

    // 1. Trigger reboot_required on worker-1 and verify NodeList + doctor reflect it.
    svc.handle_agent_sync(
        &w1.agent_token,
        AgentSyncRequest {
            node_name: "worker-1".to_string(),
            agent_version: "0.1.0".to_string(),
            k3s_version: Some("k3s version v1.31.4+k3s1 (abc123)".to_string()),
            reboot_required: true,
            ..AgentSyncRequest::default()
        },
    )
    .await
    .expect("sync reboot");

    let GatewayResponse::Nodes(nodes) = svc
        .handle_gateway_rpc("alice", GatewayRequest::NodeList)
        .await
    else {
        panic!("expected Nodes");
    };
    let w1_summary = nodes
        .iter()
        .find(|n| n.node_name == "worker-1")
        .expect("worker-1");
    assert!(w1_summary.reboot_required);

    // 2. Introduce agent + k3s version drift on worker-1.
    let mut w1_crd = store
        .get_node("worker-1")
        .await
        .expect("get")
        .expect("node");
    w1_crd.spec.target_agent_version = Some("0.2.0".to_string());
    w1_crd.spec.target_k3s_version = Some("v1.32.0+k3s1".to_string());
    store.upsert_node(&w1_crd).await.expect("upsert");

    // 3. Create a 1-day lease on worker-1 (expiring within 24h -> Info finding).
    let GatewayResponse::Lease(_) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::LeaseCreate {
                target: LeaseTarget::Node("worker-1".to_string()),
                days: 1,
                privileged: false,
            },
        )
        .await
    else {
        panic!("expected Lease");
    };

    // 4. Mark worker-2 as Vanished.
    let mut w2_crd = store
        .get_node("worker-2")
        .await
        .expect("get")
        .expect("node");
    let mut w2_st = w2_crd.status.clone().unwrap_or_default();
    w2_st.ready = false;
    w2_st.phase = NodePhase::Vanished;
    w2_crd.status = Some(w2_st);
    store.update_node_status(&w2_crd).await.expect("vanish");

    // 5. Evaluate doctor 6 minutes in the future so worker-1 also triggers stale heartbeat (> 5m).
    let report = svc
        .doctor(Utc::now() + Duration::minutes(6))
        .await
        .expect("doctor");
    assert!(!report.healthy);

    let has = |sev: HealthSeverity, comp: &str, needle: &str| {
        report
            .findings
            .iter()
            .any(|f| f.severity == sev && f.component == comp && f.message.contains(needle))
    };
    assert!(has(HealthSeverity::Critical, "node/worker-1", "stale"));
    assert!(has(HealthSeverity::Warning, "node/worker-1", "reboot"));
    assert!(has(
        HealthSeverity::Warning,
        "node/worker-1",
        "agent version drift"
    ));
    assert!(has(
        HealthSeverity::Warning,
        "node/worker-1",
        "k3s version drift"
    ));
    assert!(has(HealthSeverity::Critical, "node/worker-2", "vanished"));
    assert!(report.findings.iter().any(|f| {
        f.severity == HealthSeverity::Info
            && f.component.starts_with("lease/")
            && f.message.contains("expires within 24h")
    }));
}

#[tokio::test]
async fn alert_webhook_fires_on_degraded_transition_and_deduplicates_ticks() {
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    let received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_clone = received.clone();
    let app = Router::new().route(
        "/hook",
        post(move |Json(payload): Json<serde_json::Value>| {
            let recv = recv_clone.clone();
            async move {
                recv.lock().await.push(payload);
                axum::http::StatusCode::OK
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("groupcloud-agent-x86_64"), b"bin").expect("bin");
    let store = Arc::new(MemoryStateStore::new());
    let svc = GroupcloudService::new(
        store,
        ServiceConfig {
            cluster_name: "alert-test".to_string(),
            agent_binaries_dir: tmp.path().to_path_buf(),
            alert_webhook_url: Some(format!("http://{addr}/hook")),
            ..ServiceConfig::default()
        },
    );

    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");
    let GatewayResponse::JoinSnippet(s) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::NodeJoin {
                role: NodeRole::Worker,
                site: "dc".to_string(),
                region: None,
                node_name_hint: Some("worker-a".to_string()),
                ttl_hours: Some(1),
            },
        )
        .await
    else {
        panic!("expected snippet");
    };
    let enrolled = svc
        .handle_enroll(EnrollRequest {
            join_token: extract_join_token(&s.cloud_init_script),
            hostname: "worker-a".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: "100.64.0.50".to_string(),
            ..EnrollRequest::default()
        })
        .await
        .expect("enroll");

    // Healthy sync -> no alerts fired.
    svc.handle_agent_sync(
        &enrolled.agent_token,
        AgentSyncRequest {
            node_name: "worker-a".to_string(),
            agent_version: "0.1.0".to_string(),
            k3s_version: Some("v1.31.4+k3s1".to_string()),
            reboot_required: false,
            ..AgentSyncRequest::default()
        },
    )
    .await
    .expect("healthy sync");
    let now = Utc::now();
    svc.reconcile_once(now).await.expect("reconcile healthy");
    assert_eq!(received.lock().await.len(), 0);

    // Transition to degraded (reboot_required = true) -> fires exactly ONCE across 3 ticks!
    svc.handle_agent_sync(
        &enrolled.agent_token,
        AgentSyncRequest {
            node_name: "worker-a".to_string(),
            agent_version: "0.1.0".to_string(),
            k3s_version: Some("v1.31.4+k3s1".to_string()),
            reboot_required: true,
            ..AgentSyncRequest::default()
        },
    )
    .await
    .expect("degraded sync");
    svc.reconcile_once(now).await.expect("tick 1");
    svc.reconcile_once(now + Duration::seconds(10))
        .await
        .expect("tick 2");
    svc.reconcile_once(now + Duration::seconds(20))
        .await
        .expect("tick 3");
    assert_eq!(received.lock().await.len(), 1);
    assert_eq!(received.lock().await[0]["cluster"], "alert-test");
    assert_eq!(received.lock().await[0]["status"], "degraded");

    // Findings change (stale heartbeat added at +6m) -> fires a 2nd alert!
    svc.reconcile_once(now + Duration::minutes(6))
        .await
        .expect("tick degraded change");
    assert_eq!(received.lock().await.len(), 2);

    // Recover to healthy -> resets fingerprint; subsequent degradation fires again!
    svc.handle_agent_sync(
        &enrolled.agent_token,
        AgentSyncRequest {
            node_name: "worker-a".to_string(),
            agent_version: "0.1.0".to_string(),
            k3s_version: Some("v1.31.4+k3s1".to_string()),
            reboot_required: false,
            ..AgentSyncRequest::default()
        },
    )
    .await
    .expect("recover sync");
    svc.reconcile_once(Utc::now())
        .await
        .expect("reconcile recovered");
    assert_eq!(received.lock().await.len(), 2);

    svc.handle_agent_sync(
        &enrolled.agent_token,
        AgentSyncRequest {
            node_name: "worker-a".to_string(),
            agent_version: "0.1.0".to_string(),
            k3s_version: Some("v1.31.4+k3s1".to_string()),
            reboot_required: true,
            ..AgentSyncRequest::default()
        },
    )
    .await
    .expect("degrade again");
    svc.reconcile_once(Utc::now())
        .await
        .expect("reconcile degraded again");
    assert_eq!(received.lock().await.len(), 3);

    server.abort();
}

#[tokio::test]
async fn cluster_upgrade_enforces_admin_validates_inputs_and_schedules_rollout() {
    let (svc, store, _tmp) = setup_service();
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");
    let _ = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberAdd {
                username: "bob".to_string(),
                ssh_public_keys: vec![make_ed25519_key(2)],
                admin: false,
                tailnet_email: None,
                quota: None,
            },
        )
        .await;

    // Enroll three workers: w1 (active), w2 (active), w3 (retired).
    let mut tokens = std::collections::HashMap::new();
    for (name, ip) in [
        ("worker-1", "100.64.0.21"),
        ("worker-2", "100.64.0.22"),
        ("worker-3", "100.64.0.23"),
    ] {
        let GatewayResponse::JoinSnippet(s) = svc
            .handle_gateway_rpc(
                "alice",
                GatewayRequest::NodeJoin {
                    role: NodeRole::Worker,
                    site: "dc".to_string(),
                    region: None,
                    node_name_hint: Some(name.to_string()),
                    ttl_hours: Some(1),
                },
            )
            .await
        else {
            panic!("expected JoinSnippet");
        };
        let enrolled = svc
            .handle_enroll(EnrollRequest {
                join_token: extract_join_token(&s.cloud_init_script),
                hostname: name.to_string(),
                arch: "x86_64".to_string(),
                tailnet_ip: ip.to_string(),
                ..EnrollRequest::default()
            })
            .await
            .expect("enroll");
        svc.handle_agent_sync(
            &enrolled.agent_token,
            AgentSyncRequest {
                node_name: name.to_string(),
                agent_version: "0.1.0".to_string(),
                k3s_version: Some("v1.31.4+k3s1".to_string()),
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("sync");
        tokens.insert(name.to_string(), enrolled.agent_token);
    }

    // Retire worker-3 so fleet rollout must skip it.
    let _ = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::NodeRetire {
                node_name: "worker-3".to_string(),
            },
        )
        .await;

    // 1. Non-admin bob MUST be forbidden from scheduling upgrades.
    let denied = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::ClusterUpgrade {
                target_agent_version: Some("0.2.0".to_string()),
                target_k3s_version: None,
                nodes: vec![],
            },
        )
        .await;
    assert!(matches!(denied, GatewayResponse::Error(e) if e.code == "forbidden"));

    // 2. Empty version payload MUST be rejected.
    let empty_req = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::ClusterUpgrade {
                target_agent_version: None,
                target_k3s_version: None,
                nodes: vec![],
            },
        )
        .await;
    assert!(matches!(empty_req, GatewayResponse::Error(e) if e.code == "bad_request"));

    // 3. Unknown or retired node in explicit subset MUST fail.
    let missing_node = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::ClusterUpgrade {
                target_agent_version: None,
                target_k3s_version: Some("v1.32.0+k3s1".to_string()),
                nodes: vec!["nonexistent".to_string()],
            },
        )
        .await;
    assert!(matches!(missing_node, GatewayResponse::Error(e) if e.code == "not_found"));

    let retired_node = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::ClusterUpgrade {
                target_agent_version: None,
                target_k3s_version: Some("v1.32.0+k3s1".to_string()),
                nodes: vec!["worker-3".to_string()],
            },
        )
        .await;
    assert!(matches!(retired_node, GatewayResponse::Error(e) if e.code == "bad_request"));

    // 4. Subset upgrade schedules only worker-1.
    let subset_resp = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::ClusterUpgrade {
                target_agent_version: Some("0.2.0".to_string()),
                target_k3s_version: None,
                nodes: vec!["worker-1".to_string()],
            },
        )
        .await;
    assert!(matches!(subset_resp, GatewayResponse::Ok { ref message } if message.contains('1')));

    let w1 = store.get_node("worker-1").await.expect("get").expect("w1");
    let w2 = store.get_node("worker-2").await.expect("get").expect("w2");
    assert_eq!(w1.spec.target_agent_version.as_deref(), Some("0.2.0"));
    assert_eq!(w2.spec.target_agent_version, None);

    // 5. Fleet-wide k3s upgrade schedules all 2 active non-retired nodes (skipping worker-3).
    let fleet_resp = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::ClusterUpgrade {
                target_agent_version: None,
                target_k3s_version: Some("v1.32.1+k3s1".to_string()),
                nodes: vec![],
            },
        )
        .await;
    assert!(matches!(fleet_resp, GatewayResponse::Ok { ref message } if message.contains('2')));

    let w1 = store.get_node("worker-1").await.expect("get").expect("w1");
    let w2 = store.get_node("worker-2").await.expect("get").expect("w2");
    let w3 = store.get_node("worker-3").await.expect("get").expect("w3");
    assert_eq!(w1.spec.target_agent_version.as_deref(), Some("0.2.0"));
    assert_eq!(w1.spec.target_k3s_version.as_deref(), Some("v1.32.1+k3s1"));
    assert_eq!(w2.spec.target_k3s_version.as_deref(), Some("v1.32.1+k3s1"));
    assert_eq!(w3.spec.target_k3s_version, None);

    // 6. Agent sync delivers the scheduled target versions to worker-1.
    let sync = svc
        .handle_agent_sync(
            &tokens["worker-1"],
            AgentSyncRequest {
                node_name: "worker-1".to_string(),
                agent_version: "0.1.0".to_string(),
                k3s_version: Some("v1.31.4+k3s1".to_string()),
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("sync");
    assert_eq!(sync.target_agent_version.as_deref(), Some("0.2.0"));
    assert_eq!(sync.target_k3s_version.as_deref(), Some("v1.32.1+k3s1"));
    assert!(sync.target_agent_url.is_some());
    assert!(sync.target_agent_sha256.is_some());
}

fn make_ed25519_key_u32(seed: u32, comment: &str) -> String {
    let mut wire = Vec::new();
    let alg = b"ssh-ed25519";
    wire.extend_from_slice(&u32::try_from(alg.len()).expect("len").to_be_bytes());
    wire.extend_from_slice(alg);
    let mut key = [0u8; 32];
    key[..4].copy_from_slice(&seed.to_be_bytes());
    wire.extend_from_slice(&u32::try_from(key.len()).expect("len").to_be_bytes());
    wire.extend_from_slice(&key);
    format!(
        "ssh-ed25519 {} {comment}",
        base64::engine::general_purpose::STANDARD.encode(wire)
    )
}

#[tokio::test]
async fn member_add_deduplicates_ssh_keys_preserving_order() {
    let (svc, store, _tmp) = setup_service();

    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("bootstrap admin");

    let k10 = make_ed25519_key_u32(10, "first@laptop");
    let k20 = make_ed25519_key_u32(20, "second@laptop");
    let k10_dup = make_ed25519_key_u32(10, "different-comment@desktop");
    let k30 = make_ed25519_key_u32(30, "third@laptop");

    let resp = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberAdd {
                username: "bob".to_string(),
                ssh_public_keys: vec![k10.clone(), k20.clone(), k10_dup, k30.clone(), k20.clone()],
                admin: false,
                tailnet_email: None,
                quota: None,
            },
        )
        .await;
    let GatewayResponse::Member(summary) = resp else {
        panic!("expected Member response, got {resp:?}");
    };
    assert_eq!(summary.key_count, 3);

    let stored = store
        .get_member("bob")
        .await
        .expect("get member")
        .expect("bob exists");
    let expected: Vec<String> = [k10, k20, k30]
        .iter()
        .map(|k| {
            let mut parts = k.split_whitespace();
            format!("{} {}", parts.next().unwrap(), parts.next().unwrap())
        })
        .collect();
    assert_eq!(stored.spec.ssh_public_keys, expected);

    // Large distinct key set deduplicates in O(n) without capping key count.
    let mut many_keys: Vec<String> = (0u32..2_000)
        .map(|i| make_ed25519_key_u32(100 + i, "bulk@host"))
        .collect();
    many_keys.push(make_ed25519_key_u32(100, "dup-first@host"));
    many_keys.push(make_ed25519_key_u32(2_099, "dup-last@host"));

    let resp = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberAdd {
                username: "carol".to_string(),
                ssh_public_keys: many_keys,
                admin: false,
                tailnet_email: None,
                quota: None,
            },
        )
        .await;
    let GatewayResponse::Member(carol) = resp else {
        panic!("expected Member response, got {resp:?}");
    };
    assert_eq!(carol.key_count, 2_000);
}

#[tokio::test]
async fn member_invites_devices_and_admin_lockout_guard() {
    let (svc, _store, _tmp) = setup_service();
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");
    bootstrap_cp1(&svc).await;

    // Mint invite for new member bob.
    let GatewayResponse::Invite(inv) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberInvite {
                username: "bob".to_string(),
                admin: false,
                ttl_hours: Some(24),
            },
        )
        .await
    else {
        panic!("expected Invite");
    };
    let decoded = decode_invite(&inv.invite_string).expect("decode gc1_");
    assert_eq!(decoded.cluster, "test-cluster");
    assert_eq!(decoded.gateways.len(), 1);
    assert_eq!(decoded.gateways[0].host, "203.0.113.1");

    // Redeem invite over SSH enroll path.
    let enrolled = svc
        .handle_member_enroll(
            &inv.invite_id,
            MemberEnrollRequest {
                device_name: "bob-mbp".to_string(),
                ssh_public_key: make_ed25519_key(20),
            },
        )
        .await
        .expect("enroll bob");
    assert_eq!(enrolled.member, "bob");
    assert!(!enrolled.admin);
    assert_eq!(enrolled.device_name, "bob-mbp");

    // Replay MUST fail.
    assert!(svc
        .handle_member_enroll(
            &inv.invite_id,
            MemberEnrollRequest {
                device_name: "bob-other".to_string(),
                ssh_public_key: make_ed25519_key(21),
            },
        )
        .await
        .is_err());

    // Admin lockout guard: alice cannot revoke her own last remaining admin device.
    let self_lockout = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::DeviceRevoke {
                member: None,
                device_name: "default".to_string(),
            },
        )
        .await;
    assert!(matches!(self_lockout, GatewayResponse::Error(e) if e.code == "bad_request"));

    // Bob can list and revoke his own device.
    let GatewayResponse::Devices(bob_devs) = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::DeviceList {
                member: None,
                all: false,
            },
        )
        .await
    else {
        panic!("expected Devices");
    };
    assert_eq!(bob_devs.len(), 1);
    assert_eq!(bob_devs[0].name, "bob-mbp");

    let rev = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::DeviceRevoke {
                member: None,
                device_name: "bob-mbp".to_string(),
            },
        )
        .await;
    assert!(matches!(rev, GatewayResponse::Ok { .. }));
}

#[tokio::test]
async fn optional_member_wg_hybrid_mesh_cp_join_and_default_public_leases() {
    let (svc, _store, _tmp) = setup_service();
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");
    bootstrap_cp1(&svc).await;
    let _ = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberAdd {
                username: "bob".to_string(),
                ssh_public_keys: vec![make_ed25519_key(2)],
                admin: false,
                tailnet_email: None,
                quota: None,
            },
        )
        .await;

    // Non-admin bob cannot mint a control-plane join snippet.
    let cp_denied = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::NodeJoin {
                role: NodeRole::ControlPlane,
                site: "dc-2".to_string(),
                region: None,
                node_name_hint: Some("cp-2".to_string()),
                ttl_hours: Some(1),
            },
        )
        .await;
    assert!(matches!(cp_denied, GatewayResponse::Error(e) if e.code == "forbidden"));

    // Admin alice mints CP-2 join snippet -> gets CP IP 10.200.0.2 and daemon binary URL.
    let GatewayResponse::JoinSnippet(cp2_snip) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::NodeJoin {
                role: NodeRole::ControlPlane,
                site: "dc-2".to_string(),
                region: None,
                node_name_hint: Some("cp-2".to_string()),
                ttl_hours: Some(1),
            },
        )
        .await
    else {
        panic!("expected CP JoinSnippet");
    };
    assert_eq!(cp2_snip.wg_ip, "10.200.0.2");
    assert_eq!(cp2_snip.role, NodeRole::ControlPlane);

    let cp2_enrolled = svc
        .handle_enroll(EnrollRequest {
            join_token: extract_join_token(&cp2_snip.cloud_init_script),
            hostname: "cp-2".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: "10.200.0.2".to_string(),
            public_ip: Some("203.0.113.2".to_string()),
            wg_endpoint: Some("203.0.113.2:51820".to_string()),
            ssh_host_pubkey: Some(make_ed25519_key(98)),
            behind_nat: false,
            ..EnrollRequest::default()
        })
        .await
        .expect("enroll cp-2");
    assert_eq!(cp2_enrolled.role, NodeRole::ControlPlane);
    assert!(cp2_enrolled.daemon_binary_url.is_some());

    // Enroll one home/NAT worker and one public datacenter worker.
    let GatewayResponse::JoinSnippet(home_snip) = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::NodeJoin {
                role: NodeRole::Worker,
                site: "home".to_string(),
                region: Some("us".to_string()),
                node_name_hint: Some("home-gpu".to_string()),
                ttl_hours: Some(1),
            },
        )
        .await
    else {
        panic!("expected home snippet");
    };
    let home_enr = svc
        .handle_enroll(EnrollRequest {
            join_token: extract_join_token(&home_snip.cloud_init_script),
            hostname: "home-gpu".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: home_snip.wg_ip.clone(),
            behind_nat: true,
            ..EnrollRequest::default()
        })
        .await
        .expect("enroll home");
    let home_sync = svc
        .handle_agent_sync(
            &home_enr.agent_token,
            AgentSyncRequest {
                node_name: "home-gpu".to_string(),
                agent_version: "0.1.0".to_string(),
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("home sync");
    assert!(!home_sync.public_ssh_enabled);
    assert!(home_sync.wg_config.is_some());

    let GatewayResponse::JoinSnippet(dc_snip) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::NodeJoin {
                role: NodeRole::Worker,
                site: "hetzner-fsn1".to_string(),
                region: Some("eu".to_string()),
                node_name_hint: Some("dc-worker-1".to_string()),
                ttl_hours: Some(1),
            },
        )
        .await
    else {
        panic!("expected dc snippet");
    };
    let dc_enr = svc
        .handle_enroll(EnrollRequest {
            join_token: extract_join_token(&dc_snip.cloud_init_script),
            hostname: "dc-worker-1".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: dc_snip.wg_ip.clone(),
            public_ip: Some("198.51.100.50".to_string()),
            wg_endpoint: Some("198.51.100.50:51820".to_string()),
            ssh_host_pubkey: Some(make_ed25519_key(77)),
            behind_nat: false,
            ..EnrollRequest::default()
        })
        .await
        .expect("enroll dc");
    let dc_sync = svc
        .handle_agent_sync(
            &dc_enr.agent_token,
            AgentSyncRequest {
                node_name: "dc-worker-1".to_string(),
                agent_version: "0.1.0".to_string(),
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("dc sync");
    assert!(dc_sync.public_ssh_enabled);

    // Default `LeaseTarget::Any` selects public-IP dc-worker-1, NEVER home-gpu!
    let GatewayResponse::Lease(any_lease) = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::LeaseCreate {
                target: LeaseTarget::Any,
                days: 3,
                privileged: false,
            },
        )
        .await
    else {
        panic!("expected Lease");
    };
    assert_eq!(any_lease.node_name, "dc-worker-1");
    assert_eq!(any_lease.public_ip.as_deref(), Some("198.51.100.50"));
    assert!(!any_lease.behind_nat);

    // Optional member WireGuard enrollment & config generation (CP-routed + --direct).
    let bob_wg = generate_wg_keypair();
    let GatewayResponse::WgPeer(peer) = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::WgEnroll {
                device_name: "bob-laptop".to_string(),
                wg_public_key: bob_wg.public_key.clone(),
                direct: false,
            },
        )
        .await
    else {
        panic!("expected WgPeer");
    };
    assert_eq!(peer.wg_ip, "10.201.0.1");

    let GatewayResponse::WgClientConfig(cfg_direct) = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::WgConfig {
                device_name: "bob-laptop".to_string(),
                direct: true,
            },
        )
        .await
    else {
        panic!("expected WgClientConfig");
    };
    // 2 CPs + 1 public worker (home-gpu excluded from direct peers).
    assert_eq!(cfg_direct.peers.len(), 3);

    // CP-1 sync sees bob's member WG peer; revoking bob removes it immediately.
    let cp1_sync = svc
        .handle_agent_sync(
            "cp-1-token",
            AgentSyncRequest {
                node_name: "cp-1".to_string(),
                agent_version: "0.1.0".to_string(),
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("cp1 sync");
    assert!(cp1_sync
        .wg_config
        .expect("cp1 wg_config")
        .peers
        .iter()
        .any(|p| p.public_key == bob_wg.public_key));

    let _ = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberRemove {
                username: "bob".to_string(),
            },
        )
        .await;
    let cp1_sync_after = svc
        .handle_agent_sync(
            "cp-1-token",
            AgentSyncRequest {
                node_name: "cp-1".to_string(),
                agent_version: "0.1.0".to_string(),
                ..AgentSyncRequest::default()
            },
        )
        .await
        .expect("cp1 sync after revoke");
    assert!(!cp1_sync_after
        .wg_config
        .expect("cp1 wg_config")
        .peers
        .iter()
        .any(|p| p.public_key == bob_wg.public_key));
}

#[tokio::test]
async fn stale_device_and_wg_peer_reaper_spares_last_admin_device() {
    let (svc, store, _tmp) = setup_service();
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");
    let _ = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberAdd {
                username: "bob".to_string(),
                ssh_public_keys: vec![make_ed25519_key(2)],
                admin: false,
                tailnet_email: None,
                quota: None,
            },
        )
        .await;
    let _ = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::WgEnroll {
                device_name: "old-laptop".to_string(),
                wg_public_key: generate_wg_keypair().public_key,
                direct: false,
            },
        )
        .await;

    // Fast-forward 95 days (> default 90d threshold).
    svc.reconcile_once(Utc::now() + Duration::days(95))
        .await
        .expect("reap stale");

    // Bob's stale SSH device AND stale WireGuard peer are reaped.
    let bob = store.get_member("bob").await.expect("get").expect("bob");
    assert_eq!(bob.spec.devices.len(), 0);
    assert_eq!(bob.spec.ssh_public_keys.len(), 0);
    let peers = store.list_wg_peers().await.expect("peers");
    assert!(peers.iter().all(|p| p.spec.revoked));

    // Alice's sole active admin device MUST be spared so the cluster is never locked out!
    let alice = store
        .get_member("alice")
        .await
        .expect("get")
        .expect("alice");
    assert_eq!(alice.effective_ssh_keys().len(), 1);
}

#[tokio::test]
async fn enrollment_blocks_node_overwrite_public_ip_injection_and_last_admin_removal() {
    let (svc, _store, _tmp) = setup_service();
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");
    bootstrap_cp1(&svc).await;

    // Refusing to remove the last active admin member.
    let rm_resp = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberRemove {
                username: "alice".to_string(),
            },
        )
        .await;
    assert!(matches!(rm_resp, GatewayResponse::Error(_)), "{rm_resp:?}");

    // Add non-admin bob.
    let _ = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberAdd {
                username: "bob".to_string(),
                ssh_public_keys: vec![make_ed25519_key(2)],
                admin: false,
                tailnet_email: None,
                quota: None,
            },
        )
        .await;

    // Non-admin bob CANNOT mint a join token targeting existing control plane `cp-1`.
    let dup_hint = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::NodeJoin {
                role: NodeRole::Worker,
                site: "dc-1".to_string(),
                region: None,
                node_name_hint: Some("cp-1".to_string()),
                ttl_hours: Some(1),
            },
        )
        .await;
    assert!(
        matches!(dup_hint, GatewayResponse::Error(_)),
        "{dup_hint:?}"
    );

    // Non-admin bob CANNOT overwrite `cp-1` by passing hostname="cp-1" at /enroll either.
    let GatewayResponse::JoinSnippet(snip) = svc
        .handle_gateway_rpc(
            "bob",
            GatewayRequest::NodeJoin {
                role: NodeRole::Worker,
                site: "dc-1".to_string(),
                region: None,
                node_name_hint: None,
                ttl_hours: Some(1),
            },
        )
        .await
    else {
        panic!("expected join snippet");
    };
    let tok = extract_join_token(&snip.cloud_init_script);
    let overwrite_err = svc
        .handle_enroll(EnrollRequest {
            join_token: tok.clone(),
            hostname: "cp-1".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: snip.wg_ip.clone(),
            ..Default::default()
        })
        .await;
    assert!(overwrite_err.is_err(), "overwriting cp-1 must fail");

    // Injected public_ip containing newline / SSH config directives MUST be rejected at /enroll.
    let inject_err = svc
        .handle_enroll(EnrollRequest {
            join_token: tok,
            hostname: "worker-safe".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: snip.wg_ip,
            public_ip: Some("198.51.100.5\nHost *\n  ProxyCommand sh".to_string()),
            ..Default::default()
        })
        .await;
    assert!(inject_err.is_err(), "injected public_ip must be rejected");
}

#[tokio::test]
async fn duplicate_device_name_error_does_not_burn_single_use_invite() {
    let (svc, _store, _tmp) = setup_service();
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");
    bootstrap_cp1(&svc).await;

    // Mint first invite for bob and redeem with device "laptop".
    let GatewayResponse::Invite(inv1) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberInvite {
                username: "bob".to_string(),
                admin: false,
                ttl_hours: Some(24),
            },
        )
        .await
    else {
        panic!("expected invite 1");
    };
    svc.handle_member_enroll(
        &inv1.invite_id,
        MemberEnrollRequest {
            device_name: "laptop".to_string(),
            ssh_public_key: make_ed25519_key(2),
        },
    )
    .await
    .expect("first enroll");

    // Mint second invite for bob's second machine.
    let GatewayResponse::Invite(inv2) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberInvite {
                username: "bob".to_string(),
                admin: false,
                ttl_hours: Some(24),
            },
        )
        .await
    else {
        panic!("expected invite 2");
    };

    // Accidentally colliding with existing device name "laptop" MUST fail WITHOUT consuming inv2!
    let dup_err = svc
        .handle_member_enroll(
            &inv2.invite_id,
            MemberEnrollRequest {
                device_name: "laptop".to_string(),
                ssh_public_key: make_ed25519_key(3),
            },
        )
        .await;
    assert!(dup_err.is_err(), "duplicate device name must fail");

    // Retrying inv2 with a distinct device name "desktop" MUST succeed!
    let retry_ok = svc
        .handle_member_enroll(
            &inv2.invite_id,
            MemberEnrollRequest {
                device_name: "desktop".to_string(),
                ssh_public_key: make_ed25519_key(3),
            },
        )
        .await
        .expect("retry with distinct device name should succeed");
    assert_eq!(retry_ok.device_name, "desktop");
}
