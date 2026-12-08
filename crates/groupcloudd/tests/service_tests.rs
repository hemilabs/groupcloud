use std::sync::Arc;

use base64::Engine;
use chrono::{Duration, Utc};
use groupcloud_tailnet::MockTailnetProvider;
use groupcloud_types::{
    AgentSyncRequest, EnrollRequest, GatewayRequest, GatewayResponse, LeaseTarget, NodePhase,
    MIN_UID,
};
use groupcloudd::service::{GroupcloudService, ServiceConfig};
use groupcloudd::store::MemoryStateStore;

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

fn setup_service() -> (
    GroupcloudService,
    Arc<MemoryStateStore>,
    Arc<MockTailnetProvider>,
    tempfile::TempDir,
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin_path = tmp.path().join("groupcloud-agent-x86_64");
    std::fs::write(&bin_path, b"fake-agent-binary-bytes").expect("write agent bin");

    let store = Arc::new(MemoryStateStore::new());
    let tailnet = Arc::new(MockTailnetProvider::new(Some(
        "http://headscale.local:8080".to_string(),
    )));
    let cfg = ServiceConfig {
        cluster_name: "test-cluster".to_string(),
        enroll_base_url: "http://100.64.0.1:8443".to_string(),
        k3s_server_url: "https://100.64.0.1:6443".to_string(),
        k3s_join_token: "k3s-secret-token".to_string(),
        agent_binaries_dir: tmp.path().to_path_buf(),
        vanish_grace_period: Duration::minutes(10),
        ..ServiceConfig::default()
    };
    let svc = GroupcloudService::new(store.clone(), tailnet.clone(), cfg);
    (svc, store, tailnet, tmp)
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
    let (svc, store, tailnet, _tmp) = setup_service();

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
    assert!(auth_keys.contains("--member alice\",restrict ssh-ed25519"));
    assert!(auth_keys.contains("--member bob\",restrict ssh-ed25519"));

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

    let policies = tailnet.applied_policies().await;
    let last_policy = policies.last().expect("policy applied");
    assert!(!last_policy.groups["group:members"].contains(&"bob@example.com".to_string()));
}

#[tokio::test]
async fn join_enroll_single_use_and_lease_lifecycle() {
    let (svc, store, _tailnet, _tmp) = setup_service();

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
    assert!(snippet
        .cloud_init_script
        .contains("TAILNET_LOGIN_SERVER='http://headscale.local:8080'"));

    let raw_token = extract_join_token(&snippet.cloud_init_script);
    let enrolled = svc
        .handle_enroll(EnrollRequest {
            join_token: raw_token.clone(),
            hostname: "ignored-host".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: "100.64.0.10".to_string(),
            tailnet_device_id: Some("dev-10".to_string()),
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
            tailnet_device_id: None,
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
                k3s_version: None,
                active_leases: vec![],
                cleaned_leases: vec![],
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
                active_leases: vec![],
                cleaned_leases: vec![],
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
    assert_eq!(lease.tailnet_ip.as_deref(), Some("100.64.0.10"));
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
                k3s_version: None,
                active_leases: vec![lease.lease_name.clone()],
                cleaned_leases: vec![],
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
                k3s_version: None,
                active_leases: vec![admin_lease.lease_name.clone()],
                cleaned_leases: vec![lease.lease_name],
            },
        )
        .await
        .expect("sync3");
    assert_eq!(sync3.desired_leases.len(), 1);
    assert_eq!(sync3.desired_leases[0].username, "alice");
}

#[tokio::test]
async fn reconciler_handles_vanished_node_and_expired_join_token() {
    let (svc, store, tailnet, _tmp) = setup_service();
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");

    // Mint two join tokens: redeem one, leave the other unredeemed to expire.
    let GatewayResponse::JoinSnippet(s1) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::NodeJoin {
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
        })
        .await
        .expect("enroll");
    let _ = svc
        .handle_agent_sync(
            &enrolled.agent_token,
            AgentSyncRequest {
                node_name: "worker-eu-1".to_string(),
                agent_version: "0.1.0".to_string(),
                k3s_version: None,
                active_leases: vec![],
                cleaned_leases: vec![],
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
    assert!(tailnet
        .removed_device_ids()
        .await
        .contains(&"dev-eu-1".to_string()));
    assert_eq!(tailnet.revoked_key_ids().await.len(), 1);
}
