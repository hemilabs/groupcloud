use std::sync::Arc;

use axum::http::HeaderMap;
use axum::routing::any;
use axum::Router;
use base64::Engine;
use bytes::Bytes;
use groupcloud_types::{
    sha256_bytes_hex, AgentSyncRequest, EnrollRequest, EnrollResponse, GatewayRequest,
    GatewayResponse, MemberEnrollRequest, NodeRole,
};
use groupcloudd::gateway::{
    fetch_authorized_keys, forward_member_enroll_line, forward_rpc_line, run_yamux_k8s_bridge,
    serve_unix_gateway, DuplexIo, GatewayState,
};
use groupcloudd::k8s_proxy::K8sImpersonationProxy;
use groupcloudd::node_api;
use groupcloudd::service::{ControlPlaneBootstrap, GroupcloudService, ServiceConfig};
use groupcloudd::store::MemoryStateStore;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::compat::FuturesAsyncReadCompatExt;

fn make_ed25519_key(seed: u8) -> String {
    let mut wire = Vec::new();
    let alg = b"ssh-ed25519";
    wire.extend_from_slice(&u32::try_from(alg.len()).expect("len").to_be_bytes());
    wire.extend_from_slice(alg);
    let key = [seed; 32];
    wire.extend_from_slice(&u32::try_from(key.len()).expect("len").to_be_bytes());
    wire.extend_from_slice(&key);
    format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(wire)
    )
}

fn extract_join_token(script: &str) -> String {
    script
        .lines()
        .find_map(|l| l.strip_prefix("JOIN_TOKEN='"))
        .expect("JOIN_TOKEN line")
        .trim_end_matches('\'')
        .to_string()
}

#[tokio::test]
async fn node_api_enroll_binary_download_and_agent_sync() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_bin = b"fake-groupcloud-agent-elf-binary-payload";
    std::fs::write(tmp.path().join("groupcloud-agent-x86_64"), fake_bin).expect("write bin");

    let store = Arc::new(MemoryStateStore::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");

    let svc = Arc::new(GroupcloudService::new(
        store,
        ServiceConfig {
            enroll_base_url: base_url.clone(),
            k3s_server_url: "https://10.200.0.1:6443".to_string(),
            k3s_join_token: "k3s-tok".to_string(),
            agent_binaries_dir: tmp.path().to_path_buf(),
            ..ServiceConfig::default()
        },
    ));
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");

    let app = node_api::router(svc.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = reqwest::Client::new();
    let health = http
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .expect("healthz");
    assert_eq!(health.status(), 200);

    // Mint join token via service.
    let GatewayResponse::JoinSnippet(snippet) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::NodeJoin {
                role: NodeRole::Worker,
                site: "datacenter-a".to_string(),
                region: Some("us".to_string()),
                node_name_hint: Some("worker-a1".to_string()),
                ttl_hours: Some(1),
            },
        )
        .await
    else {
        panic!("expected snippet");
    };
    let raw_token = extract_join_token(&snippet.cloud_init_script);

    // Redeem /enroll over HTTP.
    let enroll_resp = http
        .post(format!("{base_url}/enroll"))
        .json(&EnrollRequest {
            join_token: raw_token.clone(),
            hostname: "worker-a1".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: "100.64.0.15".to_string(),
            ..EnrollRequest::default()
        })
        .send()
        .await
        .expect("enroll");
    assert_eq!(enroll_resp.status(), 200);
    let enrolled: EnrollResponse = enroll_resp.json().await.expect("enroll json");
    assert_eq!(enrolled.agent_binary_sha256, sha256_bytes_hex(fake_bin));

    // Replay /enroll returns 401.
    let replay = http
        .post(format!("{base_url}/enroll"))
        .json(&EnrollRequest {
            join_token: raw_token,
            hostname: "worker-a1".to_string(),
            arch: "x86_64".to_string(),
            tailnet_ip: "100.64.0.15".to_string(),
            ..EnrollRequest::default()
        })
        .send()
        .await
        .expect("replay");
    assert_eq!(replay.status(), 401);

    // Download binary and verify SHA-256 header and body.
    let bin_resp = http
        .get(&enrolled.agent_binary_url)
        .send()
        .await
        .expect("download bin");
    assert_eq!(bin_resp.status(), 200);
    let hdr_sha = bin_resp
        .headers()
        .get("x-groupcloud-sha256")
        .expect("sha header")
        .to_str()
        .expect("str")
        .to_string();
    let body = bin_resp.bytes().await.expect("bytes");
    assert_eq!(body.as_ref(), fake_bin);
    assert_eq!(hdr_sha, enrolled.agent_binary_sha256);

    // /agent/sync rejects missing auth and accepts valid bearer token.
    let unauth = http
        .post(format!("{base_url}/agent/sync"))
        .json(&AgentSyncRequest {
            node_name: "worker-a1".to_string(),
            agent_version: "0.1.0".to_string(),
            ..AgentSyncRequest::default()
        })
        .send()
        .await
        .expect("unauth");
    assert_eq!(unauth.status(), 401);

    let ok_sync = http
        .post(format!("{base_url}/agent/sync"))
        .bearer_auth(&enrolled.agent_token)
        .json(&AgentSyncRequest {
            node_name: "worker-a1".to_string(),
            agent_version: "0.1.0".to_string(),
            ..AgentSyncRequest::default()
        })
        .send()
        .await
        .expect("sync");
    assert_eq!(ok_sync.status(), 200);

    server.abort();
}

#[tokio::test]
async fn unix_gateway_yamux_k8s_impersonation_strips_spoofed_headers_and_revokes() {
    // 1. Spawn mock upstream k3s API server that echoes received auth/impersonation headers.
    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind k8s");
    let k8s_addr = k8s_listener.local_addr().expect("addr");
    let k8s_app = Router::new().fallback(any(|headers: HeaderMap| async move {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let imp_user = headers
            .get("impersonate-user")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let imp_groups: Vec<String> = headers
            .get_all("impersonate-group")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect();
        let imp_extra = headers.get("impersonate-extra-evil").is_some();
        serde_json::json!({
            "auth": auth,
            "impersonate_user": imp_user,
            "impersonate_groups": imp_groups,
            "has_spoofed_extra": imp_extra,
        })
        .to_string()
    }));
    let k8s_server = tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });

    // 2. Start GroupcloudService + Unix gateway.
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("gateway.sock");
    let store = Arc::new(MemoryStateStore::new());
    let svc = Arc::new(GroupcloudService::new(store, ServiceConfig::default()));
    svc.ensure_bootstrap_admin("alice", vec![make_ed25519_key(1)], None)
        .await
        .expect("alice");
    svc.ensure_control_plane_node(ControlPlaneBootstrap {
        node_name: "cp-1".to_string(),
        owner: "alice".to_string(),
        site: "dc-1".to_string(),
        region: Some("us".to_string()),
        wg_ip: "10.200.0.1".to_string(),
        wg_public_key: groupcloud_types::generate_wg_keypair().public_key,
        public_ip: Some("203.0.113.10".to_string()),
        wg_endpoint: Some("203.0.113.10:51820".to_string()),
        ssh_host_pubkey: Some(make_ed25519_key(99)),
        agent_token: "cp-tok".to_string(),
    })
    .await
    .expect("cp-1");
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

    let proxy = Arc::new(K8sImpersonationProxy::from_parts(
        format!("http://{k8s_addr}"),
        Some("daemon-super-secret".to_string()),
        reqwest::Client::new(),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let gw_state = GatewayState {
        service: svc.clone(),
        k8s_proxy: Some(proxy),
        bridge_bin: "/usr/local/bin/groupcloudd".to_string(),
        socket_path: sock_path.to_string_lossy().into_owned(),
    };
    let sock_clone = sock_path.clone();
    let gw_task = tokio::spawn(async move {
        serve_unix_gateway(sock_clone, 0o600, gw_state, shutdown_rx)
            .await
            .expect("serve unix gateway");
    });

    // Wait briefly for socket bind.
    for _ in 0..40 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    // Verify authorized-keys and single-shot RPC over Unix socket.
    let keys = fetch_authorized_keys(&sock_path).await.expect("auth-keys");
    assert!(keys.contains("--member bob"));

    // Verify single-use SSH invite appears in authorized-keys and redeems via /internal/enroll-member.
    let GatewayResponse::Invite(minted) = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberInvite {
                username: "carol".to_string(),
                admin: false,
                ttl_hours: Some(24),
            },
        )
        .await
    else {
        panic!("expected minted invite");
    };
    let keys_with_inv = fetch_authorized_keys(&sock_path)
        .await
        .expect("auth-keys with invite");
    assert!(keys_with_inv.contains(&format!("--invite {}", minted.invite_id)));

    let enroll_payload = serde_json::to_string(&MemberEnrollRequest {
        device_name: "carol-laptop".to_string(),
        ssh_public_key: make_ed25519_key(3),
    })
    .expect("json");
    let enrolled_carol = forward_member_enroll_line(&sock_path, &minted.invite_id, &enroll_payload)
        .await
        .expect("enroll carol");
    assert_eq!(enrolled_carol.member, "carol");
    assert_eq!(enrolled_carol.device_name, "carol-laptop");
    assert_eq!(enrolled_carol.gateways.len(), 1);

    // Invite is immediately removed from authorized-keys after single use, and replay fails.
    let keys_after_use = fetch_authorized_keys(&sock_path)
        .await
        .expect("auth-keys after use");
    assert!(!keys_after_use.contains(&format!("--invite {}", minted.invite_id)));
    assert!(keys_after_use.contains("--member carol --device carol-laptop"));
    assert!(
        forward_member_enroll_line(&sock_path, &minted.invite_id, &enroll_payload)
            .await
            .is_err()
    );

    let rpc_resp = forward_rpc_line(
        &sock_path,
        "bob",
        &serde_json::to_string(&GatewayRequest::Status).expect("json"),
    )
    .await
    .expect("rpc");
    assert!(matches!(rpc_resp, GatewayResponse::Status(s) if s.caller == "bob" && !s.is_admin));

    // 3. Connect yamux client <-> run_yamux_k8s_bridge over an in-memory full-duplex pipe.
    let (c2s_read, c2s_write) = tokio::io::duplex(64 * 1024);
    let (s2c_read, s2c_write) = tokio::io::duplex(64 * 1024);

    let bridge_sock = sock_path.clone();
    let bridge_task = tokio::spawn(async move {
        run_yamux_k8s_bridge(
            bridge_sock,
            "bob".to_string(),
            DuplexIo::new(c2s_read, s2c_write),
        )
        .await
    });

    let mut client_conn = yamux::Connection::new(
        DuplexIo::new(s2c_read, c2s_write),
        yamux::Config::default(),
        yamux::Mode::Client,
    );

    // Open a multiplexed stream and send a maliciously spoofed K8s API request as bob.
    let stream = futures::future::poll_fn(|cx| client_conn.poll_new_outbound(cx))
        .await
        .expect("open yamux stream");

    // Drive yamux client connection in background while request runs.
    let driver = tokio::spawn(async move {
        while let Some(Ok(_)) =
            futures::future::poll_fn(|cx| client_conn.poll_next_inbound(cx)).await
        {}
    });

    let io = TokioIo::new(stream.compat());
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let spoofed_req = hyper::Request::builder()
        .method("GET")
        .uri("/api/v1/namespaces/gc-bob/pods")
        .header("host", "127.0.0.1")
        .header("authorization", "Bearer attacker-spoofed-token")
        .header("impersonate-user", "system:admin")
        .header("impersonate-group", "system:masters")
        .header("impersonate-extra-evil", "1")
        .body(Full::new(Bytes::new()))
        .expect("req");

    let resp = sender
        .send_request(spoofed_req)
        .await
        .expect("send k8s req");
    assert_eq!(resp.status(), 200);
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let echoed: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(echoed["auth"], "Bearer daemon-super-secret");
    assert_eq!(echoed["impersonate_user"], "bob");
    assert_eq!(
        echoed["impersonate_groups"],
        serde_json::json!(["system:authenticated", "groupcloud:members"])
    );
    assert_eq!(echoed["has_spoofed_extra"], false);

    // 4. Revoke bob -> bridge MUST exit immediately!
    let _ = svc
        .handle_gateway_rpc(
            "alice",
            GatewayRequest::MemberRemove {
                username: "bob".to_string(),
            },
        )
        .await;
    tokio::time::timeout(std::time::Duration::from_secs(3), bridge_task)
        .await
        .expect("bridge exits on revocation")
        .expect("join")
        .expect("bridge ok");

    driver.abort();
    let _ = shutdown_tx.send(true);
    gw_task.await.expect("gw shutdown");
    // RAII UnixSocketGuard cleaned up the socket file on exit!
    assert!(!sock_path.exists());
    k8s_server.abort();
}
