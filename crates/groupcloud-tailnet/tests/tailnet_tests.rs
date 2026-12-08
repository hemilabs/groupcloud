use groupcloud_tailnet::policy::GROUP_MEMBERS;
use groupcloud_tailnet::{
    AclRule, HeadscaleConfig, HeadscaleProvider, MockTailnetProvider, PolicyInput, TailnetDevice,
    TailnetPolicy, TailnetProvider, TailscaleConfig, TailscaleSaasProvider, TAG_CP, TAG_NODE,
};
use groupcloud_types::NodeRole;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn canonical_policy_allows_members_to_nodes_and_blocks_nodes_to_members() {
    let policy = TailnetPolicy::build(&PolicyInput {
        member_identities: vec![
            "bob@example.com".to_string(),
            "alice@example.com".to_string(),
        ],
        admin_identities: vec!["alice@example.com".to_string()],
        tag_owners: vec![],
    })
    .expect("valid policy");

    assert_eq!(
        policy.groups.get(GROUP_MEMBERS).expect("members group"),
        &vec![
            "alice@example.com".to_string(),
            "bob@example.com".to_string()
        ]
    );
    assert_eq!(policy.acls.len(), 2);
    assert_eq!(policy.acls[0].src, vec![GROUP_MEMBERS]);
    assert_eq!(
        policy.acls[0].dst,
        vec![format!("{TAG_CP}:*"), format!("{TAG_NODE}:*")]
    );

    assert!(policy.verify_invariants().is_ok());

    let mut broken = policy;
    broken.acls.push(AclRule {
        action: "accept".to_string(),
        src: vec![TAG_NODE.to_string()],
        dst: vec![format!("{GROUP_MEMBERS}:*")],
    });
    assert!(broken.verify_invariants().is_err());
}

#[tokio::test]
async fn mock_tailnet_mints_revokes_and_manages_devices() {
    let mock = MockTailnetProvider::new(Some("http://127.0.0.1:8080".to_string()));
    assert_eq!(mock.login_server(), Some("http://127.0.0.1:8080"));

    let key = mock
        .mint_node_auth_key(NodeRole::Worker, 3600, "test worker")
        .await
        .expect("mint");
    assert_eq!(key.tags, vec![TAG_NODE]);
    assert_eq!(key.login_server.as_deref(), Some("http://127.0.0.1:8080"));

    mock.revoke_auth_key(&key.id).await.expect("revoke");
    assert_eq!(mock.revoked_key_ids().await, vec![key.id]);

    mock.add_device(TailnetDevice {
        id: "dev-1".to_string(),
        name: "worker-01".to_string(),
        addresses: vec!["100.64.0.10".to_string()],
        tags: vec![TAG_NODE.to_string()],
    })
    .await;
    assert_eq!(mock.list_devices().await.expect("list").len(), 1);

    mock.remove_device("dev-1").await.expect("remove");
    assert_eq!(mock.list_devices().await.expect("list").len(), 0);
    assert_eq!(mock.removed_device_ids().await, vec!["dev-1"]);
}

async fn spawn_one_shot_http_server(responses: Vec<(u16, String)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        for (status, body) in responses {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn tailscale_provider_oauth_and_mint_key_over_http() {
    let base = spawn_one_shot_http_server(vec![
        (
            200,
            r#"{"access_token":"tok-abc","expires_in":3600}"#.to_string(),
        ),
        (
            200,
            r#"{"id":"k-1","key":"tskey-auth-xyz","expires":"2030-01-01T00:00:00Z"}"#.to_string(),
        ),
        (200, "{}".to_string()),
    ])
    .await;

    let mut cfg = TailscaleConfig::new("example.ts.net", "cid", "csec");
    cfg.api_base = base;
    let provider = TailscaleSaasProvider::new(cfg).expect("provider");

    let key = provider
        .mint_node_auth_key(NodeRole::Worker, 3600, "test")
        .await
        .expect("mint");
    assert_eq!(key.id, "k-1");
    assert_eq!(key.key, "tskey-auth-xyz");
    assert_eq!(key.tags, vec![TAG_NODE]);

    let policy = TailnetPolicy::build(&PolicyInput::default()).expect("policy");
    provider.apply_acl_policy(&policy).await.expect("apply acl");
}

#[tokio::test]
async fn headscale_provider_mints_preauth_and_lists_nodes() {
    let base = spawn_one_shot_http_server(vec![
        (
            200,
            r#"{"preAuthKey":{"id":"7","key":"hskey-123","expiration":"2030-01-01T00:00:00Z"}}"#
                .to_string(),
        ),
        (
            200,
            r#"{"nodes":[{"id":"1","givenName":"cp-1","ipAddresses":["100.64.0.1"],"forcedTags":["tag:groupcloud-cp"]}]}"#
                .to_string(),
        ),
    ])
    .await;

    let provider = HeadscaleProvider::new(HeadscaleConfig {
        api_base: base.clone(),
        login_server: base,
        api_key: "hs-secret".to_string(),
        user: "groupcloud".to_string(),
    })
    .expect("provider");

    let key = provider
        .mint_node_auth_key(NodeRole::ControlPlane, 3600, "cp")
        .await
        .expect("mint");
    assert_eq!(key.id, "7");
    assert_eq!(key.key, "hskey-123");
    assert_eq!(key.tags, vec![TAG_CP]);
    assert!(key.login_server.is_some());

    let devices = provider.list_devices().await.expect("list");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].name, "cp-1");
    assert_eq!(devices[0].addresses, vec!["100.64.0.1"]);
}
