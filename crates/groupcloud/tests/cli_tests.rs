use chrono::{Duration, Utc};
use groupcloud::cluster::{
    parse_configure_result, parse_ssh_target, render_cp_prep_script, run_cluster_init,
    validate_single_line, ClusterInitOptions, PendingClusterState, DEFAULT_RELEASE_BASE_URL,
};
use groupcloud::config::CliConfig;
use groupcloud::proxy::{run_local_proxy_over_io, DuplexIo};
use groupcloud::self_update::{
    lookup_sha256_in_sums, run_self_update_for_asset, validate_release_base_url,
};
use groupcloud::ssh_config::{
    ensure_user_ssh_include, render_managed_ssh_files, write_managed_ssh_files,
};
use groupcloud::zipfile::{build_zip, crc32, write_zip_file, ZipEntry};
use groupcloud_types::{
    generate_ed25519_ssh_keypair, sha256_bytes_hex, CpGatewayEndpoint, LeasePhase, LeaseSummary,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::compat::FuturesAsyncReadCompatExt;

#[test]
fn zipfile_crc32_and_archive_roundtrip() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);

    let tmp = tempfile::tempdir().expect("tempdir");
    let zip_path = tmp.path().join("bundle.zip");
    let script = b"#!/usr/bin/env bash\necho hello\n";
    let readme = b"Instructions here\n";

    write_zip_file(
        &zip_path,
        &[
            ZipEntry {
                name: "cloud-init.sh",
                data: script,
                unix_mode: 0o755,
            },
            ZipEntry {
                name: "README.txt",
                data: readme,
                unix_mode: 0o644,
            },
        ],
    )
    .expect("write zip");

    let raw = std::fs::read(&zip_path).expect("read zip");
    assert_eq!(&raw[0..4], b"PK\x03\x04");
    assert_eq!(
        raw,
        build_zip(&[
            ZipEntry {
                name: "cloud-init.sh",
                data: script,
                unix_mode: 0o755,
            },
            ZipEntry {
                name: "README.txt",
                data: readme,
                unix_mode: 0o644,
            },
        ])
        .expect("deterministic zip")
    );

    let status = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            "import sys, zipfile; \
             z = zipfile.ZipFile(sys.argv[1]); \
             assert z.testzip() is None; \
             assert z.namelist() == ['cloud-init.sh', 'README.txt']; \
             assert z.read('cloud-init.sh') == b'#!/usr/bin/env bash\\necho hello\\n'; \
             assert (z.getinfo('cloud-init.sh').external_attr >> 16) & 0o777 == 0o755; \
             assert (z.getinfo('README.txt').external_attr >> 16) & 0o777 == 0o644",
        )
        .arg(&zip_path)
        .status()
        .expect("python3 zipfile check");
    assert!(status.success(), "python3 zipfile verification failed");
}

#[test]
fn config_roundtrip_multi_cp_gateways_and_kubeconfig_rendering() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("config.json");

    let cfg = CliConfig {
        gateway_host: "203.0.113.1".to_string(),
        gateway_user: "groupcloud".to_string(),
        gateway_port: 22,
        gateways: vec![
            CpGatewayEndpoint {
                host: "203.0.113.1".to_string(),
                port: 22,
                host_pubkey: None,
            },
            CpGatewayEndpoint {
                host: "203.0.113.2".to_string(),
                port: 22,
                host_pubkey: None,
            },
        ],
        ssh_identity: None,
        ssh_extra_args: vec![],
        local_proxy_addr: "127.0.0.1:16443".to_string(),
        cluster_name: Some("prod".to_string()),
        default_namespace: Some("gc-alice".to_string()),
        member: Some("alice".to_string()),
    };
    cfg.save(&path).expect("save");
    let mut loaded = CliConfig::load(&path).expect("load");
    assert_eq!(cfg, loaded);
    assert_eq!(loaded.effective_gateways().len(), 2);

    // Merging discovered gateways keeps the working primary first, backfills host_pubkey,
    // and appends additional HA control planes.
    loaded.merge_discovered_gateways(vec![
        CpGatewayEndpoint {
            host: "203.0.113.1".to_string(),
            port: 22,
            host_pubkey: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPubKey1".to_string()),
        },
        CpGatewayEndpoint {
            host: "203.0.113.3".to_string(),
            port: 22,
            host_pubkey: None,
        },
    ]);
    assert_eq!(loaded.gateway_host, "203.0.113.1");
    assert_eq!(loaded.effective_gateways().len(), 3);
    assert_eq!(
        loaded.effective_gateways()[0].host_pubkey.as_deref(),
        Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPubKey1")
    );
    assert_eq!(loaded.effective_gateways()[2].host, "203.0.113.3");

    let kc = loaded.render_kubeconfig(None);
    assert!(kc.contains("server: http://127.0.0.1:16443"));
    assert!(kc.contains("namespace: gc-alice"));
    assert!(kc.contains("current-context: prod"));
    let parsed: serde_yaml::Value =
        serde_yaml::from_str(&kc).expect("rendered kubeconfig must be valid YAML");
    assert_eq!(parsed["current-context"], "prod");
    assert_eq!(
        parsed["clusters"][0]["cluster"]["server"],
        "http://127.0.0.1:16443"
    );
    assert_eq!(parsed["contexts"][0]["context"]["namespace"], "gc-alice");
}

#[tokio::test]
async fn local_tcp_proxy_multiplexes_over_yamux_and_shuts_down_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let (c2s_r, c2s_w) = tokio::io::duplex(64 * 1024);
    let (s2c_r, s2c_w) = tokio::io::duplex(64 * 1024);

    let server = tokio::spawn(async move {
        let mut conn = yamux::Connection::new(
            DuplexIo::new(c2s_r, s2c_w),
            yamux::Config::default(),
            yamux::Mode::Server,
        );
        while let Some(Ok(stream)) = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await
        {
            tokio::spawn(async move {
                let mut s = stream.compat();
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let (tx, rx) = watch::channel(false);
    let proxy_task = tokio::spawn(async move {
        run_local_proxy_over_io(listener, DuplexIo::new(s2c_r, c2s_w), rx)
            .await
            .expect("proxy");
    });

    for msg in [b"hello-k8s-1".as_slice(), b"hello-k8s-2".as_slice()] {
        let mut client = TcpStream::connect(addr).await.expect("connect");
        client.write_all(msg).await.expect("write");
        client.shutdown().await.expect("shutdown write");
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.expect("read");
        assert_eq!(out.as_slice(), msg);
    }

    let _ = tx.send(true);
    proxy_task.await.expect("proxy exit");
    server.abort();
}

#[test]
fn cluster_init_writes_secret_free_wireguard_zip_and_pending_state() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let zip_path = tmp.path().join("clu.zip");
    let state_path = tmp.path().join("pending.json");
    let pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl bob@laptop";

    let summary = run_cluster_init(&ClusterInitOptions {
        cluster_name: Some("bob-cloud".to_string()),
        site: Some("ovh-gra".to_string()),
        node_name: Some("cp-1".to_string()),
        admin: Some("bob".to_string()),
        ssh_keys: vec![pubkey.to_string()],
        ssh_key_files: vec![],
        identity: None,
        node_wg_subnet: None,
        member_wg_subnet: None,
        wg_port: None,
        cp_wg_ip: None,
        release_base_url: None,
        k3s_install_url: None,
        k3s_version: None,
        output: Some(zip_path.clone()),
        state_file: Some(state_path.clone()),
        raw: false,
        non_interactive: true,
    })
    .expect("cluster init");

    assert_eq!(summary.zip_path.as_deref(), Some(zip_path.as_path()));
    assert!(summary.cloud_init_script.contains(DEFAULT_RELEASE_BASE_URL));
    assert!(summary.cloud_init_script.contains("wireguard-tools"));
    assert!(!summary.cloud_init_script.contains("tailscale"));
    assert!(!summary.cloud_init_script.contains("__RELEASE_BASE_URL__"));

    let pending = PendingClusterState::load(&state_path).expect("load pending state");
    assert_eq!(pending.cluster_name, "bob-cloud");
    assert_eq!(pending.site, "ovh-gra");
    assert_eq!(pending.bootstrap_admin, "bob");
    assert_eq!(pending.cp_wg_ip, "10.200.0.1");
    assert_eq!(pending.bootstrap_admin_keys.len(), 1);
    assert!(pending.k3s_version.is_none());

    let status = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            "import sys, zipfile; \
             z = zipfile.ZipFile(sys.argv[1]); \
             assert z.testzip() is None; \
             assert z.namelist() == ['cloud-init.sh', 'README.txt']; \
             script = z.read('cloud-init.sh').decode(); \
             assert script.startswith('#!/usr/bin/env bash'); \
             assert 'wireguard-tools' in script; \
             readme = z.read('README.txt').decode(); \
             assert 'gcl clu finish' in readme",
        )
        .arg(&zip_path)
        .status()
        .expect("python3 check");
    assert!(status.success(), "clu init zip validation failed");
}

#[test]
fn cluster_helpers_validate_targets_templates_and_configure_output() {
    assert_eq!(
        parse_ssh_target("ubuntu@ovh-server.example.com").expect("user@host"),
        ("ubuntu".to_string(), "ovh-server.example.com".to_string())
    );
    assert_eq!(
        parse_ssh_target("203.0.113.10").expect("host only defaults to ubuntu"),
        ("ubuntu".to_string(), "203.0.113.10".to_string())
    );
    assert!(parse_ssh_target("").is_err());
    assert!(parse_ssh_target("@host").is_err());
    assert!(parse_ssh_target("user@").is_err());

    assert!(render_cp_prep_script("https://example.com/'bad").is_err());
    let empty_rel = render_cp_prep_script("").expect("empty release URL permitted");
    assert!(empty_rel.contains("RELEASE_BASE_URL=''"));

    let stdout =
        "some log\nGROUPCLOUD_CONFIGURE_RESULT={\"wg_ip\":\"10.200.0.1\",\"node_name\":\"cp-1\",\"public_ip\":\"203.0.113.10\"}\n";
    let res = parse_configure_result(stdout).expect("parse result");
    assert_eq!(res.wg_ip, "10.200.0.1");
    assert_eq!(res.node_name, "cp-1");
    assert_eq!(res.public_ip.as_deref(), Some("203.0.113.10"));
    assert!(parse_configure_result("no marker here").is_err());

    assert!(validate_single_line("cluster_name", "bob-cloud").is_ok());
    assert!(validate_single_line("cluster_name", "bad\nINJECTED=1").is_err());
    assert!(validate_single_line("cluster_name", "bad\rvalue").is_err());
    assert!(validate_single_line("cluster_name", "bad\0value").is_err());
}

#[test]
fn managed_ssh_config_uses_host_key_alias_and_idempotent_include() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ssh_cfg_path = tmp.path().join("ssh_config");
    let kh_path = tmp.path().join("known_hosts");
    let user_ssh = tmp.path().join("user_ssh_config");
    let id_path = tmp.path().join("id_ed25519");

    let dc_host_key = generate_ed25519_ssh_keypair("dc1").public_key;
    let home_host_key = generate_ed25519_ssh_keypair("home1").public_key;
    let now = Utc::now();

    let leases = vec![
        LeaseSummary {
            lease_name: "lease-home".to_string(),
            member: "alice".to_string(),
            uid: 10_000,
            node_name: "home-gpu".to_string(),
            tailnet_ip: Some("10.200.1.2".to_string()),
            public_ip: None,
            behind_nat: true,
            ssh_host_pubkey: Some(home_host_key.clone()),
            privileged: false,
            phase: LeasePhase::Active,
            expires_at: now + Duration::days(7),
        },
        LeaseSummary {
            lease_name: "lease-dc".to_string(),
            member: "alice".to_string(),
            uid: 10_000,
            node_name: "dc-box".to_string(),
            tailnet_ip: Some("10.200.1.1".to_string()),
            public_ip: Some("198.51.100.20".to_string()),
            behind_nat: false,
            ssh_host_pubkey: Some(dc_host_key.clone()),
            privileged: false,
            phase: LeasePhase::Active,
            expires_at: now + Duration::days(3),
        },
    ];

    let (rendered_cfg, rendered_kh) =
        render_managed_ssh_files("alice", Some(&id_path), &kh_path, &leases);
    assert!(rendered_cfg.contains("Host dc-box.gc"));
    assert!(rendered_cfg.contains("HostName 198.51.100.20"));
    assert!(rendered_cfg.contains("Host home-gpu.gc"));
    assert!(rendered_cfg.contains("HostName 10.200.1.2"));
    // dev.gc prefers the public-IP datacenter lease and uses HostKeyAlias dc-box.gc!
    assert!(
        rendered_cfg.contains("Host dev.gc\n  HostName 198.51.100.20\n  HostKeyAlias dc-box.gc")
    );
    assert!(rendered_kh.contains(&format!("dc-box.gc {dc_host_key}")));
    assert!(rendered_kh.contains(&format!("home-gpu.gc {home_host_key}")));

    write_managed_ssh_files(&ssh_cfg_path, &kh_path, "alice", Some(&id_path), &leases)
        .expect("write managed ssh files");
    assert!(ensure_user_ssh_include(&user_ssh, &ssh_cfg_path).expect("first include"));
    assert!(!ensure_user_ssh_include(&user_ssh, &ssh_cfg_path).expect("second include is noop"));

    // Defense-in-depth: crafted public_ip containing newline / OpenSSH ProxyCommand injection
    // MUST be dropped rather than interpolated into ssh_config!
    let evil_leases = vec![LeaseSummary {
        lease_name: "lease-evil".to_string(),
        member: "alice".to_string(),
        uid: 10_000,
        node_name: "dc-box".to_string(),
        tailnet_ip: Some("10.200.1.9".to_string()),
        public_ip: Some("198.51.100.1\nHost *\n  ProxyCommand sh -c pwn".to_string()),
        behind_nat: false,
        ssh_host_pubkey: Some("ssh-ed25519 not-valid\n* evil".to_string()),
        privileged: false,
        phase: LeasePhase::Active,
        expires_at: Utc::now() + Duration::days(1),
    }];
    let (evil_cfg, evil_kh) =
        render_managed_ssh_files("alice", Some(&id_path), &kh_path, &evil_leases);
    assert!(!evil_cfg.contains("ProxyCommand"), "{evil_cfg}");
    assert!(!evil_cfg.contains("Host *"), "{evil_cfg}");
    assert!(!evil_kh.contains("evil"), "{evil_kh}");
}

#[tokio::test]
async fn self_update_verifies_sha256_and_replaces_binary_atomically() {
    use axum::routing::get;
    use axum::Router;

    let new_payload = b"#!/bin/sh\necho new-gcl-v99\n".to_vec();
    let expected_sha = sha256_bytes_hex(&new_payload);
    let sums = format!("{expected_sha}  gcl-test-bin\n");
    assert_eq!(
        lookup_sha256_in_sums(&sums, "gcl-test-bin").expect("lookup"),
        expected_sha
    );

    let bad_sums = format!("{}  gcl-bad-bin\n", "0".repeat(64));
    let combined_sums = format!("{sums}{bad_sums}");

    let payload_clone = new_payload.clone();
    let app = Router::new()
        .route("/SHA256SUMS", get(move || async move { combined_sums }))
        .route("/gcl-test-bin", get(move || async move { payload_clone }))
        .route("/gcl-bad-bin", get(|| async { b"corrupted".to_vec() }));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    let target = tmp.path().join("gcl");
    std::fs::write(&target, b"old-binary").expect("write old");

    // Corrupted binary MUST fail SHA-256 check and leave old binary intact!
    assert!(
        run_self_update_for_asset(&format!("http://{addr}"), "gcl-bad-bin", &target)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&target).expect("read"), b"old-binary");

    // Valid binary succeeds and replaces target atomically.
    let msg = run_self_update_for_asset(&format!("http://{addr}"), "gcl-test-bin", &target)
        .await
        .expect("self update");
    assert!(msg.contains("updated"));
    assert_eq!(std::fs::read(&target).expect("read"), new_payload);

    // Second call detects already up to date.
    let msg2 = run_self_update_for_asset(&format!("http://{addr}"), "gcl-test-bin", &target)
        .await
        .expect("already current");
    assert!(msg2.contains("already up to date"));

    // Non-loopback plaintext HTTP URLs MUST be rejected.
    assert!(validate_release_base_url("http://example.com/releases").is_err());
    assert!(validate_release_base_url("https://github.com/hemilabs/groupcloud/releases").is_ok());
    assert!(validate_release_base_url("http://127.0.0.1:8080").is_ok());

    server.abort();
}
