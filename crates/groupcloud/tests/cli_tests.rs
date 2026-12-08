use groupcloud::cluster::{
    parse_configure_result, parse_ssh_target, render_cp_prep_script, run_cluster_init,
    validate_single_line, ClusterInitOptions, PendingClusterState, DEFAULT_RELEASE_BASE_URL,
};
use groupcloud::config::CliConfig;
use groupcloud::proxy::{run_local_proxy_over_io, DuplexIo};
use groupcloud::zipfile::{build_zip, crc32, write_zip_file, ZipEntry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::compat::FuturesAsyncReadCompatExt;

#[test]
fn zipfile_crc32_and_archive_roundtrip() {
    // Standard IEEE 802.3 CRC-32 check value for ASCII "123456789".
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

    // Validate full PKZIP compliance using Python's stdlib zipfile module.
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
fn config_roundtrip_and_kubeconfig_rendering() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("config.json");

    let cfg = CliConfig {
        gateway_host: "100.64.0.1".to_string(),
        gateway_user: "groupcloud".to_string(),
        gateway_port: 22,
        ssh_identity: None,
        ssh_extra_args: vec![],
        local_proxy_addr: "127.0.0.1:16443".to_string(),
        cluster_name: Some("prod".to_string()),
        default_namespace: Some("gc-alice".to_string()),
    };
    cfg.save(&path).expect("save");
    let loaded = CliConfig::load(&path).expect("load");
    assert_eq!(cfg, loaded);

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

    // Spawn mock yamux server echoing bytes back on every stream.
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

    // Open two concurrent TCP clients through the local proxy.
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
fn cluster_init_writes_secret_free_zip_and_pending_state() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let zip_path = tmp.path().join("clu.zip");
    let state_path = tmp.path().join("pending.json");
    let pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl bob@laptop";

    let summary = run_cluster_init(&ClusterInitOptions {
        cluster_name: Some("bob-cloud".to_string()),
        site: Some("ovh-gra".to_string()),
        node_name: Some("cp-1".to_string()),
        admin: Some("bob".to_string()),
        email: Some("bob@example.com".to_string()),
        ssh_keys: vec![pubkey.to_string()],
        ssh_key_files: vec![],
        identity: None,
        tailnet_provider: Some("tailscale".to_string()),
        tailnet: Some("bob.ts.net".to_string()),
        unmanaged_tailnet: false,
        tailnet_login_server: None,
        headscale_api_base: None,
        headscale_user: None,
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
    assert!(!summary.cloud_init_script.contains("__RELEASE_BASE_URL__"));
    assert!(!summary.cloud_init_script.contains("tskey"));
    assert!(!summary.cloud_init_script.contains("client_secret"));

    let pending = PendingClusterState::load(&state_path).expect("load pending state");
    assert_eq!(pending.cluster_name, "bob-cloud");
    assert_eq!(pending.site, "ovh-gra");
    assert_eq!(pending.bootstrap_admin, "bob");
    assert_eq!(
        pending.bootstrap_admin_email.as_deref(),
        Some("bob@example.com")
    );
    assert_eq!(pending.bootstrap_admin_keys.len(), 1);
    assert!(
        pending.k3s_version.is_none(),
        "k3s should float upward by default"
    );

    // Verify ZIP integrity and contents via Python's stdlib zipfile module.
    let status = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            "import sys, zipfile; \
             z = zipfile.ZipFile(sys.argv[1]); \
             assert z.testzip() is None; \
             assert z.namelist() == ['cloud-init.sh', 'README.txt']; \
             script = z.read('cloud-init.sh').decode(); \
             assert script.startswith('#!/usr/bin/env bash'); \
             assert 'groupcloud-prep' in script; \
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

    let stdout = "some log\nGROUPCLOUD_CONFIGURE_RESULT={\"tailnet_ip\":\"100.64.0.10\",\"node_name\":\"cp-1\"}\n";
    assert_eq!(
        parse_configure_result(stdout).expect("parse result"),
        ("100.64.0.10".to_string(), "cp-1".to_string())
    );
    assert!(parse_configure_result("no marker here").is_err());

    assert!(validate_single_line("cluster_name", "bob-cloud").is_ok());
    assert!(validate_single_line("cluster_name", "bad\nINJECTED=1").is_err());
    assert!(validate_single_line("cluster_name", "bad\rvalue").is_err());
    assert!(validate_single_line("cluster_name", "bad\0value").is_err());
}
