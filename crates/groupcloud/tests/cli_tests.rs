use groupcloud::config::CliConfig;
use groupcloud::proxy::{run_local_proxy_over_io, DuplexIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::compat::FuturesAsyncReadCompatExt;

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
