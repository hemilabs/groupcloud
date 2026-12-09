use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine;
use chrono::{Duration, Utc};
use groupcloud_agent::os::{parse_wg_latest_handshakes, MockSystemBackend};
use groupcloud_agent::reconciler::LeaseReconciler;
use groupcloud_types::{
    generate_wg_keypair, sha256_bytes_hex, AgentLeaseSpec, AgentSyncResponse, NodeRole,
    WgInterfaceConfig, WgPeerConfig,
};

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

#[test]
fn worker_lease_lifecycle_and_offline_expiry_across_restart() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_path = tmp.path().join("leases.json");
    let backend = Arc::new(MockSystemBackend::new());
    let now = Utc::now();

    let mut rec = LeaseReconciler::new(
        NodeRole::Worker,
        "100.64.0.10".to_string(),
        cache_path.clone(),
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("new reconciler");

    // 1. Server delivers one active non-root lease for bob (expires in 1 hour).
    let resp = AgentSyncResponse {
        server_time: now,
        role: NodeRole::Worker,
        tailnet_ip: "100.64.0.10".to_string(),
        public_ssh_enabled: false,
        desired_leases: vec![AgentLeaseSpec {
            lease_name: "lease-bob-1".to_string(),
            username: "bob".to_string(),
            uid: 10_001,
            privileged: false,
            ssh_public_keys: vec![make_ed25519_key(2)],
            expires_at: now + Duration::hours(1),
        }],
        admin_ssh_keys: vec![make_ed25519_key(1)],
        wg_config: None,
        target_agent_version: None,
        target_agent_url: None,
        target_agent_sha256: None,
        target_k3s_version: None,
    };
    let directives = rec.reconcile_from_server(&resp, now).expect("reconcile");
    assert!(directives.agent_upgrade.is_none());
    assert!(directives.k3s_upgrade.is_none());

    let snap = backend.snapshot();
    assert!(snap.sshd_running);
    assert!(!snap.public_ssh_nft_open);
    let dropin = snap.sshd_dropin.expect("dropin");
    assert!(dropin.contains("ListenAddress 100.64.0.10"));
    assert!(dropin.contains("AllowUsers bob"));
    assert_eq!(snap.users["bob"].uid, 10_001);
    assert!(!snap.users["bob"].privileged);
    // Worker must NOT sync CP admin keys.
    assert_eq!(snap.cp_admin_keys, Vec::<String>::new());

    // 2. Simulate agent restart while completely disconnected from the control plane.
    drop(rec);
    let mut rec_restarted = LeaseReconciler::new(
        NodeRole::Worker,
        "100.64.0.10".to_string(),
        cache_path,
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("restarted reconciler");
    assert_eq!(rec_restarted.active_lease_names(), vec!["lease-bob-1"]);

    // Before expiry: nothing wiped.
    let early = rec_restarted
        .enforce_offline_expiry(now + Duration::minutes(30))
        .expect("early check");
    assert_eq!(early, Vec::<String>::new());

    // Past expiry (still offline!): bob is wiped and worker sshd is stopped!
    let expired = rec_restarted
        .enforce_offline_expiry(now + Duration::hours(2))
        .expect("expired check");
    assert_eq!(expired, vec!["lease-bob-1"]);
    assert_eq!(rec_restarted.cleaned_lease_names(), vec!["lease-bob-1"]);

    let snap_after = backend.snapshot();
    assert!(!snap_after.users.contains_key("bob"));
    assert!(snap_after.removed_users.contains(&"bob".to_string()));
    assert!(!snap_after.sshd_running);
    assert!(snap_after.sshd_dropin.is_none());
}

#[test]
fn control_plane_keeps_sshd_always_on_and_syncs_gc_admin_keys() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_path = tmp.path().join("leases.json");
    let backend = Arc::new(MockSystemBackend::new());
    let now = Utc::now();

    let mut rec = LeaseReconciler::new(
        NodeRole::ControlPlane,
        "100.64.0.1".to_string(),
        cache_path,
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("reconciler");

    let admin_key = make_ed25519_key(1);
    let resp = AgentSyncResponse {
        server_time: now,
        role: NodeRole::ControlPlane,
        tailnet_ip: "100.64.0.1".to_string(),
        public_ssh_enabled: true,
        desired_leases: vec![],
        admin_ssh_keys: vec![admin_key.clone()],
        wg_config: None,
        target_agent_version: None,
        target_agent_url: None,
        target_agent_sha256: None,
        target_k3s_version: None,
    };
    rec.reconcile_from_server(&resp, now).expect("reconcile");

    let snap = backend.snapshot();
    assert!(snap.sshd_running);
    assert!(snap
        .sshd_dropin
        .expect("cp dropin")
        .contains("AllowUsers groupcloud gc-admin"));
    assert_eq!(snap.cp_admin_keys, vec![admin_key]);

    // An empty admin key list must NOT wipe static recovery keys.
    let empty_resp = AgentSyncResponse {
        admin_ssh_keys: vec![],
        ..resp
    };
    rec.reconcile_from_server(&empty_resp, now)
        .expect("reconcile empty");
    assert_eq!(backend.snapshot().cp_admin_keys.len(), 1);
}

#[test]
fn agent_upgrade_verifies_sha256() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let backend = Arc::new(MockSystemBackend::new());
    let mut rec = LeaseReconciler::new(
        NodeRole::Worker,
        "100.64.0.10".to_string(),
        tmp.path().join("leases.json"),
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("reconciler");

    let payload = b"new-verified-binary";
    let sha = sha256_bytes_hex(payload);
    let resp = AgentSyncResponse {
        server_time: Utc::now(),
        role: NodeRole::Worker,
        tailnet_ip: "100.64.0.10".to_string(),
        public_ssh_enabled: false,
        desired_leases: vec![],
        admin_ssh_keys: vec![],
        wg_config: None,
        target_agent_version: Some("0.2.0".to_string()),
        target_agent_url: Some("http://100.64.0.1:8443/agent/binary/x86_64".to_string()),
        target_agent_sha256: Some(sha.clone()),
        target_k3s_version: None,
    };
    let directives = rec
        .reconcile_from_server(&resp, Utc::now())
        .expect("reconcile");
    let directive = directives.agent_upgrade.expect("upgrade directive");
    assert!(directives.k3s_upgrade.is_none());
    assert_eq!(directive.target_version, "0.2.0");

    // Corrupted binary must fail SHA-256 verification.
    assert!(rec.apply_upgrade(b"corrupted", &directive.sha256).is_err());
    // Matching binary succeeds.
    rec.apply_upgrade(payload, &directive.sha256)
        .expect("verified upgrade");
    assert_eq!(backend.snapshot().upgraded_sha256, Some(sha));
}

#[test]
fn mock_backend_and_reconciler_report_reboot_required() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let backend = Arc::new(MockSystemBackend::new());
    let rec = LeaseReconciler::new(
        NodeRole::Worker,
        "100.64.0.10".to_string(),
        tmp.path().join("leases.json"),
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("reconciler");

    assert!(!rec.reboot_required());
    backend.set_reboot_required(true);
    assert!(rec.reboot_required());
    assert!(backend.snapshot().reboot_required);
    backend.set_reboot_required(false);
    assert!(!rec.reboot_required());
}

#[test]
fn k3s_upgrade_directive_and_mock_backend_application() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let backend = Arc::new(MockSystemBackend::new());
    let mut rec = LeaseReconciler::new(
        NodeRole::Worker,
        "100.64.0.10".to_string(),
        tmp.path().join("leases.json"),
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("reconciler");

    rec.set_current_k3s_version(Some("k3s version v1.31.4+k3s1 (56c3b642)".to_string()));

    // Matching target k3s version produces no k3s upgrade directive.
    let same_resp = AgentSyncResponse {
        server_time: Utc::now(),
        role: NodeRole::Worker,
        tailnet_ip: "100.64.0.10".to_string(),
        public_ssh_enabled: false,
        desired_leases: vec![],
        admin_ssh_keys: vec![],
        wg_config: None,
        target_agent_version: None,
        target_agent_url: None,
        target_agent_sha256: None,
        target_k3s_version: Some("v1.31.4+k3s1".to_string()),
    };
    let d_same = rec
        .reconcile_from_server(&same_resp, Utc::now())
        .expect("reconcile same");
    assert!(d_same.k3s_upgrade.is_none());

    // Differing target k3s version emits K3sUpgradeDirective.
    let upgrade_resp = AgentSyncResponse {
        target_k3s_version: Some("v1.32.1+k3s1".to_string()),
        ..same_resp
    };
    let d_up = rec
        .reconcile_from_server(&upgrade_resp, Utc::now())
        .expect("reconcile upgrade");
    let k3s_dir = d_up.k3s_upgrade.expect("k3s upgrade directive");
    assert_eq!(k3s_dir.target_version, "v1.32.1+k3s1");

    // Invalid version or URL must be rejected.
    assert!(rec
        .apply_k3s_upgrade("v1.32.1; evil", "https://get.k3s.io")
        .is_err());
    assert!(rec
        .apply_k3s_upgrade(&k3s_dir.target_version, "file:///etc/passwd")
        .is_err());

    // Valid k3s upgrade records target version and URL in MockSystemBackend.
    rec.apply_k3s_upgrade(&k3s_dir.target_version, "https://get.k3s.io")
        .expect("apply k3s upgrade");
    let snap = backend.snapshot();
    assert_eq!(snap.upgraded_k3s_version.as_deref(), Some("v1.32.1+k3s1"));
    assert_eq!(
        snap.upgraded_k3s_install_url.as_deref(),
        Some("https://get.k3s.io")
    );
}

#[test]
fn public_worker_opens_and_closes_public_ssh_and_nftables_on_lease_and_offline_expiry() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_path = tmp.path().join("leases.json");
    let backend = Arc::new(MockSystemBackend::new());
    let now = Utc::now();

    let mut rec = LeaseReconciler::new(
        NodeRole::Worker,
        "10.200.1.5".to_string(),
        cache_path,
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("reconciler");

    let resp = AgentSyncResponse {
        server_time: now,
        role: NodeRole::Worker,
        tailnet_ip: "10.200.1.5".to_string(),
        public_ssh_enabled: true,
        desired_leases: vec![AgentLeaseSpec {
            lease_name: "lease-alice-1".to_string(),
            username: "alice".to_string(),
            uid: 10_000,
            privileged: false,
            ssh_public_keys: vec![make_ed25519_key(1)],
            expires_at: now + Duration::hours(1),
        }],
        admin_ssh_keys: vec![],
        wg_config: None,
        target_agent_version: None,
        target_agent_url: None,
        target_agent_sha256: None,
        target_k3s_version: None,
    };
    rec.reconcile_from_server(&resp, now).expect("reconcile");
    let snap = backend.snapshot();
    assert!(snap.sshd_running);
    assert!(snap.public_ssh_nft_open);
    assert!(snap
        .sshd_dropin
        .expect("dropin")
        .contains("ListenAddress 0.0.0.0"));

    // Offline expiry MUST close BOTH sshd and public nftables TCP/22!
    let expired = rec
        .enforce_offline_expiry(now + Duration::hours(2))
        .expect("offline expiry");
    assert_eq!(expired, vec!["lease-alice-1"]);
    let snap_after = backend.snapshot();
    assert!(!snap_after.sshd_running);
    assert!(!snap_after.public_ssh_nft_open);
}

#[test]
fn wireguard_reconcile_cp_relay_failover_and_member_seen_reporting() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let backend = Arc::new(MockSystemBackend::new());
    let now = Utc::now();

    let cp1_k = generate_wg_keypair().public_key;
    let cp2_k = generate_wg_keypair().public_key;
    let member_k = generate_wg_keypair().public_key;

    let mut rec = LeaseReconciler::new(
        NodeRole::Worker,
        "10.200.1.10".to_string(),
        tmp.path().join("leases.json"),
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("reconciler");

    let wg_cfg = WgInterfaceConfig {
        wg_ip: "10.200.1.10".to_string(),
        listen_port: 51820,
        peers: vec![
            WgPeerConfig {
                public_key: cp1_k.clone(),
                allowed_ips: vec![
                    "10.200.0.1/32".to_string(),
                    "10.200.1.11/32".to_string(),
                    "10.201.0.0/16".to_string(),
                ],
                endpoint: Some("203.0.113.1:51820".to_string()),
                persistent_keepalive_secs: Some(25),
                is_control_plane: true,
                is_member_peer: false,
            },
            WgPeerConfig {
                public_key: cp2_k.clone(),
                allowed_ips: vec!["10.200.0.2/32".to_string()],
                endpoint: Some("203.0.113.2:51820".to_string()),
                persistent_keepalive_secs: Some(25),
                is_control_plane: true,
                is_member_peer: false,
            },
        ],
        relay_cidrs: vec!["10.200.1.11/32".to_string(), "10.201.0.0/16".to_string()],
        cp_relay_pubkeys: vec![cp1_k.clone(), cp2_k.clone()],
    };

    // Initially CP-1 has a fresh handshake -> relay CIDRs stay on CP-1.
    let mut hs = BTreeMap::new();
    hs.insert(cp1_k.clone(), now.timestamp() - 5);
    hs.insert(cp2_k.clone(), now.timestamp() - 5);
    backend.set_wg_handshakes(hs);

    let resp = AgentSyncResponse {
        server_time: now,
        role: NodeRole::Worker,
        tailnet_ip: "10.200.1.10".to_string(),
        public_ssh_enabled: false,
        desired_leases: vec![],
        admin_ssh_keys: vec![],
        wg_config: Some(wg_cfg),
        target_agent_version: None,
        target_agent_url: None,
        target_agent_sha256: None,
        target_k3s_version: None,
    };
    rec.reconcile_from_server(&resp, now).expect("reconcile");
    let snap = backend.snapshot().wg_config.expect("wg applied");
    assert!(snap
        .peers
        .iter()
        .find(|p| p.public_key == cp1_k)
        .expect("cp1")
        .allowed_ips
        .contains(&"10.200.1.11/32".to_string()));

    // Normal 120s WireGuard rekey window (< 210s threshold) MUST NOT cause flapping!
    let mut hs_rekey = BTreeMap::new();
    hs_rekey.insert(cp1_k.clone(), now.timestamp() - 125);
    hs_rekey.insert(cp2_k.clone(), now.timestamp() - 3);
    backend.set_wg_handshakes(hs_rekey);
    assert_eq!(rec.reconcile_wg_relay_failover(now).expect("no flap"), None);

    // CP-1 goes silent (handshake > 210s old) while CP-2 is fresh -> offline watchdog fails over!
    let mut hs_fail = BTreeMap::new();
    hs_fail.insert(cp1_k.clone(), now.timestamp() - 240);
    hs_fail.insert(cp2_k.clone(), now.timestamp() - 3);
    backend.set_wg_handshakes(hs_fail);

    let switched = rec
        .reconcile_wg_relay_failover(now)
        .expect("failover watchdog");
    assert_eq!(switched.as_deref(), Some(cp2_k.as_str()));

    // Once on CP-2, stay sticky on CP-2 even if CP-1 comes back fresh (prevents flap storms).
    let mut hs_both_fresh = BTreeMap::new();
    hs_both_fresh.insert(cp1_k.clone(), now.timestamp() - 2);
    hs_both_fresh.insert(cp2_k.clone(), now.timestamp() - 10);
    backend.set_wg_handshakes(hs_both_fresh);
    assert_eq!(
        rec.reconcile_wg_relay_failover(now).expect("sticky on cp2"),
        None
    );

    let snap2 = backend.snapshot().wg_config.expect("wg failed over");
    assert!(!snap2
        .peers
        .iter()
        .find(|p| p.public_key == cp1_k)
        .expect("cp1")
        .allowed_ips
        .contains(&"10.200.1.11/32".to_string()));
    assert!(snap2
        .peers
        .iter()
        .find(|p| p.public_key == cp2_k)
        .expect("cp2")
        .allowed_ips
        .contains(&"10.200.1.11/32".to_string()));

    // Verify `wg show latest-handshakes` parser and CP member seen_member_wg_keys reporting.
    let parsed = parse_wg_latest_handshakes(&format!("{member_k}\t{}\n", now.timestamp() - 10));
    assert_eq!(parsed.get(&member_k), Some(&(now.timestamp() - 10)));

    let mut cp_rec = LeaseReconciler::new(
        NodeRole::ControlPlane,
        "10.200.0.1".to_string(),
        tmp.path().join("cp-leases.json"),
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("cp reconciler");
    backend.set_wg_handshakes(parsed);
    let cp_resp = AgentSyncResponse {
        server_time: now,
        role: NodeRole::ControlPlane,
        tailnet_ip: "10.200.0.1".to_string(),
        public_ssh_enabled: true,
        desired_leases: vec![],
        admin_ssh_keys: vec![],
        wg_config: Some(WgInterfaceConfig {
            wg_ip: "10.200.0.1".to_string(),
            listen_port: 51820,
            peers: vec![WgPeerConfig {
                public_key: member_k.clone(),
                allowed_ips: vec!["10.201.0.1/32".to_string()],
                endpoint: None,
                persistent_keepalive_secs: None,
                is_control_plane: false,
                is_member_peer: true,
            }],
            relay_cidrs: vec![],
            cp_relay_pubkeys: vec![],
        }),
        target_agent_version: None,
        target_agent_url: None,
        target_agent_sha256: None,
        target_k3s_version: None,
    };
    cp_rec
        .reconcile_from_server(&cp_resp, now)
        .expect("cp sync");
    assert_eq!(cp_rec.seen_member_wg_keys(now), vec![member_k]);
}

#[test]
fn offline_expiry_downgrades_sudoers_when_privileged_lease_expires_before_unprivileged_lease() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let backend = Arc::new(MockSystemBackend::default());
    let mut rec = LeaseReconciler::new(
        NodeRole::Worker,
        "10.200.1.50".to_string(),
        tmp.path().join("leases.json"),
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("reconciler");

    let now = Utc::now();
    let resp = AgentSyncResponse {
        server_time: now,
        role: NodeRole::Worker,
        tailnet_ip: "10.200.1.50".to_string(),
        public_ssh_enabled: true,
        desired_leases: vec![
            AgentLeaseSpec {
                lease_name: "lease-alice-admin".to_string(),
                username: "alice".to_string(),
                uid: 10_000,
                privileged: true,
                ssh_public_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey".to_string()],
                expires_at: now + Duration::hours(1),
            },
            AgentLeaseSpec {
                lease_name: "lease-alice-dev".to_string(),
                username: "alice".to_string(),
                uid: 10_000,
                privileged: false,
                ssh_public_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey".to_string()],
                expires_at: now + Duration::hours(24),
            },
        ],
        admin_ssh_keys: vec![],
        wg_config: None,
        target_agent_version: None,
        target_agent_url: None,
        target_agent_sha256: None,
        target_k3s_version: None,
    };
    rec.reconcile_from_server(&resp, now).expect("reconcile");
    assert!(
        backend
            .snapshot()
            .users
            .get("alice")
            .expect("alice")
            .privileged
    );

    // Offline 2 hours later: privileged lease expired, unprivileged lease still active.
    // Alice stays on the box, but sudoers (privileged=true) MUST be stripped offline!
    let expired = rec
        .enforce_offline_expiry(now + Duration::hours(2))
        .expect("offline expiry");
    assert_eq!(expired, vec!["lease-alice-admin".to_string()]);
    let snap = backend.snapshot();
    assert!(snap.users.contains_key("alice"));
    assert!(
        !snap.users.get("alice").expect("alice").privileged,
        "sudoers privilege must be removed offline when privileged lease expires"
    );
}

#[test]
fn wireguard_sync_error_never_blocks_lease_revocation_cleanup() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let backend = Arc::new(MockSystemBackend::default());
    let mut rec = LeaseReconciler::new(
        NodeRole::Worker,
        "10.200.1.60".to_string(),
        tmp.path().join("leases.json"),
        "0.1.0".to_string(),
        backend.clone(),
    )
    .expect("reconciler");

    let now = Utc::now();
    let active_resp = AgentSyncResponse {
        server_time: now,
        role: NodeRole::Worker,
        tailnet_ip: "10.200.1.60".to_string(),
        public_ssh_enabled: true,
        desired_leases: vec![AgentLeaseSpec {
            lease_name: "lease-bob-1".to_string(),
            username: "bob".to_string(),
            uid: 10_001,
            privileged: false,
            ssh_public_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey".to_string()],
            expires_at: now + Duration::hours(24),
        }],
        admin_ssh_keys: vec![],
        wg_config: Some(WgInterfaceConfig {
            wg_ip: "10.200.1.60".to_string(),
            listen_port: 51820,
            peers: vec![],
            relay_cidrs: vec![],
            cp_relay_pubkeys: vec![],
        }),
        target_agent_version: None,
        target_agent_url: None,
        target_agent_sha256: None,
        target_k3s_version: None,
    };
    rec.reconcile_from_server(&active_resp, now)
        .expect("initial reconcile");
    assert!(backend.snapshot().users.contains_key("bob"));
    assert!(backend.snapshot().sshd_running);
    assert!(backend.snapshot().public_ssh_nft_open);

    // Simulate broken wg0 (wg syncconf error) at the same time bob's lease is revoked!
    backend.set_fail_wg(true);
    let revoked_resp = AgentSyncResponse {
        desired_leases: vec![],
        ..active_resp
    };
    rec.reconcile_from_server(&revoked_resp, now + Duration::seconds(10))
        .expect("lease revocation must still succeed despite WG failure");
    let snap = backend.snapshot();
    assert!(!snap.users.contains_key("bob"));
    assert!(!snap.sshd_running);
    assert!(!snap.public_ssh_nft_open);
}
