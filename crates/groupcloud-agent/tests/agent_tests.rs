use std::sync::Arc;

use base64::Engine;
use chrono::{Duration, Utc};
use groupcloud_agent::os::MockSystemBackend;
use groupcloud_agent::reconciler::LeaseReconciler;
use groupcloud_types::{sha256_bytes_hex, AgentLeaseSpec, AgentSyncResponse, NodeRole};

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
