use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use base64::Engine;
use groupcloud_types::{
    constant_time_eq_hex, decode_invite, ed25519_ssh_keypair_from_seed, encode_invite,
    generate_ed25519_ssh_keypair, generate_secret_token, generate_wg_keypair, sha256_hex,
    validate_device_name, validate_endpoint, validate_ipv4_addr, validate_lease_days,
    validate_member_name, validate_node_name, validate_site_name, validate_ssh_public_key,
    validate_uid, validate_wg_public_key, wg_public_from_private, CpGatewayEndpoint,
    GatewayRequest, GatewayResponse, InvitePayload, JoinToken, Lease, LeaseTarget, ManagedNode,
    Member, MemberInvite, WgPeer, MAX_LEASE_DAYS, MAX_UID, MIN_UID,
};
use kube::CustomResourceExt;

fn make_valid_ed25519_key(comment: &str) -> String {
    let mut wire = Vec::new();
    let alg = b"ssh-ed25519";
    wire.extend_from_slice(&u32::try_from(alg.len()).expect("len").to_be_bytes());
    wire.extend_from_slice(alg);
    let key = [42u8; 32];
    wire.extend_from_slice(&u32::try_from(key.len()).expect("len").to_be_bytes());
    wire.extend_from_slice(&key);
    let b64 = base64::engine::general_purpose::STANDARD.encode(wire);
    if comment.is_empty() {
        format!("ssh-ed25519 {b64}")
    } else {
        format!("ssh-ed25519 {b64} {comment}")
    }
}

#[test]
fn crd_schemas_generate_cleanly() {
    let member_crd = Member::crd();
    assert_eq!(member_crd.spec.group, "groupcloud.io");
    assert_eq!(member_crd.spec.names.kind, "Member");
    assert_eq!(member_crd.spec.scope, "Cluster");

    let token_crd = JoinToken::crd();
    assert_eq!(token_crd.spec.names.kind, "JoinToken");

    let node_crd = ManagedNode::crd();
    assert_eq!(node_crd.spec.names.kind, "ManagedNode");

    let lease_crd = Lease::crd();
    assert_eq!(lease_crd.spec.names.kind, "Lease");

    let invite_crd = MemberInvite::crd();
    assert_eq!(invite_crd.spec.names.kind, "MemberInvite");

    let wg_peer_crd = WgPeer::crd();
    assert_eq!(wg_peer_crd.spec.names.kind, "WgPeer");
}

#[test]
fn wg_keypair_and_validation_roundtrip() {
    let kp = generate_wg_keypair();
    let pub_val = validate_wg_public_key(&kp.public_key).expect("valid wg pubkey");
    assert_eq!(pub_val, kp.public_key);
    assert_eq!(
        wg_public_from_private(&kp.private_key).expect("derive pubkey"),
        kp.public_key
    );

    // Reject bad keys (empty, wrong length, all-zeros, whitespace).
    assert!(validate_wg_public_key("").is_err());
    assert!(validate_wg_public_key("not-base64!!!").is_err());
    assert!(
        validate_wg_public_key(&base64::engine::general_purpose::STANDARD.encode([0u8; 32]))
            .is_err()
    );
    assert!(validate_wg_public_key("AAAA").is_err());

    assert!(validate_device_name("laptop-mbp").is_ok());
    assert!(validate_device_name("Bad_Name").is_err());
    assert!(validate_ipv4_addr("10.200.0.1").is_ok());
    assert!(validate_ipv4_addr("999.1.1.1").is_err());
    assert!(validate_endpoint("203.0.113.10:51820").is_ok());
    assert!(validate_endpoint("203.0.113.10:0").is_err());
    assert!(validate_endpoint("203.0.113.10").is_err());
}

#[test]
fn ed25519_openssh_keypair_matches_real_ssh_keygen() {
    let kp = generate_ed25519_ssh_keypair("groupcloud-test");
    let norm = validate_ssh_public_key(&kp.public_key).expect("valid ed25519 pubkey");
    assert_eq!(norm, kp.public_key);

    // Deterministic derivation from seed reproduces identical public key.
    let kp2 = ed25519_ssh_keypair_from_seed(kp.seed, "other-comment");
    assert_eq!(kp.public_key, kp2.public_key);

    // Verify the emitted PEM is accepted by real `ssh-keygen -y` if available on the host.
    if let Ok(status) = Command::new("ssh-keygen").arg("-?").output() {
        let _ = status;
        let tmp_path = std::env::temp_dir().join(format!(
            "groupcloud-ed25519-test-{}.key",
            std::process::id()
        ));
        std::fs::write(&tmp_path, &kp.private_pem).expect("write pem");
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        let out = Command::new("ssh-keygen")
            .args(["-y", "-f"])
            .arg(&tmp_path)
            .output()
            .expect("run ssh-keygen -y");
        let _ = std::fs::remove_file(&tmp_path);
        assert!(
            out.status.success(),
            "ssh-keygen rejected our PEM: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let derived = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            validate_ssh_public_key(&derived).expect("ssh-keygen pubkey"),
            kp.public_key
        );
    }
}

#[test]
fn ssh_invite_codec_roundtrip_and_validation() {
    let host_kp = generate_ed25519_ssh_keypair("cp-1");
    let eph = generate_ed25519_ssh_keypair("invite");
    let payload = InvitePayload::v1(
        "mygroup",
        vec![CpGatewayEndpoint {
            host: "203.0.113.7".to_string(),
            port: 22,
            host_pubkey: Some(host_kp.public_key),
        }],
        eph.seed,
    );
    let encoded = encode_invite(&payload).expect("encode invite");
    assert!(encoded.starts_with("gc1_"));
    let decoded = decode_invite(&encoded).expect("decode invite");
    assert_eq!(decoded, payload);

    // Reject bad prefix, empty gateways, all-zero seed.
    assert!(decode_invite("bad_1234").is_err());
    let zero_seed = InvitePayload::v1(
        "mygroup",
        vec![CpGatewayEndpoint {
            host: "203.0.113.7".to_string(),
            port: 22,
            host_pubkey: None,
        }],
        [0u8; 32],
    );
    assert!(encode_invite(&zero_seed).is_err());
}

#[test]
fn member_name_validation_enforces_posix_and_reserved() {
    assert!(validate_member_name("alice").is_ok());
    assert!(validate_member_name("bob-42").is_ok());

    for bad in [
        "",
        "Alice",
        "1alice",
        "alice-",
        "alice_bob",
        "alice.bob",
        "root",
        "groupcloud",
        "gc-admin",
        "ubuntu",
        "debian",
        "a-very-long-username-exceeding-31-chars",
    ] {
        assert!(
            validate_member_name(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn site_and_node_name_validation() {
    assert!(validate_site_name("home").is_ok());
    assert!(validate_site_name("hetzner-fsn1").is_ok());
    assert!(validate_node_name("worker-01").is_ok());

    for bad in [
        "",
        "-leading",
        "trailing-",
        "UPPER",
        "has_underscore",
        "a.b",
    ] {
        assert!(validate_site_name(bad).is_err());
        assert!(validate_node_name(bad).is_err());
    }
}

#[test]
fn uid_and_lease_days_bounds() {
    assert!(validate_uid(MIN_UID).is_ok());
    assert!(validate_uid(MAX_UID).is_ok());
    assert!(validate_uid(0).is_err());
    assert!(validate_uid(MIN_UID - 1).is_err());
    assert!(validate_uid(MAX_UID + 1).is_err());

    assert!(validate_lease_days(1, MAX_LEASE_DAYS).is_ok());
    assert!(validate_lease_days(MAX_LEASE_DAYS, MAX_LEASE_DAYS).is_ok());
    assert!(validate_lease_days(0, MAX_LEASE_DAYS).is_err());
    assert!(validate_lease_days(MAX_LEASE_DAYS + 1, MAX_LEASE_DAYS).is_err());
}

#[test]
fn ssh_key_validation_strips_comments_and_blocks_injection() {
    let key_with_comment = make_valid_ed25519_key("alice@laptop");
    let normalized = validate_ssh_public_key(&key_with_comment).expect("valid key");
    assert!(!normalized.contains("alice@laptop"));
    assert!(normalized.starts_with("ssh-ed25519 "));

    // Reject OpenSSH option prefix injection
    let injected = format!("command=\"/bin/sh\" {}", make_valid_ed25519_key(""));
    assert!(validate_ssh_public_key(&injected).is_err());

    // Reject embedded newline injection
    let newline_injected = format!(
        "{}\n{}",
        make_valid_ed25519_key(""),
        make_valid_ed25519_key("")
    );
    assert!(validate_ssh_public_key(&newline_injected).is_err());

    // Reject algorithm mismatch in blob
    let mut wrong_blob = make_valid_ed25519_key("");
    wrong_blob = wrong_blob.replacen("ssh-ed25519", "ssh-rsa", 1);
    assert!(validate_ssh_public_key(&wrong_blob).is_err());
}

#[test]
fn secret_token_and_constant_time_hash_roundtrip() {
    let t1 = generate_secret_token();
    let t2 = generate_secret_token();
    assert_eq!(t1.len(), 64);
    assert_ne!(t1, t2);
    let h1 = sha256_hex(&t1);
    assert_eq!(h1.len(), 64);
    assert!(constant_time_eq_hex(&h1, &sha256_hex(&t1)));
    assert!(!constant_time_eq_hex(&h1, &sha256_hex(&t2)));
}

#[test]
fn gateway_protocol_roundtrip() {
    let req = GatewayRequest::LeaseCreate {
        target: LeaseTarget::Region("eu".to_string()),
        days: 7,
        privileged: false,
    };
    let json = serde_json::to_string(&req).expect("serialize request");
    let decoded: GatewayRequest = serde_json::from_str(&json).expect("deserialize request");
    assert_eq!(req, decoded);

    let resp = GatewayResponse::Ok {
        message: "done".to_string(),
    };
    let json = serde_json::to_string(&resp).expect("serialize response");
    let decoded: GatewayResponse = serde_json::from_str(&json).expect("deserialize response");
    assert_eq!(resp, decoded);

    // Verify sequence-bearing variants round-trip cleanly (regression test for serde tagging).
    for list_resp in [
        GatewayResponse::Members(vec![]),
        GatewayResponse::Nodes(vec![]),
        GatewayResponse::Leases(vec![]),
    ] {
        let j = serde_json::to_string(&list_resp).expect("serialize list response");
        let d: GatewayResponse = serde_json::from_str(&j).expect("deserialize list response");
        assert_eq!(list_resp, d);
    }

    // Verify Doctor request/response and backwards-compatible AgentSyncRequest reboot_required default.
    let doc_req = GatewayRequest::Doctor;
    let doc_req_json = serde_json::to_string(&doc_req).expect("serialize doctor req");
    assert_eq!(
        serde_json::from_str::<GatewayRequest>(&doc_req_json).expect("deserialize doctor req"),
        doc_req
    );
    let doc_resp = GatewayResponse::Doctor(groupcloud_types::ClusterHealthReport {
        healthy: false,
        checked_at: chrono::Utc::now(),
        findings: vec![groupcloud_types::HealthFinding {
            severity: groupcloud_types::HealthSeverity::Warning,
            component: "node/worker-1".to_string(),
            message: "reboot required".to_string(),
        }],
    });
    let doc_resp_json = serde_json::to_string(&doc_resp).expect("serialize doctor resp");
    assert_eq!(
        serde_json::from_str::<GatewayResponse>(&doc_resp_json).expect("deserialize doctor resp"),
        doc_resp
    );

    let legacy_sync_json = r#"{
        "node_name": "worker-1",
        "agent_version": "0.1.0",
        "k3s_version": null,
        "active_leases": [],
        "cleaned_leases": []
    }"#;
    let parsed_sync: groupcloud_types::AgentSyncRequest =
        serde_json::from_str(legacy_sync_json).expect("legacy AgentSyncRequest");
    assert!(!parsed_sync.reboot_required);

    // Verify ClusterUpgrade roundtrip and version string validation.
    let up_req = GatewayRequest::ClusterUpgrade {
        target_agent_version: Some("0.2.0".to_string()),
        target_k3s_version: Some("v1.32.1+k3s1".to_string()),
        nodes: vec!["worker-1".to_string()],
    };
    let up_json = serde_json::to_string(&up_req).expect("serialize upgrade req");
    assert_eq!(
        serde_json::from_str::<GatewayRequest>(&up_json).expect("deserialize upgrade req"),
        up_req
    );
    assert!(groupcloud_types::validate_version_string("v1.31.4+k3s1").is_ok());
    assert!(groupcloud_types::validate_version_string("0.2.0-rc.1").is_ok());
    for bad in ["", "   ", "v1.31.4; rm -rf /", "v1.31\n4", "v1 2"] {
        assert!(
            groupcloud_types::validate_version_string(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }
}
