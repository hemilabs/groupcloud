use std::collections::HashSet;
use std::net::Ipv4Addr;

use groupcloud_types::{generate_wg_keypair, NodeRole};
use groupcloud_wg::{
    apply_relay_failover, build_member_wg_client_config, plan_node_interface,
    render_member_wg_quick_conf, render_wg_syncconf, verify_mesh_invariants, MemberWgPeer,
    MeshNode, MeshTopology, PendingWgPeer, Subnet16, DEFAULT_KEEPALIVE_SECS,
};

fn make_topology() -> (MeshTopology, String, String, String, String, String) {
    let cp1_k = generate_wg_keypair().public_key;
    let cp2_k = generate_wg_keypair().public_key;
    let pub_w_k = generate_wg_keypair().public_key;
    let nat1_k = generate_wg_keypair().public_key;
    let nat2_k = generate_wg_keypair().public_key;

    let mut topo = MeshTopology::new(
        Subnet16::parse("10.200.0.0/16").expect("node subnet"),
        Subnet16::parse("10.201.0.0/16").expect("member subnet"),
    );
    topo.nodes = vec![
        MeshNode {
            node_name: "cp-1".to_string(),
            role: NodeRole::ControlPlane,
            wg_ip: "10.200.0.1".to_string(),
            wg_public_key: cp1_k.clone(),
            wg_endpoint: Some("203.0.113.1:51820".to_string()),
            behind_nat: false,
        },
        MeshNode {
            node_name: "cp-2".to_string(),
            role: NodeRole::ControlPlane,
            wg_ip: "10.200.0.2".to_string(),
            wg_public_key: cp2_k.clone(),
            wg_endpoint: Some("203.0.113.2:51820".to_string()),
            behind_nat: false,
        },
        MeshNode {
            node_name: "worker-dc1".to_string(),
            role: NodeRole::Worker,
            wg_ip: "10.200.1.1".to_string(),
            wg_public_key: pub_w_k.clone(),
            wg_endpoint: Some("198.51.100.10:51820".to_string()),
            behind_nat: false,
        },
        MeshNode {
            node_name: "worker-home1".to_string(),
            role: NodeRole::Worker,
            wg_ip: "10.200.1.2".to_string(),
            wg_public_key: nat1_k.clone(),
            wg_endpoint: None,
            behind_nat: true,
        },
        MeshNode {
            node_name: "worker-home2".to_string(),
            role: NodeRole::Worker,
            wg_ip: "10.200.1.3".to_string(),
            wg_public_key: nat2_k.clone(),
            wg_endpoint: None,
            behind_nat: true,
        },
    ];
    (topo, cp1_k, cp2_k, pub_w_k, nat1_k, nat2_k)
}

#[test]
fn ipam_separates_cp_and_worker_ranges_without_collisions() {
    let node_net = Subnet16::parse("10.200.0.0/16").expect("valid");
    let mut used = HashSet::new();

    let cp1 = node_net
        .allocate_node_ip(NodeRole::ControlPlane, &used)
        .expect("cp1");
    assert_eq!(cp1, Ipv4Addr::new(10, 200, 0, 1));
    used.insert(cp1);

    let cp2 = node_net
        .allocate_node_ip(NodeRole::ControlPlane, &used)
        .expect("cp2");
    assert_eq!(cp2, Ipv4Addr::new(10, 200, 0, 2));
    used.insert(cp2);

    let w1 = node_net
        .allocate_node_ip(NodeRole::Worker, &used)
        .expect("w1");
    assert_eq!(w1, Ipv4Addr::new(10, 200, 1, 1));
    used.insert(w1);

    let member_net = Subnet16::parse("10.201.0.0/16").expect("valid");
    let m1 = member_net.allocate_member_ip(&HashSet::new()).expect("m1");
    assert_eq!(m1, Ipv4Addr::new(10, 201, 0, 1));
    assert!(!node_net.contains(m1));
    assert!(member_net.contains(m1));
}

#[test]
fn hybrid_mesh_plans_direct_public_and_cp_relayed_nat_with_failover() {
    let (mut topo, cp1_k, cp2_k, pub_w_k, nat1_k, nat2_k) = make_topology();
    let pending_k = generate_wg_keypair().public_key;
    let member_cp_k = generate_wg_keypair().public_key;
    let member_direct_k = generate_wg_keypair().public_key;

    topo.pending_peers.push(PendingWgPeer {
        wg_ip: "10.200.1.99".to_string(),
        wg_public_key: pending_k.clone(),
    });
    topo.member_peers.push(MemberWgPeer {
        member: "alice".to_string(),
        device_name: "laptop".to_string(),
        wg_ip: "10.201.0.1".to_string(),
        wg_public_key: member_cp_k.clone(),
        direct: false,
    });
    topo.member_peers.push(MemberWgPeer {
        member: "bob".to_string(),
        device_name: "workstation".to_string(),
        wg_ip: "10.201.0.2".to_string(),
        wg_public_key: member_direct_k.clone(),
        direct: true,
    });

    verify_mesh_invariants(&topo).expect("invariants must hold");

    // 1. Control plane sees all nodes, pending peers, and all member peers.
    let cp1_cfg = plan_node_interface(&topo, "cp-1").expect("cp1 plan");
    assert!(cp1_cfg.peers.iter().any(|p| p.public_key == pending_k));
    assert!(cp1_cfg.peers.iter().any(|p| p.public_key == member_cp_k));
    assert!(cp1_cfg
        .peers
        .iter()
        .any(|p| p.public_key == member_direct_k));
    assert!(cp1_cfg
        .peers
        .iter()
        .find(|p| p.public_key == nat1_k)
        .expect("nat1 on cp1")
        .endpoint
        .is_none());

    // 2. Public worker peers directly with CPs, NAT workers (roaming), and `--direct` members ONLY
    //    (non-direct members route through CP relay so WireGuard LPM cryptokey check never drops).
    let dc_cfg = plan_node_interface(&topo, "worker-dc1").expect("dc plan");
    assert!(dc_cfg.peers.iter().any(|p| p.public_key == nat1_k));
    assert!(dc_cfg.peers.iter().any(|p| p.public_key == member_direct_k));
    assert!(!dc_cfg.peers.iter().any(|p| p.public_key == member_cp_k));
    let dc_cp1 = dc_cfg
        .peers
        .iter()
        .find(|p| p.public_key == cp1_k)
        .expect("cp1 on dc");
    assert!(dc_cp1.allowed_ips.contains(&"10.201.0.0/16".to_string()));

    // 3. NAT worker peers directly with CPs + public workers (keepalive=25), and relays other NAT
    //    workers + member subnet through CP-1 by default.
    let nat1_cfg = plan_node_interface(&topo, "worker-home1").expect("nat1 plan");
    assert!(!nat1_cfg.peers.iter().any(|p| p.public_key == nat2_k));
    let nat1_dc = nat1_cfg
        .peers
        .iter()
        .find(|p| p.public_key == pub_w_k)
        .expect("public worker on nat1");
    assert_eq!(
        nat1_dc.persistent_keepalive_secs,
        Some(DEFAULT_KEEPALIVE_SECS)
    );

    let nat1_cp1 = nat1_cfg
        .peers
        .iter()
        .find(|p| p.public_key == cp1_k)
        .expect("cp1 on nat1");
    assert!(nat1_cp1.allowed_ips.contains(&"10.200.1.3/32".to_string()));
    assert!(nat1_cp1.allowed_ips.contains(&"10.201.0.0/16".to_string()));

    // 4. CP relay failover shifts relay CIDRs cleanly from CP-1 to CP-2 with zero overlap.
    let failed_over = apply_relay_failover(&nat1_cfg, Some(&cp2_k));
    let fo_cp1 = failed_over
        .peers
        .iter()
        .find(|p| p.public_key == cp1_k)
        .expect("cp1");
    let fo_cp2 = failed_over
        .peers
        .iter()
        .find(|p| p.public_key == cp2_k)
        .expect("cp2");
    assert!(!fo_cp1.allowed_ips.contains(&"10.200.1.3/32".to_string()));
    assert!(fo_cp2.allowed_ips.contains(&"10.200.1.3/32".to_string()));
    assert!(fo_cp2.allowed_ips.contains(&"10.201.0.0/16".to_string()));

    // 5. Render `wg syncconf` format contains no wg-quick-only keys like Address.
    let priv_k = generate_wg_keypair().private_key;
    let syncconf = render_wg_syncconf(&priv_k, &failed_over);
    assert!(syncconf.contains("PrivateKey ="));
    assert!(syncconf.contains("ListenPort = 51820"));
    assert!(!syncconf.contains("Address ="));
}

#[test]
fn member_wg_client_config_supports_cp_routed_and_direct_modes() {
    let (topo, cp1_k, cp2_k, pub_w_k, nat1_k, _) = make_topology();
    let priv_k = generate_wg_keypair().private_key;

    let cp_only = build_member_wg_client_config(&topo, "alice", "laptop", "10.201.0.1", false)
        .expect("cp-only config");
    assert_eq!(cp_only.peers.len(), 2);
    assert_eq!(cp_only.peers[0].public_key, cp1_k);
    assert_eq!(cp_only.peers[0].allowed_ips, vec!["10.200.0.0/16"]);
    assert_eq!(cp_only.peers[1].public_key, cp2_k);
    assert_eq!(cp_only.peers[1].allowed_ips, vec!["10.200.0.2/32"]);

    let direct = build_member_wg_client_config(&topo, "alice", "laptop", "10.201.0.1", true)
        .expect("direct config");
    assert_eq!(direct.peers.len(), 3);
    assert!(direct.peers.iter().any(|p| p.public_key == pub_w_k));
    assert!(!direct.peers.iter().any(|p| p.public_key == nat1_k));

    let rendered = render_member_wg_quick_conf(&priv_k, &direct);
    assert!(rendered.contains("Address = 10.201.0.1/32"));
    assert!(rendered.contains("AllowedIPs = 10.200.0.0/16"));
    assert!(rendered.contains("AllowedIPs = 10.200.1.1/32"));
}

#[test]
fn invariants_reject_overlapping_node_and_member_subnets() {
    let same = Subnet16::parse("10.200.0.0/16").expect("subnet");
    let topo = MeshTopology::new(same, same);
    assert!(verify_mesh_invariants(&topo).is_err());
}
