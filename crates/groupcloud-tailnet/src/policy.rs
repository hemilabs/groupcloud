use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::TailnetError;

/// Tailnet ACL tag applied to control-plane nodes.
pub const TAG_CP: &str = "tag:groupcloud-cp";
/// Tailnet ACL tag applied to worker nodes.
pub const TAG_NODE: &str = "tag:groupcloud-node";
/// Group name for all active cluster members.
pub const GROUP_MEMBERS: &str = "group:members";
/// Group name for active cluster admins.
pub const GROUP_ADMINS: &str = "group:admins";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AclRule {
    pub action: String,
    pub src: Vec<String>,
    pub dst: Vec<String>,
}

/// Canonical Tailscale/Headscale ACL policy structure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TailnetPolicy {
    pub groups: BTreeMap<String, Vec<String>>,
    pub tag_owners: BTreeMap<String, Vec<String>>,
    pub acls: Vec<AclRule>,
}

/// Inputs used to synthesize the canonical tailnet ACL policy.
#[derive(Debug, Clone, Default)]
pub struct PolicyInput {
    /// Active (non-revoked) member tailnet identities (emails in Tailscale `SaaS`, usernames in Headscale).
    pub member_identities: Vec<String>,
    /// Active (non-revoked) admin tailnet identities.
    pub admin_identities: Vec<String>,
    /// Tag owners (defaults to `["autogroup:admin"]` for Tailscale `SaaS`, or a Headscale user).
    pub tag_owners: Vec<String>,
}

impl TailnetPolicy {
    /// Builds the canonical groupcloud ACL policy enforcing DESIGN.md's network invariants:
    /// - Member devices can reach all control-plane and worker nodes.
    /// - Control-plane and worker nodes can reach each other (k3s, flannel, agent, storage).
    /// - Nodes and pods CANNOT open connections to member devices.
    pub fn build(input: &PolicyInput) -> Result<Self, TailnetError> {
        let mut members: Vec<String> = input
            .member_identities
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        members.sort();
        members.dedup();

        let mut admins: Vec<String> = input
            .admin_identities
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        admins.sort();
        admins.dedup();

        let owners = if input.tag_owners.is_empty() {
            vec!["autogroup:admin".to_string()]
        } else {
            let mut o = input.tag_owners.clone();
            o.sort();
            o.dedup();
            o
        };

        let mut groups = BTreeMap::new();
        groups.insert(GROUP_MEMBERS.to_string(), members.clone());
        groups.insert(GROUP_ADMINS.to_string(), admins);

        let mut tag_owners = BTreeMap::new();
        tag_owners.insert(TAG_CP.to_string(), owners.clone());
        tag_owners.insert(TAG_NODE.to_string(), owners);

        let mut acls = Vec::new();
        // Rule 1: Member devices can reach all cluster nodes (CP + workers).
        if !members.is_empty() {
            acls.push(AclRule {
                action: "accept".to_string(),
                src: vec![GROUP_MEMBERS.to_string()],
                dst: vec![format!("{TAG_CP}:*"), format!("{TAG_NODE}:*")],
            });
        }

        // Rule 2: Cluster nodes (CP + workers) can reach each other.
        acls.push(AclRule {
            action: "accept".to_string(),
            src: vec![TAG_CP.to_string(), TAG_NODE.to_string()],
            dst: vec![format!("{TAG_CP}:*"), format!("{TAG_NODE}:*")],
        });

        let policy = Self {
            groups,
            tag_owners,
            acls,
        };
        policy.verify_invariants()?;
        Ok(policy)
    }

    /// Verifies DESIGN.md's tailnet isolation invariant: no ACL rule may allow nodes
    /// (`tag:groupcloud-node` or `tag:groupcloud-cp`) to open connections to member devices.
    pub fn verify_invariants(&self) -> Result<(), TailnetError> {
        for rule in &self.acls {
            let src_includes_node = rule
                .src
                .iter()
                .any(|s| s == TAG_NODE || s == TAG_CP || s == "*");
            if src_includes_node {
                for dst in &rule.dst {
                    let allowed_dst = dst.starts_with(&format!("{TAG_CP}:"))
                        || dst.starts_with(&format!("{TAG_NODE}:"));
                    if !allowed_dst {
                        return Err(TailnetError::PolicyInvariant(format!(
                            "node source rule must not permit destination '{dst}'"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn to_json_pretty(&self) -> Result<String, TailnetError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}
