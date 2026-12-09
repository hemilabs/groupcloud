use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use groupcloud_types::{
    JoinToken, Lease, ManagedNode, Member, MemberInvite, WgPeer, LABEL_OWNER, LABEL_ROLE,
    LABEL_SITE,
};
use k8s_openapi::api::core::v1::{
    Namespace, Node, Pod, ResourceQuota, ResourceQuotaSpec as K8sQuotaSpec,
};
use k8s_openapi::api::rbac::v1::{
    ClusterRole, ClusterRoleBinding, PolicyRule, RoleBinding, RoleRef, Subject,
};
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use kube::api::{DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::{Api, Client, CustomResourceExt};
use serde_json::json;
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::{debug, info};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("kubernetes API error: {0}")]
    Kube(#[from] kube::Error),
    #[error("resource not found: {kind}/{name}")]
    NotFound { kind: &'static str, name: String },
    #[error("resource already exists: {kind}/{name}")]
    AlreadyExists { kind: &'static str, name: String },
    #[error("conflict: {0}")]
    Conflict(String),
}

/// Abstract canonical state store for groupcloud CRDs and Kubernetes workload/node isolation.
#[async_trait]
pub trait StateStore: Send + Sync {
    async fn ensure_crds(&self) -> Result<(), StoreError>;

    // Members
    async fn list_members(&self) -> Result<Vec<Member>, StoreError>;
    async fn get_member(&self, username: &str) -> Result<Option<Member>, StoreError>;
    async fn create_member(&self, member: &Member) -> Result<Member, StoreError>;
    async fn replace_member(&self, member: &Member) -> Result<Member, StoreError>;
    async fn update_member_status(&self, member: &Member) -> Result<Member, StoreError>;

    // JoinTokens
    async fn list_join_tokens(&self) -> Result<Vec<JoinToken>, StoreError>;
    async fn create_join_token(&self, token: &JoinToken) -> Result<JoinToken, StoreError>;
    async fn update_join_token_status(&self, token: &JoinToken) -> Result<JoinToken, StoreError>;

    // ManagedNodes
    async fn list_nodes(&self) -> Result<Vec<ManagedNode>, StoreError>;
    async fn get_node(&self, name: &str) -> Result<Option<ManagedNode>, StoreError>;
    async fn upsert_node(&self, node: &ManagedNode) -> Result<ManagedNode, StoreError>;
    async fn update_node_status(&self, node: &ManagedNode) -> Result<ManagedNode, StoreError>;

    // Leases
    async fn list_leases(&self) -> Result<Vec<Lease>, StoreError>;
    async fn get_lease(&self, name: &str) -> Result<Option<Lease>, StoreError>;
    async fn create_lease(&self, lease: &Lease) -> Result<Lease, StoreError>;
    async fn replace_lease(&self, lease: &Lease) -> Result<Lease, StoreError>;
    async fn update_lease_status(&self, lease: &Lease) -> Result<Lease, StoreError>;

    // MemberInvites
    async fn list_invites(&self) -> Result<Vec<MemberInvite>, StoreError>;
    async fn get_invite(&self, invite_id: &str) -> Result<Option<MemberInvite>, StoreError>;
    async fn create_invite(&self, invite: &MemberInvite) -> Result<MemberInvite, StoreError>;
    async fn replace_invite(&self, invite: &MemberInvite) -> Result<MemberInvite, StoreError>;
    async fn update_invite_status(&self, invite: &MemberInvite)
        -> Result<MemberInvite, StoreError>;

    // WgPeers (optional member OS-level WireGuard peers)
    async fn list_wg_peers(&self) -> Result<Vec<WgPeer>, StoreError>;
    async fn get_wg_peer(&self, name: &str) -> Result<Option<WgPeer>, StoreError>;
    async fn create_wg_peer(&self, peer: &WgPeer) -> Result<WgPeer, StoreError>;
    async fn replace_wg_peer(&self, peer: &WgPeer) -> Result<WgPeer, StoreError>;
    async fn update_wg_peer_status(&self, peer: &WgPeer) -> Result<WgPeer, StoreError>;

    // Kubernetes cluster enforcement primitives
    async fn sync_member_k8s_isolation(&self, member: &Member) -> Result<(), StoreError>;
    async fn revoke_member_k8s_access(&self, member: &Member) -> Result<(), StoreError>;
    async fn label_k8s_node(&self, node: &ManagedNode) -> Result<(), StoreError>;
    async fn drain_and_remove_k8s_node(&self, node_name: &str) -> Result<(), StoreError>;
}

/// Production Kubernetes-backed `StateStore` operating on k3s embedded etcd CRDs.
#[derive(Clone)]
pub struct KubeStateStore {
    client: Client,
}

impl KubeStateStore {
    pub const fn new(client: Client) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &Client {
        &self.client
    }
}

fn is_not_found(err: &kube::Error) -> bool {
    matches!(err, kube::Error::Api(ae) if ae.code == 404)
}

fn is_already_exists(err: &kube::Error) -> bool {
    matches!(err, kube::Error::Api(ae) if ae.code == 409)
}

#[async_trait]
impl StateStore for KubeStateStore {
    async fn ensure_crds(&self) -> Result<(), StoreError> {
        let crds: Api<CustomResourceDefinition> = Api::all(self.client.clone());
        let ss = PatchParams::apply("groupcloudd").force();
        for crd in [
            Member::crd(),
            JoinToken::crd(),
            ManagedNode::crd(),
            Lease::crd(),
            MemberInvite::crd(),
            WgPeer::crd(),
        ] {
            let name = crd.metadata.name.clone().unwrap_or_default();
            crds.patch(&name, &ss, &Patch::Apply(&crd)).await?;
            info!(crd = %name, "applied CRD");
        }
        // Wait for all freshly registered CRDs to become Established AND for their API
        // storage caches to finish initializing (avoids transient 429 "storage is (re)initializing").
        for name in [
            "members.groupcloud.io",
            "jointokens.groupcloud.io",
            "managednodes.groupcloud.io",
            "leases.groupcloud.io",
            "memberinvites.groupcloud.io",
            "wgpeers.groupcloud.io",
        ] {
            for _ in 0..40 {
                if let Ok(obj) = crds.get(name).await {
                    let established = obj
                        .status
                        .as_ref()
                        .and_then(|s| s.conditions.as_ref())
                        .is_some_and(|conds| {
                            conds
                                .iter()
                                .any(|c| c.type_ == "Established" && c.status == "True")
                        });
                    if established {
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        }
        let lp = ListParams::default().limit(1);
        for _ in 0..40 {
            let m_ok = Api::<Member>::all(self.client.clone())
                .list(&lp)
                .await
                .is_ok();
            let t_ok = Api::<JoinToken>::all(self.client.clone())
                .list(&lp)
                .await
                .is_ok();
            let n_ok = Api::<ManagedNode>::all(self.client.clone())
                .list(&lp)
                .await
                .is_ok();
            let l_ok = Api::<Lease>::all(self.client.clone())
                .list(&lp)
                .await
                .is_ok();
            let i_ok = Api::<MemberInvite>::all(self.client.clone())
                .list(&lp)
                .await
                .is_ok();
            let w_ok = Api::<WgPeer>::all(self.client.clone())
                .list(&lp)
                .await
                .is_ok();
            if m_ok && t_ok && n_ok && l_ok && i_ok && w_ok {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        Ok(())
    }

    async fn list_members(&self) -> Result<Vec<Member>, StoreError> {
        let api: Api<Member> = Api::all(self.client.clone());
        Ok(api.list(&ListParams::default()).await?.items)
    }

    async fn get_member(&self, username: &str) -> Result<Option<Member>, StoreError> {
        let api: Api<Member> = Api::all(self.client.clone());
        match api.get(username).await {
            Ok(m) => Ok(Some(m)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn create_member(&self, member: &Member) -> Result<Member, StoreError> {
        let api: Api<Member> = Api::all(self.client.clone());
        let name = member.metadata.name.clone().unwrap_or_default();
        api.create(&PostParams::default(), member)
            .await
            .map_err(|e| {
                if is_already_exists(&e) {
                    StoreError::AlreadyExists {
                        kind: "Member",
                        name,
                    }
                } else {
                    e.into()
                }
            })
    }

    async fn replace_member(&self, member: &Member) -> Result<Member, StoreError> {
        let api: Api<Member> = Api::all(self.client.clone());
        let name = member.metadata.name.clone().unwrap_or_default();
        Ok(api.replace(&name, &PostParams::default(), member).await?)
    }

    async fn update_member_status(&self, member: &Member) -> Result<Member, StoreError> {
        let api: Api<Member> = Api::all(self.client.clone());
        let name = member.metadata.name.clone().unwrap_or_default();
        let patch = json!({ "status": member.status });
        Ok(api
            .patch_status(&name, &PatchParams::default(), &Patch::Merge(&patch))
            .await?)
    }

    async fn list_join_tokens(&self) -> Result<Vec<JoinToken>, StoreError> {
        let api: Api<JoinToken> = Api::all(self.client.clone());
        Ok(api.list(&ListParams::default()).await?.items)
    }

    async fn create_join_token(&self, token: &JoinToken) -> Result<JoinToken, StoreError> {
        let api: Api<JoinToken> = Api::all(self.client.clone());
        Ok(api.create(&PostParams::default(), token).await?)
    }

    async fn update_join_token_status(&self, token: &JoinToken) -> Result<JoinToken, StoreError> {
        let api: Api<JoinToken> = Api::all(self.client.clone());
        let name = token.metadata.name.clone().unwrap_or_default();
        let data = serde_json::to_vec(token).map_err(|e| StoreError::Conflict(e.to_string()))?;
        api.replace_status(&name, &PostParams::default(), data)
            .await
            .map_err(|e| {
                if is_already_exists(&e) {
                    StoreError::Conflict(format!("join token '{name}' was concurrently modified"))
                } else {
                    e.into()
                }
            })
    }

    async fn list_nodes(&self) -> Result<Vec<ManagedNode>, StoreError> {
        let api: Api<ManagedNode> = Api::all(self.client.clone());
        Ok(api.list(&ListParams::default()).await?.items)
    }

    async fn get_node(&self, name: &str) -> Result<Option<ManagedNode>, StoreError> {
        let api: Api<ManagedNode> = Api::all(self.client.clone());
        match api.get(name).await {
            Ok(n) => Ok(Some(n)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn upsert_node(&self, node: &ManagedNode) -> Result<ManagedNode, StoreError> {
        let api: Api<ManagedNode> = Api::all(self.client.clone());
        let name = node.metadata.name.clone().unwrap_or_default();
        let patch = json!({
            "apiVersion": "groupcloud.io/v1alpha1",
            "kind": "ManagedNode",
            "metadata": { "name": name },
            "spec": node.spec,
        });
        Ok(api
            .patch(
                &name,
                &PatchParams::apply("groupcloudd").force(),
                &Patch::Apply(&patch),
            )
            .await?)
    }

    async fn update_node_status(&self, node: &ManagedNode) -> Result<ManagedNode, StoreError> {
        let api: Api<ManagedNode> = Api::all(self.client.clone());
        let name = node.metadata.name.clone().unwrap_or_default();
        let patch = json!({ "status": node.status });
        Ok(api
            .patch_status(&name, &PatchParams::default(), &Patch::Merge(&patch))
            .await?)
    }

    async fn list_leases(&self) -> Result<Vec<Lease>, StoreError> {
        let api: Api<Lease> = Api::all(self.client.clone());
        Ok(api.list(&ListParams::default()).await?.items)
    }

    async fn get_lease(&self, name: &str) -> Result<Option<Lease>, StoreError> {
        let api: Api<Lease> = Api::all(self.client.clone());
        match api.get(name).await {
            Ok(l) => Ok(Some(l)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn create_lease(&self, lease: &Lease) -> Result<Lease, StoreError> {
        let api: Api<Lease> = Api::all(self.client.clone());
        Ok(api.create(&PostParams::default(), lease).await?)
    }

    async fn replace_lease(&self, lease: &Lease) -> Result<Lease, StoreError> {
        let api: Api<Lease> = Api::all(self.client.clone());
        let name = lease.metadata.name.clone().unwrap_or_default();
        Ok(api.replace(&name, &PostParams::default(), lease).await?)
    }

    async fn update_lease_status(&self, lease: &Lease) -> Result<Lease, StoreError> {
        let api: Api<Lease> = Api::all(self.client.clone());
        let name = lease.metadata.name.clone().unwrap_or_default();
        let patch = json!({ "status": lease.status });
        Ok(api
            .patch_status(&name, &PatchParams::default(), &Patch::Merge(&patch))
            .await?)
    }

    async fn sync_member_k8s_isolation(&self, member: &Member) -> Result<(), StoreError> {
        let ns_name = member.namespace_name();
        let ss = PatchParams::apply("groupcloudd").force();

        // 1. Namespace with Pod Security Admission `baseline` for non-admin members
        //    (blocks privileged, hostNetwork, hostPID, hostIPC, hostPath).
        let mut labels = BTreeMap::new();
        labels.insert(
            "groupcloud.io/member".to_string(),
            member.spec.username.clone(),
        );
        if !member.spec.admin {
            labels.insert(
                "pod-security.kubernetes.io/enforce".to_string(),
                "baseline".to_string(),
            );
            labels.insert(
                "pod-security.kubernetes.io/enforce-version".to_string(),
                "latest".to_string(),
            );
        }
        let ns = Namespace {
            metadata: kube::api::ObjectMeta {
                name: Some(ns_name.clone()),
                labels: Some(labels),
                ..Default::default()
            },
            ..Default::default()
        };
        let ns_api: Api<Namespace> = Api::all(self.client.clone());
        ns_api.patch(&ns_name, &ss, &Patch::Apply(&ns)).await?;

        // 2. ResourceQuota bounding compute in member's namespace.
        let mut hard = BTreeMap::new();
        hard.insert(
            "requests.cpu".to_string(),
            Quantity(member.spec.quota.requests_cpu.clone()),
        );
        hard.insert(
            "limits.cpu".to_string(),
            Quantity(member.spec.quota.limits_cpu.clone()),
        );
        hard.insert(
            "requests.memory".to_string(),
            Quantity(member.spec.quota.requests_memory.clone()),
        );
        hard.insert(
            "limits.memory".to_string(),
            Quantity(member.spec.quota.limits_memory.clone()),
        );
        hard.insert("pods".to_string(), Quantity(member.spec.quota.pods.clone()));
        let quota = ResourceQuota {
            metadata: kube::api::ObjectMeta {
                name: Some("groupcloud-quota".to_string()),
                namespace: Some(ns_name.clone()),
                ..Default::default()
            },
            spec: Some(K8sQuotaSpec {
                hard: Some(hard),
                ..Default::default()
            }),
            ..Default::default()
        };
        let quota_api: Api<ResourceQuota> = Api::namespaced(self.client.clone(), &ns_name);
        quota_api
            .patch("groupcloud-quota", &ss, &Patch::Apply(&quota))
            .await?;

        // 3. Ensure explicit `groupcloud-member` ClusterRole exists (avoids waiting on
        //    kube-controller-manager aggregation of built-in `edit` and defines exact member perms).
        let cluster_role_api: Api<ClusterRole> = Api::all(self.client.clone());
        let rw_verbs = vec![
            "get".to_string(),
            "list".to_string(),
            "watch".to_string(),
            "create".to_string(),
            "update".to_string(),
            "patch".to_string(),
            "delete".to_string(),
        ];
        let member_cr = ClusterRole {
            metadata: kube::api::ObjectMeta {
                name: Some("groupcloud-member".to_string()),
                ..Default::default()
            },
            rules: Some(vec![
                PolicyRule {
                    api_groups: Some(vec![String::new()]),
                    resources: Some(vec![
                        "pods".to_string(),
                        "pods/attach".to_string(),
                        "pods/exec".to_string(),
                        "pods/log".to_string(),
                        "pods/portforward".to_string(),
                        "pods/status".to_string(),
                        "services".to_string(),
                        "endpoints".to_string(),
                        "configmaps".to_string(),
                        "secrets".to_string(),
                        "persistentvolumeclaims".to_string(),
                        "events".to_string(),
                        "serviceaccounts".to_string(),
                    ]),
                    verbs: rw_verbs.clone(),
                    ..Default::default()
                },
                PolicyRule {
                    api_groups: Some(vec![String::new()]),
                    resources: Some(vec![
                        "resourcequotas".to_string(),
                        "limitranges".to_string(),
                    ]),
                    verbs: vec!["get".to_string(), "list".to_string(), "watch".to_string()],
                    ..Default::default()
                },
                PolicyRule {
                    api_groups: Some(vec!["apps".to_string()]),
                    resources: Some(vec![
                        "deployments".to_string(),
                        "deployments/scale".to_string(),
                        "statefulsets".to_string(),
                        "statefulsets/scale".to_string(),
                        "replicasets".to_string(),
                    ]),
                    verbs: rw_verbs.clone(),
                    ..Default::default()
                },
                PolicyRule {
                    api_groups: Some(vec!["batch".to_string()]),
                    resources: Some(vec!["jobs".to_string(), "cronjobs".to_string()]),
                    verbs: rw_verbs.clone(),
                    ..Default::default()
                },
                PolicyRule {
                    api_groups: Some(vec!["networking.k8s.io".to_string()]),
                    resources: Some(vec!["ingresses".to_string(), "networkpolicies".to_string()]),
                    verbs: rw_verbs,
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        cluster_role_api
            .patch("groupcloud-member", &ss, &Patch::Apply(&member_cr))
            .await?;

        // 4. Namespace-scoped RoleBinding granting `groupcloud-member` inside `gc-<member>`.
        let rb = RoleBinding {
            metadata: kube::api::ObjectMeta {
                name: Some("groupcloud-member".to_string()),
                namespace: Some(ns_name.clone()),
                ..Default::default()
            },
            role_ref: RoleRef {
                api_group: "rbac.authorization.k8s.io".to_string(),
                kind: "ClusterRole".to_string(),
                name: "groupcloud-member".to_string(),
            },
            subjects: Some(vec![Subject {
                api_group: Some("rbac.authorization.k8s.io".to_string()),
                kind: "User".to_string(),
                name: member.spec.username.clone(),
                namespace: None,
            }]),
        };
        let rb_api: Api<RoleBinding> = Api::namespaced(self.client.clone(), &ns_name);
        rb_api
            .patch("groupcloud-member", &ss, &Patch::Apply(&rb))
            .await?;

        // 4. ClusterRoleBinding for admins (removed if not admin).
        let crb_name = format!("groupcloud-admin-{}", member.spec.username);
        let crb_api: Api<ClusterRoleBinding> = Api::all(self.client.clone());
        if member.spec.admin {
            let crb = ClusterRoleBinding {
                metadata: kube::api::ObjectMeta {
                    name: Some(crb_name.clone()),
                    ..Default::default()
                },
                role_ref: RoleRef {
                    api_group: "rbac.authorization.k8s.io".to_string(),
                    kind: "ClusterRole".to_string(),
                    name: "cluster-admin".to_string(),
                },
                subjects: Some(vec![Subject {
                    api_group: Some("rbac.authorization.k8s.io".to_string()),
                    kind: "User".to_string(),
                    name: member.spec.username.clone(),
                    namespace: None,
                }]),
            };
            crb_api.patch(&crb_name, &ss, &Patch::Apply(&crb)).await?;
        } else {
            let _ = crb_api.delete(&crb_name, &DeleteParams::default()).await;
        }
        Ok(())
    }

    async fn list_invites(&self) -> Result<Vec<MemberInvite>, StoreError> {
        let api: Api<MemberInvite> = Api::all(self.client.clone());
        Ok(api.list(&ListParams::default()).await?.items)
    }

    async fn get_invite(&self, invite_id: &str) -> Result<Option<MemberInvite>, StoreError> {
        let api: Api<MemberInvite> = Api::all(self.client.clone());
        match api.get(invite_id).await {
            Ok(i) => Ok(Some(i)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn create_invite(&self, invite: &MemberInvite) -> Result<MemberInvite, StoreError> {
        let api: Api<MemberInvite> = Api::all(self.client.clone());
        let name = invite.metadata.name.clone().unwrap_or_default();
        api.create(&PostParams::default(), invite)
            .await
            .map_err(|e| {
                if is_already_exists(&e) {
                    StoreError::AlreadyExists {
                        kind: "MemberInvite",
                        name,
                    }
                } else {
                    e.into()
                }
            })
    }

    async fn replace_invite(&self, invite: &MemberInvite) -> Result<MemberInvite, StoreError> {
        let api: Api<MemberInvite> = Api::all(self.client.clone());
        let name = invite.metadata.name.clone().unwrap_or_default();
        Ok(api.replace(&name, &PostParams::default(), invite).await?)
    }

    async fn update_invite_status(
        &self,
        invite: &MemberInvite,
    ) -> Result<MemberInvite, StoreError> {
        let api: Api<MemberInvite> = Api::all(self.client.clone());
        let name = invite.metadata.name.clone().unwrap_or_default();
        let data = serde_json::to_vec(invite).map_err(|e| StoreError::Conflict(e.to_string()))?;
        api.replace_status(&name, &PostParams::default(), data)
            .await
            .map_err(|e| {
                if is_already_exists(&e) {
                    StoreError::Conflict(format!(
                        "member invite '{name}' was concurrently modified"
                    ))
                } else {
                    e.into()
                }
            })
    }

    async fn list_wg_peers(&self) -> Result<Vec<WgPeer>, StoreError> {
        let api: Api<WgPeer> = Api::all(self.client.clone());
        Ok(api.list(&ListParams::default()).await?.items)
    }

    async fn get_wg_peer(&self, name: &str) -> Result<Option<WgPeer>, StoreError> {
        let api: Api<WgPeer> = Api::all(self.client.clone());
        match api.get(name).await {
            Ok(p) => Ok(Some(p)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn create_wg_peer(&self, peer: &WgPeer) -> Result<WgPeer, StoreError> {
        let api: Api<WgPeer> = Api::all(self.client.clone());
        let name = peer.metadata.name.clone().unwrap_or_default();
        api.create(&PostParams::default(), peer).await.map_err(|e| {
            if is_already_exists(&e) {
                StoreError::AlreadyExists {
                    kind: "WgPeer",
                    name,
                }
            } else {
                e.into()
            }
        })
    }

    async fn replace_wg_peer(&self, peer: &WgPeer) -> Result<WgPeer, StoreError> {
        let api: Api<WgPeer> = Api::all(self.client.clone());
        let name = peer.metadata.name.clone().unwrap_or_default();
        Ok(api.replace(&name, &PostParams::default(), peer).await?)
    }

    async fn update_wg_peer_status(&self, peer: &WgPeer) -> Result<WgPeer, StoreError> {
        let api: Api<WgPeer> = Api::all(self.client.clone());
        let name = peer.metadata.name.clone().unwrap_or_default();
        let patch = json!({ "status": peer.status });
        Ok(api
            .patch_status(&name, &PatchParams::default(), &Patch::Merge(&patch))
            .await?)
    }

    async fn revoke_member_k8s_access(&self, member: &Member) -> Result<(), StoreError> {
        let ns_name = member.namespace_name();
        let rb_api: Api<RoleBinding> = Api::namespaced(self.client.clone(), &ns_name);
        let _ = rb_api
            .delete("groupcloud-member", &DeleteParams::default())
            .await;

        let crb_api: Api<ClusterRoleBinding> = Api::all(self.client.clone());
        let crb_name = format!("groupcloud-admin-{}", member.spec.username);
        let _ = crb_api.delete(&crb_name, &DeleteParams::default()).await;

        // Immediately terminate running pods in the revoked member's namespace.
        let pod_api: Api<Pod> = Api::namespaced(self.client.clone(), &ns_name);
        if let Ok(pods) = pod_api.list(&ListParams::default()).await {
            for pod in pods {
                if let Some(name) = pod.metadata.name {
                    let _ = pod_api
                        .delete(&name, &DeleteParams::default().grace_period(0))
                        .await;
                }
            }
        }
        Ok(())
    }

    async fn label_k8s_node(&self, node: &ManagedNode) -> Result<(), StoreError> {
        let api: Api<Node> = Api::all(self.client.clone());
        let patch = json!({
            "metadata": {
                "labels": {
                    LABEL_OWNER: node.spec.owner,
                    LABEL_SITE: node.spec.site,
                    LABEL_ROLE: node.spec.role.as_label_value(),
                }
            }
        });
        match api
            .patch(
                &node.spec.node_name,
                &PatchParams::default(),
                &Patch::Merge(&patch),
            )
            .await
        {
            Ok(_) => {
                debug!(node = %node.spec.node_name, owner = %node.spec.owner, site = %node.spec.site, "labeled k8s node");
                Ok(())
            }
            Err(e) if is_not_found(&e) => {
                // k3s-agent may not have registered the Node object yet; retry next tick.
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn drain_and_remove_k8s_node(&self, node_name: &str) -> Result<(), StoreError> {
        let node_api: Api<Node> = Api::all(self.client.clone());
        let cordon = json!({ "spec": { "unschedulable": true } });
        match node_api
            .patch(node_name, &PatchParams::default(), &Patch::Merge(&cordon))
            .await
        {
            Ok(_) => {}
            Err(e) if is_not_found(&e) => return Ok(()),
            Err(e) => return Err(e.into()),
        }

        // Delete non-DaemonSet pods scheduled on this node.
        let pod_api: Api<Pod> = Api::all(self.client.clone());
        let lp = ListParams::default().fields(&format!("spec.nodeName={node_name}"));
        if let Ok(pods) = pod_api.list(&lp).await {
            for pod in pods {
                let is_daemonset = pod
                    .metadata
                    .owner_references
                    .as_ref()
                    .is_some_and(|owners| owners.iter().any(|o| o.kind == "DaemonSet"));
                if is_daemonset {
                    continue;
                }
                if let (Some(ns), Some(name)) = (pod.metadata.namespace, pod.metadata.name) {
                    let ns_pods: Api<Pod> = Api::namespaced(self.client.clone(), &ns);
                    let _ = ns_pods.delete(&name, &DeleteParams::default()).await;
                }
            }
        }

        let _ = node_api.delete(node_name, &DeleteParams::default()).await;
        Ok(())
    }
}

/// In-memory `StateStore` for fast Tier-1 unit tests.
#[derive(Debug, Default, Clone)]
pub struct MemoryStateStore {
    inner: Arc<RwLock<MemoryState>>,
}

#[derive(Debug, Default)]
pub struct MemoryState {
    pub members: BTreeMap<String, Member>,
    pub join_tokens: BTreeMap<String, JoinToken>,
    pub nodes: BTreeMap<String, ManagedNode>,
    pub leases: BTreeMap<String, Lease>,
    pub invites: BTreeMap<String, MemberInvite>,
    pub wg_peers: BTreeMap<String, WgPeer>,
    pub synced_member_namespaces: BTreeMap<String, bool>,
    pub revoked_members: Vec<String>,
    pub labeled_nodes: BTreeMap<String, (String, String)>,
    pub drained_nodes: Vec<String>,
}

impl MemoryStateStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn snapshot_revoked_members(&self) -> Vec<String> {
        self.inner.read().await.revoked_members.clone()
    }

    pub async fn snapshot_drained_nodes(&self) -> Vec<String> {
        self.inner.read().await.drained_nodes.clone()
    }

    pub async fn snapshot_labeled_nodes(&self) -> BTreeMap<String, (String, String)> {
        self.inner.read().await.labeled_nodes.clone()
    }

    pub async fn snapshot_synced_namespaces(&self) -> BTreeMap<String, bool> {
        self.inner.read().await.synced_member_namespaces.clone()
    }
}

#[async_trait]
impl StateStore for MemoryStateStore {
    async fn ensure_crds(&self) -> Result<(), StoreError> {
        Ok(())
    }

    async fn list_members(&self) -> Result<Vec<Member>, StoreError> {
        Ok(self.inner.read().await.members.values().cloned().collect())
    }

    async fn get_member(&self, username: &str) -> Result<Option<Member>, StoreError> {
        Ok(self.inner.read().await.members.get(username).cloned())
    }

    async fn create_member(&self, member: &Member) -> Result<Member, StoreError> {
        let name = member.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        if st.members.contains_key(&name) {
            return Err(StoreError::AlreadyExists {
                kind: "Member",
                name,
            });
        }
        st.members.insert(name, member.clone());
        Ok(member.clone())
    }

    async fn replace_member(&self, member: &Member) -> Result<Member, StoreError> {
        let name = member.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        if !st.members.contains_key(&name) {
            return Err(StoreError::NotFound {
                kind: "Member",
                name,
            });
        }
        st.members.insert(name, member.clone());
        Ok(member.clone())
    }

    async fn update_member_status(&self, member: &Member) -> Result<Member, StoreError> {
        let name = member.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        let existing = st.members.get_mut(&name).ok_or(StoreError::NotFound {
            kind: "Member",
            name,
        })?;
        existing.status.clone_from(&member.status);
        Ok(existing.clone())
    }

    async fn list_join_tokens(&self) -> Result<Vec<JoinToken>, StoreError> {
        Ok(self
            .inner
            .read()
            .await
            .join_tokens
            .values()
            .cloned()
            .collect())
    }

    async fn create_join_token(&self, token: &JoinToken) -> Result<JoinToken, StoreError> {
        let name = token.metadata.name.clone().unwrap_or_default();
        self.inner
            .write()
            .await
            .join_tokens
            .insert(name, token.clone());
        Ok(token.clone())
    }

    async fn update_join_token_status(&self, token: &JoinToken) -> Result<JoinToken, StoreError> {
        let name = token.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        let existing = st.join_tokens.get_mut(&name).ok_or(StoreError::NotFound {
            kind: "JoinToken",
            name,
        })?;
        existing.status.clone_from(&token.status);
        Ok(existing.clone())
    }

    async fn list_nodes(&self) -> Result<Vec<ManagedNode>, StoreError> {
        Ok(self.inner.read().await.nodes.values().cloned().collect())
    }

    async fn get_node(&self, name: &str) -> Result<Option<ManagedNode>, StoreError> {
        Ok(self.inner.read().await.nodes.get(name).cloned())
    }

    async fn upsert_node(&self, node: &ManagedNode) -> Result<ManagedNode, StoreError> {
        let name = node.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        st.nodes.insert(name, node.clone());
        Ok(node.clone())
    }

    async fn update_node_status(&self, node: &ManagedNode) -> Result<ManagedNode, StoreError> {
        let name = node.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        let existing = st.nodes.get_mut(&name).ok_or(StoreError::NotFound {
            kind: "ManagedNode",
            name,
        })?;
        existing.status.clone_from(&node.status);
        Ok(existing.clone())
    }

    async fn list_leases(&self) -> Result<Vec<Lease>, StoreError> {
        Ok(self.inner.read().await.leases.values().cloned().collect())
    }

    async fn get_lease(&self, name: &str) -> Result<Option<Lease>, StoreError> {
        Ok(self.inner.read().await.leases.get(name).cloned())
    }

    async fn create_lease(&self, lease: &Lease) -> Result<Lease, StoreError> {
        let name = lease.metadata.name.clone().unwrap_or_default();
        self.inner.write().await.leases.insert(name, lease.clone());
        Ok(lease.clone())
    }

    async fn replace_lease(&self, lease: &Lease) -> Result<Lease, StoreError> {
        let name = lease.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        if !st.leases.contains_key(&name) {
            return Err(StoreError::NotFound {
                kind: "Lease",
                name,
            });
        }
        st.leases.insert(name, lease.clone());
        Ok(lease.clone())
    }

    async fn update_lease_status(&self, lease: &Lease) -> Result<Lease, StoreError> {
        let name = lease.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        let existing = st.leases.get_mut(&name).ok_or(StoreError::NotFound {
            kind: "Lease",
            name,
        })?;
        existing.status.clone_from(&lease.status);
        Ok(existing.clone())
    }

    async fn list_invites(&self) -> Result<Vec<MemberInvite>, StoreError> {
        Ok(self.inner.read().await.invites.values().cloned().collect())
    }

    async fn get_invite(&self, invite_id: &str) -> Result<Option<MemberInvite>, StoreError> {
        Ok(self.inner.read().await.invites.get(invite_id).cloned())
    }

    async fn create_invite(&self, invite: &MemberInvite) -> Result<MemberInvite, StoreError> {
        let name = invite.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        if st.invites.contains_key(&name) {
            return Err(StoreError::AlreadyExists {
                kind: "MemberInvite",
                name,
            });
        }
        st.invites.insert(name, invite.clone());
        Ok(invite.clone())
    }

    async fn replace_invite(&self, invite: &MemberInvite) -> Result<MemberInvite, StoreError> {
        let name = invite.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        if !st.invites.contains_key(&name) {
            return Err(StoreError::NotFound {
                kind: "MemberInvite",
                name,
            });
        }
        st.invites.insert(name, invite.clone());
        Ok(invite.clone())
    }

    async fn update_invite_status(
        &self,
        invite: &MemberInvite,
    ) -> Result<MemberInvite, StoreError> {
        let name = invite.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        let existing = st.invites.get_mut(&name).ok_or(StoreError::NotFound {
            kind: "MemberInvite",
            name,
        })?;
        existing.status.clone_from(&invite.status);
        Ok(existing.clone())
    }

    async fn list_wg_peers(&self) -> Result<Vec<WgPeer>, StoreError> {
        Ok(self.inner.read().await.wg_peers.values().cloned().collect())
    }

    async fn get_wg_peer(&self, name: &str) -> Result<Option<WgPeer>, StoreError> {
        Ok(self.inner.read().await.wg_peers.get(name).cloned())
    }

    async fn create_wg_peer(&self, peer: &WgPeer) -> Result<WgPeer, StoreError> {
        let name = peer.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        if st.wg_peers.contains_key(&name) {
            return Err(StoreError::AlreadyExists {
                kind: "WgPeer",
                name,
            });
        }
        st.wg_peers.insert(name, peer.clone());
        Ok(peer.clone())
    }

    async fn replace_wg_peer(&self, peer: &WgPeer) -> Result<WgPeer, StoreError> {
        let name = peer.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        if !st.wg_peers.contains_key(&name) {
            return Err(StoreError::NotFound {
                kind: "WgPeer",
                name,
            });
        }
        st.wg_peers.insert(name, peer.clone());
        Ok(peer.clone())
    }

    async fn update_wg_peer_status(&self, peer: &WgPeer) -> Result<WgPeer, StoreError> {
        let name = peer.metadata.name.clone().unwrap_or_default();
        let mut st = self.inner.write().await;
        let existing = st.wg_peers.get_mut(&name).ok_or(StoreError::NotFound {
            kind: "WgPeer",
            name,
        })?;
        existing.status.clone_from(&peer.status);
        Ok(existing.clone())
    }

    async fn sync_member_k8s_isolation(&self, member: &Member) -> Result<(), StoreError> {
        self.inner
            .write()
            .await
            .synced_member_namespaces
            .insert(member.namespace_name(), !member.spec.admin);
        Ok(())
    }

    async fn revoke_member_k8s_access(&self, member: &Member) -> Result<(), StoreError> {
        let mut st = self.inner.write().await;
        st.synced_member_namespaces.remove(&member.namespace_name());
        if !st.revoked_members.contains(&member.spec.username) {
            st.revoked_members.push(member.spec.username.clone());
        }
        Ok(())
    }

    async fn label_k8s_node(&self, node: &ManagedNode) -> Result<(), StoreError> {
        self.inner.write().await.labeled_nodes.insert(
            node.spec.node_name.clone(),
            (node.spec.owner.clone(), node.spec.site.clone()),
        );
        Ok(())
    }

    async fn drain_and_remove_k8s_node(&self, node_name: &str) -> Result<(), StoreError> {
        let mut st = self.inner.write().await;
        if !st.drained_nodes.iter().any(|n| n == node_name) {
            st.drained_nodes.push(node_name.to_string());
        }
        Ok(())
    }
}
