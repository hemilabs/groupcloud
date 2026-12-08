//! Shared Kubernetes CRDs, RPC/HTTP wire types, and validation helpers for groupcloud.

pub mod crd;
pub mod crypto;
pub mod protocol;
pub mod validation;

pub use crd::{
    JoinToken, JoinTokenSpec, JoinTokenStatus, Lease, LeasePhase, LeaseSpec, LeaseStatus,
    ManagedNode, ManagedNodeSpec, ManagedNodeStatus, Member, MemberSpec, MemberStatus, NodePhase,
    NodeRole, ResourceQuotaSpec, API_GROUP, API_VERSION, LABEL_OWNER, LABEL_ROLE, LABEL_SITE,
    MEMBER_NAMESPACE_PREFIX, SYSTEM_NAMESPACE,
};
pub use crypto::{constant_time_eq_hex, generate_secret_token, sha256_bytes_hex, sha256_hex};
pub use protocol::{
    AgentLeaseSpec, AgentSyncRequest, AgentSyncResponse, ClusterHealthReport, ClusterStatus,
    EnrollRequest, EnrollResponse, GatewayError, GatewayRequest, GatewayResponse, HealthFinding,
    HealthSeverity, LeaseSummary, LeaseTarget, MemberSummary, NodeJoinSnippet, NodeSummary,
};
pub use validation::{
    validate_lease_days, validate_member_name, validate_node_name, validate_site_name,
    validate_ssh_public_key, validate_uid, validate_version_string, ValidationError,
    DEFAULT_LEASE_DAYS, MAX_LEASE_DAYS, MAX_UID, MIN_UID,
};
