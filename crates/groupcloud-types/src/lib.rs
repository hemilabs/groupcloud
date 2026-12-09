//! Shared Kubernetes CRDs, RPC/HTTP wire types, crypto, invite codec, and validation helpers for groupcloud.

pub mod crd;
pub mod crypto;
pub mod invite;
pub mod protocol;
pub mod validation;

pub use crd::{
    DeviceKey, JoinToken, JoinTokenSpec, JoinTokenStatus, Lease, LeasePhase, LeaseSpec,
    LeaseStatus, ManagedNode, ManagedNodeSpec, ManagedNodeStatus, Member, MemberInvite,
    MemberInviteSpec, MemberInviteStatus, MemberSpec, MemberStatus, NodePhase, NodeRole,
    ResourceQuotaSpec, WgPeer, WgPeerSpec, WgPeerStatus, API_GROUP, API_VERSION, LABEL_OWNER,
    LABEL_ROLE, LABEL_SITE, MEMBER_NAMESPACE_PREFIX, SYSTEM_NAMESPACE,
};
pub use crypto::{
    constant_time_eq_hex, ed25519_ssh_keypair_from_seed, generate_ed25519_ssh_keypair,
    generate_secret_token, generate_wg_keypair, sha256_bytes_hex, sha256_hex,
    wg_public_from_private, Ed25519SshKeypair, WgKeypair,
};
pub use invite::{
    decode_invite, encode_invite, CpGatewayEndpoint, InviteCodecError, InvitePayload,
    INVITE_PREFIX_V1, INVITE_VERSION_V1,
};
pub use protocol::{
    AgentLeaseSpec, AgentSyncRequest, AgentSyncResponse, ClusterHealthReport, ClusterStatus,
    DeviceSummary, EnrollRequest, EnrollResponse, GatewayError, GatewayRequest, GatewayResponse,
    HealthFinding, HealthSeverity, InviteSummary, LeaseSummary, LeaseTarget, MemberEnrollRequest,
    MemberEnrollResponse, MemberSummary, MintedInvite, NodeJoinSnippet, NodeSummary,
    WgClientConfigResponse, WgInterfaceConfig, WgPeerConfig, WgPeerSummary,
};
pub use validation::{
    validate_device_name, validate_endpoint, validate_host_or_ip, validate_ipv4_addr,
    validate_lease_days, validate_member_name, validate_node_name, validate_site_name,
    validate_ssh_public_key, validate_uid, validate_version_string, validate_wg_public_key,
    ValidationError, DEFAULT_INVITE_TTL_HOURS, DEFAULT_LEASE_DAYS, DEFAULT_MEMBER_WG_SUBNET,
    DEFAULT_NODE_WG_SUBNET, DEFAULT_STALE_DEVICE_DAYS, DEFAULT_WG_PORT, MAX_INVITE_TTL_HOURS,
    MAX_LEASE_DAYS, MAX_UID, MIN_UID,
};
