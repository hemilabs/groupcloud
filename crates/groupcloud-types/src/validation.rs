use std::net::{IpAddr, Ipv4Addr};

use base64::Engine;
use thiserror::Error;

/// Inclusive lower bound for groupcloud member UIDs/GIDs.
pub const MIN_UID: u32 = 10_000;
/// Inclusive upper bound for groupcloud member UIDs/GIDs.
pub const MAX_UID: u32 = 59_999;
/// Default lease duration in days.
pub const DEFAULT_LEASE_DAYS: u32 = 7;
/// Maximum allowed lease duration in days.
pub const MAX_LEASE_DAYS: u32 = 30;
/// Default single-use member invite TTL in hours.
pub const DEFAULT_INVITE_TTL_HOURS: u32 = 24;
/// Maximum single-use member invite TTL in hours (7 days).
pub const MAX_INVITE_TTL_HOURS: u32 = 168;
/// Default stale device / `WireGuard` peer auto-reap threshold in days.
pub const DEFAULT_STALE_DEVICE_DAYS: u32 = 90;
/// Default `WireGuard` UDP listen port for cluster nodes.
pub const DEFAULT_WG_PORT: u16 = 51820;
/// Default `WireGuard` CIDR for cluster nodes (control planes + workers).
pub const DEFAULT_NODE_WG_SUBNET: &str = "10.200.0.0/16";
/// Default `WireGuard` CIDR for optional member OS-level `WireGuard` peers.
pub const DEFAULT_MEMBER_WG_SUBNET: &str = "10.201.0.0/16";

const RESERVED_USERNAMES: &[&str] = &[
    "root",
    "groupcloud",
    "gc-admin",
    "admin",
    "administrator",
    "nobody",
    "nogroup",
    "ubuntu",
    "debian",
    "daemon",
    "bin",
    "sys",
    "sync",
    "systemd-network",
    "systemd-resolve",
    "sshd",
    "k3s",
    "garage",
    "juicefs",
    "all",
    "default",
    "kube-system",
];

const ALLOWED_SSH_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("invalid username '{0}': must match ^[a-z][a-z0-9-]{{0,30}}$ and not be reserved")]
    InvalidUsername(String),
    #[error("invalid site name '{0}': must match ^[a-z0-9][a-z0-9-]{{0,62}}$")]
    InvalidSiteName(String),
    #[error("invalid node name '{0}': must be a valid DNS-1123 subdomain label (1..=63 chars)")]
    InvalidNodeName(String),
    #[error("invalid device name '{0}': must be 1..=63 lowercase chars [a-z0-9._-]")]
    InvalidDeviceName(String),
    #[error("invalid UID {0}: must be in range {MIN_UID}..={MAX_UID}")]
    InvalidUid(u32),
    #[error("invalid lease duration {days} days: must be in range 1..={max}")]
    InvalidLeaseDays { days: u32, max: u32 },
    #[error("invalid SSH public key: {0}")]
    InvalidSshKey(String),
    #[error("invalid WireGuard public key: {0}")]
    InvalidWgKey(String),
    #[error("invalid IPv4 address '{0}'")]
    InvalidIpv4(String),
    #[error("invalid host or IP address '{0}'")]
    InvalidHost(String),
    #[error("invalid network endpoint '{0}'")]
    InvalidEndpoint(String),
    #[error("invalid version string '{0}': must be 1..=128 ASCII chars in [A-Za-z0-9._+-]")]
    InvalidVersion(String),
}

/// Validates a member username (compatible with POSIX usernames and Kubernetes namespaces).
pub fn validate_member_name(name: &str) -> Result<(), ValidationError> {
    if name.is_empty() || name.len() > 31 || RESERVED_USERNAMES.contains(&name) {
        return Err(ValidationError::InvalidUsername(name.to_string()));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() || bytes[bytes.len() - 1] == b'-' {
        return Err(ValidationError::InvalidUsername(name.to_string()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ValidationError::InvalidUsername(name.to_string()));
    }
    Ok(())
}

/// Validates a site or region label value.
pub fn validate_site_name(site: &str) -> Result<(), ValidationError> {
    if !is_dns_label(site) {
        return Err(ValidationError::InvalidSiteName(site.to_string()));
    }
    Ok(())
}

/// Validates a Kubernetes node name (DNS-1123 label).
pub fn validate_node_name(node: &str) -> Result<(), ValidationError> {
    if !is_dns_label(node) {
        return Err(ValidationError::InvalidNodeName(node.to_string()));
    }
    Ok(())
}

/// Validates a member device or `WireGuard` peer name (DNS-1123 label).
pub fn validate_device_name(name: &str) -> Result<(), ValidationError> {
    if !is_dns_label(name) {
        return Err(ValidationError::InvalidDeviceName(name.to_string()));
    }
    Ok(())
}

fn is_dns_label(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let bytes = s.as_bytes();
    let starts_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let ends_ok =
        bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit();
    starts_ok
        && ends_ok
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validates that a UID falls in the dedicated groupcloud member range.
pub fn validate_uid(uid: u32) -> Result<(), ValidationError> {
    if (MIN_UID..=MAX_UID).contains(&uid) {
        Ok(())
    } else {
        Err(ValidationError::InvalidUid(uid))
    }
}

/// Validates a requested lease duration against a configured maximum.
pub fn validate_lease_days(days: u32, max_days: u32) -> Result<(), ValidationError> {
    if days >= 1 && days <= max_days {
        Ok(())
    } else {
        Err(ValidationError::InvalidLeaseDays {
            days,
            max: max_days,
        })
    }
}

/// Validates and normalizes a standard base64 `WireGuard` public key (32 raw bytes, 44 base64 chars).
pub fn validate_wg_public_key(raw: &str) -> Result<String, ValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(ValidationError::InvalidWgKey(
            "must be non-empty base64 without whitespace or control characters".to_string(),
        ));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| ValidationError::InvalidWgKey(format!("invalid base64: {e}")))?;
    if decoded.len() != 32 {
        return Err(ValidationError::InvalidWgKey(format!(
            "expected 32 decoded bytes, got {}",
            decoded.len()
        )));
    }
    if decoded.iter().all(|&b| b == 0) {
        return Err(ValidationError::InvalidWgKey(
            "all-zero WireGuard key is forbidden".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates an IPv4 address string and returns its canonical string form.
pub fn validate_ipv4_addr(raw: &str) -> Result<Ipv4Addr, ValidationError> {
    raw.trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| ValidationError::InvalidIpv4(raw.to_string()))
}

/// Validates an IPv4 address, IPv6 address (with or without brackets), or RFC-1123 hostname.
/// Rejects whitespace, control characters, leading hyphens, and SSH/config metacharacters.
pub fn validate_host_or_ip(raw: &str) -> Result<String, ValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ValidationError::InvalidHost(raw.to_string()));
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return Ok(unbracketed.to_string());
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') || trimmed.starts_with('.') {
        return Err(ValidationError::InvalidHost(raw.to_string()));
    }
    let labels: Vec<&str> = trimmed.trim_end_matches('.').split('.').collect();
    if labels.is_empty() {
        return Err(ValidationError::InvalidHost(raw.to_string()));
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(ValidationError::InvalidHost(raw.to_string()));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(ValidationError::InvalidHost(raw.to_string()));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(ValidationError::InvalidHost(raw.to_string()));
        }
    }
    Ok(trimmed.to_string())
}

/// Validates a `WireGuard` or SSH `host:port` endpoint string (rejecting whitespace/control chars).
pub fn validate_endpoint(raw: &str) -> Result<String, ValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ValidationError::InvalidEndpoint(raw.to_string()));
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(ValidationError::InvalidEndpoint(raw.to_string()));
    };
    validate_host_or_ip(host).map_err(|_| ValidationError::InvalidEndpoint(raw.to_string()))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| ValidationError::InvalidEndpoint(raw.to_string()))?;
    if port == 0 {
        return Err(ValidationError::InvalidEndpoint(raw.to_string()));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes an OpenSSH public key line, rejecting options, control characters,
/// or injection payloads. Returns `<key-type> <base64-blob>` (stripping comments to prevent
/// injection into `authorized_keys` lines).
pub fn validate_ssh_public_key(raw: &str) -> Result<String, ValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::InvalidSshKey("empty key".to_string()));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ValidationError::InvalidSshKey(
            "contains control characters or newlines".to_string(),
        ));
    }

    let mut parts = trimmed.split_whitespace();
    let key_type = parts
        .next()
        .ok_or_else(|| ValidationError::InvalidSshKey("missing key type".to_string()))?;
    if !ALLOWED_SSH_KEY_TYPES.contains(&key_type) {
        return Err(ValidationError::InvalidSshKey(format!(
            "unsupported key type or unexpected prefix options: '{key_type}'"
        )));
    }
    let key_blob = parts
        .next()
        .ok_or_else(|| ValidationError::InvalidSshKey("missing key data".to_string()))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(key_blob)
        .map_err(|e| ValidationError::InvalidSshKey(format!("invalid base64 key blob: {e}")))?;
    if decoded.len() < 16 {
        return Err(ValidationError::InvalidSshKey(
            "key blob too short".to_string(),
        ));
    }
    // Verify the wire-format algorithm prefix inside the SSH blob matches key_type.
    if decoded.len() < 4 {
        return Err(ValidationError::InvalidSshKey(
            "truncated key blob".to_string(),
        ));
    }
    let alg_len = u32::from_be_bytes([decoded[0], decoded[1], decoded[2], decoded[3]]) as usize;
    if decoded.len() < 4 + alg_len {
        return Err(ValidationError::InvalidSshKey(
            "malformed SSH wire header".to_string(),
        ));
    }
    let wire_alg = std::str::from_utf8(&decoded[4..4 + alg_len])
        .map_err(|_| ValidationError::InvalidSshKey("non-UTF8 algorithm name".to_string()))?;
    if wire_alg != key_type {
        return Err(ValidationError::InvalidSshKey(format!(
            "key type '{key_type}' does not match blob algorithm '{wire_alg}'"
        )));
    }

    Ok(format!("{key_type} {key_blob}"))
}

/// Validates a target software version string (e.g. `0.2.0`, `v1.31.4+k3s1`) to prevent
/// whitespace, control character, or shell metacharacter injection.
pub fn validate_version_string(version: &str) -> Result<String, ValidationError> {
    let trimmed = version.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
    {
        return Err(ValidationError::InvalidVersion(version.to_string()));
    }
    Ok(trimmed.to_string())
}
