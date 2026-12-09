//! Compact single-string SSH invite codec (`gc1_<base64url(CBOR)>`).
//!
//! Each invite carries the cluster name, one or more control-plane SSH gateway endpoints with
//! pinned SSH host public keys (hard stop against MITM/TOFU), and a 32-byte single-use ephemeral
//! Ed25519 seed that authenticates the `enroll` SSH gateway command on the control plane.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::validation::validate_ssh_public_key;

/// Canonical prefix for v1 groupcloud invite strings.
pub const INVITE_PREFIX_V1: &str = "gc1_";
/// Protocol version encoded inside `gc1_` CBOR invites.
pub const INVITE_VERSION_V1: u8 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InviteCodecError {
    #[error("invite string must start with '{INVITE_PREFIX_V1}'")]
    InvalidPrefix,
    #[error("invalid base64url invite encoding: {0}")]
    InvalidBase64(String),
    #[error("invalid CBOR invite payload: {0}")]
    InvalidCbor(String),
    #[error("unsupported invite version {0} (run `gcl self-update`)")]
    UnsupportedVersion(u8),
    #[error("invalid invite field '{field}': {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
}

/// Control-plane SSH gateway endpoint with optional pinned SSH host public key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CpGatewayEndpoint {
    /// Public IPv4/IPv6 or DNS hostname of the control-plane SSH gateway.
    pub host: String,
    /// SSH port (default 22).
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// Optional pinned OpenSSH host public key (`ssh-ed25519 AAAA...`) for zero-TOFU verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pubkey: Option<String>,
}

const fn default_ssh_port() -> u16 {
    22
}

mod seed_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(seed: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(seed)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SeedVisitor;
        impl<'de> serde::de::Visitor<'de> for SeedVisitor {
            type Value = [u8; 32];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "32-byte Ed25519 seed")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"32 bytes"))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 32];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &"32 bytes"))?;
                }
                Ok(out)
            }
        }
        deserializer.deserialize_bytes(SeedVisitor)
    }
}

/// Decoded payload inside a `gc1_` single-use SSH invite string.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvitePayload {
    pub v: u8,
    pub cluster: String,
    pub gateways: Vec<CpGatewayEndpoint>,
    #[serde(with = "seed_bytes")]
    pub seed: [u8; 32],
}

impl InvitePayload {
    pub fn v1(
        cluster: impl Into<String>,
        gateways: Vec<CpGatewayEndpoint>,
        seed: [u8; 32],
    ) -> Self {
        Self {
            v: INVITE_VERSION_V1,
            cluster: cluster.into(),
            gateways,
            seed,
        }
    }

    pub fn validate(&self) -> Result<(), InviteCodecError> {
        if self.v != INVITE_VERSION_V1 {
            return Err(InviteCodecError::UnsupportedVersion(self.v));
        }
        if self.cluster.trim().is_empty()
            || self
                .cluster
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(InviteCodecError::InvalidField {
                field: "cluster",
                reason: "must be non-empty without whitespace or control characters",
            });
        }
        if self.gateways.is_empty() {
            return Err(InviteCodecError::InvalidField {
                field: "gateways",
                reason: "must contain at least one control-plane gateway endpoint",
            });
        }
        for gw in &self.gateways {
            if gw.host.trim().is_empty()
                || gw.host.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(InviteCodecError::InvalidField {
                    field: "gateways.host",
                    reason: "must be non-empty without whitespace or control characters",
                });
            }
            if gw.port == 0 {
                return Err(InviteCodecError::InvalidField {
                    field: "gateways.port",
                    reason: "must be non-zero",
                });
            }
            if let Some(ref pk) = gw.host_pubkey {
                if validate_ssh_public_key(pk).is_err() {
                    return Err(InviteCodecError::InvalidField {
                        field: "gateways.host_pubkey",
                        reason: "must be a valid OpenSSH public key",
                    });
                }
            }
        }
        if self.seed.iter().all(|&b| b == 0) {
            return Err(InviteCodecError::InvalidField {
                field: "seed",
                reason: "must not be all zeros",
            });
        }
        Ok(())
    }
}

/// Encodes an `InvitePayload` as `gc1_<base64url(CBOR)>`.
pub fn encode_invite(payload: &InvitePayload) -> Result<String, InviteCodecError> {
    payload.validate()?;
    let mut cbor = Vec::new();
    ciborium::into_writer(payload, &mut cbor)
        .map_err(|e| InviteCodecError::InvalidCbor(e.to_string()))?;
    Ok(format!(
        "{INVITE_PREFIX_V1}{}",
        URL_SAFE_NO_PAD.encode(cbor)
    ))
}

/// Decodes and validates a `gc1_<base64url(CBOR)>` invite string.
pub fn decode_invite(encoded: &str) -> Result<InvitePayload, InviteCodecError> {
    let trimmed = encoded.trim();
    let Some(b64) = trimmed.strip_prefix(INVITE_PREFIX_V1) else {
        return Err(InviteCodecError::InvalidPrefix);
    };
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| InviteCodecError::InvalidBase64(e.to_string()))?;
    let payload: InvitePayload = ciborium::from_reader(bytes.as_slice())
        .map_err(|e| InviteCodecError::InvalidCbor(e.to_string()))?;
    payload.validate()?;
    Ok(payload)
}
