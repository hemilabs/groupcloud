use base64::Engine;
use ed25519_dalek::SigningKey;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

/// Generates a cryptographically random URL-safe secret token (32 random bytes, 64 hex chars).
pub fn generate_secret_token() -> String {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Computes the lowercase hex SHA-256 digest of a UTF-8 string.
pub fn sha256_hex(input: &str) -> String {
    sha256_bytes_hex(input.as_bytes())
}

/// Computes the lowercase hex SHA-256 digest of arbitrary bytes.
pub fn sha256_bytes_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

/// Compares two hex-encoded digests in constant time.
pub fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// A `WireGuard` Curve25519 keypair encoded in standard base64 (44 chars each).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgKeypair {
    pub private_key: String,
    pub public_key: String,
}

/// Generates a fresh `WireGuard` Curve25519 keypair using OS randomness.
pub fn generate_wg_keypair() -> WgKeypair {
    let secret = X25519StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = X25519PublicKey::from(&secret);
    WgKeypair {
        private_key: base64::engine::general_purpose::STANDARD.encode(secret.to_bytes()),
        public_key: base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
    }
}

/// Derives the standard base64 `WireGuard` public key from a standard base64 32-byte private key.
pub fn wg_public_from_private(private_b64: &str) -> Result<String, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(private_b64.trim())
        .map_err(|e| format!("invalid base64 WireGuard private key: {e}"))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| "WireGuard private key must decode to exactly 32 bytes".to_string())?;
    let secret = X25519StaticSecret::from(bytes);
    let public = X25519PublicKey::from(&secret);
    Ok(base64::engine::general_purpose::STANDARD.encode(public.as_bytes()))
}

/// An Ed25519 OpenSSH keypair generated purely in Rust (no `ssh-keygen` subprocess needed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519SshKeypair {
    pub seed: [u8; 32],
    /// Unencrypted `-----BEGIN OPENSSH PRIVATE KEY-----` PEM suitable for `ssh -i`.
    pub private_pem: String,
    /// Canonical `ssh-ed25519 <base64>` public key line (no comment).
    pub public_key: String,
}

/// Generates a fresh Ed25519 OpenSSH keypair with OS randomness.
pub fn generate_ed25519_ssh_keypair(comment: &str) -> Ed25519SshKeypair {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    ed25519_ssh_keypair_from_seed(seed, comment)
}

/// Deterministically derives an OpenSSH Ed25519 private PEM and public key line from a 32-byte seed.
pub fn ed25519_ssh_keypair_from_seed(seed: [u8; 32], comment: &str) -> Ed25519SshKeypair {
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    let pub_bytes = verifying.to_bytes();

    // OpenSSH public key wire blob: string "ssh-ed25519" + string <32-byte pubkey>.
    let mut pub_blob = Vec::with_capacity(4 + 11 + 4 + 32);
    push_ssh_str(&mut pub_blob, b"ssh-ed25519");
    push_ssh_str(&mut pub_blob, &pub_bytes);
    let public_key = format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(&pub_blob)
    );

    // Deterministic checkint derived from seed (safe for unencrypted key file).
    let check_digest = Sha256::digest(seed);
    let checkint = u32::from_be_bytes([
        check_digest[0],
        check_digest[1],
        check_digest[2],
        check_digest[3],
    ]);

    let mut priv_section = Vec::with_capacity(128);
    priv_section.extend_from_slice(&checkint.to_be_bytes());
    priv_section.extend_from_slice(&checkint.to_be_bytes());
    push_ssh_str(&mut priv_section, b"ssh-ed25519");
    push_ssh_str(&mut priv_section, &pub_bytes);
    let mut sk64 = [0u8; 64];
    sk64[..32].copy_from_slice(&seed);
    sk64[32..].copy_from_slice(&pub_bytes);
    push_ssh_str(&mut priv_section, &sk64);
    push_ssh_str(&mut priv_section, comment.as_bytes());

    // Pad private section with 1, 2, 3, ... to an 8-byte cipher block boundary (cipher=none -> 8).
    let mut pad_byte: u8 = 1;
    while priv_section.len() % 8 != 0 {
        priv_section.push(pad_byte);
        pad_byte = pad_byte.wrapping_add(1);
    }

    let mut envelope = Vec::with_capacity(64 + pub_blob.len() + priv_section.len());
    envelope.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_str(&mut envelope, b"none"); // ciphername
    push_ssh_str(&mut envelope, b"none"); // kdfname
    push_ssh_str(&mut envelope, b""); // kdfoptions
    envelope.extend_from_slice(&1u32.to_be_bytes()); // number of keys
    push_ssh_str(&mut envelope, &pub_blob);
    push_ssh_str(&mut envelope, &priv_section);

    let b64 = base64::engine::general_purpose::STANDARD.encode(&envelope);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

    Ed25519SshKeypair {
        seed,
        private_pem: pem,
        public_key,
    }
}

fn push_ssh_str(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}
