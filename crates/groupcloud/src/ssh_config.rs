//! Managed `~/.config/groupcloud/ssh_config` and `known_hosts` generation for zero-prompt
//! `ssh <node>.gc`, `ssh dev.gc`, and `scp` to leased boxes.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;
use groupcloud_types::{
    validate_host_or_ip, validate_member_name, validate_node_name, validate_ssh_public_key,
    LeasePhase, LeaseSummary,
};

use crate::ssh::write_secret_file_atomic;

/// Renders `~/.config/groupcloud/ssh_config` and `~/.config/groupcloud/known_hosts` for all
/// active leases belonging to `member`.
///
/// Uses `HostKeyAlias <node_name>.gc` on both `<node_name>.gc` and `dev.gc` so OpenSSH keys
/// host-key verification on the actual node name — preventing `REMOTE HOST IDENTIFICATION HAS
/// CHANGED` warnings whenever `dev.gc` moves to a newly leased box.
///
/// Strictly validates `member`, `node_name`, `connect_addr`, and `ssh_host_pubkey` to prevent
/// OpenSSH config or `known_hosts` directive injection.
pub fn render_managed_ssh_files(
    member: &str,
    identity_path: Option<&Path>,
    known_hosts_path: &Path,
    leases: &[LeaseSummary],
) -> (String, String) {
    let mut cfg = String::from("# Managed by gcl. Do not edit manually.\n");
    let mut kh = String::from("# Managed by gcl. Do not edit manually.\n");

    if validate_member_name(member).is_err() {
        return (cfg, kh);
    }

    let now = Utc::now();
    let mut active: Vec<&LeaseSummary> = leases
        .iter()
        .filter(|l| {
            l.member == member
                && l.expires_at > now
                && !matches!(l.phase, LeasePhase::Expired | LeasePhase::Released)
        })
        .collect();
    // Sort newest-expiring first, preferring public-IP boxes first for `dev.gc`.
    active.sort_by(|a, b| {
        a.behind_nat
            .cmp(&b.behind_nat)
            .then_with(|| b.expires_at.cmp(&a.expires_at))
            .then_with(|| a.node_name.cmp(&b.node_name))
    });

    let mut seen_nodes = std::collections::HashSet::new();
    let mut dev_alias_written = false;

    for lease in active {
        if validate_node_name(&lease.node_name).is_err() {
            continue;
        }
        let Some(raw_addr) = lease_connect_addr(lease) else {
            continue;
        };
        let Ok(connect_addr) = validate_host_or_ip(raw_addr) else {
            continue;
        };
        let host_alias = format!("{}.gc", lease.node_name);
        let validated_hk = lease
            .ssh_host_pubkey
            .as_deref()
            .and_then(|k| validate_ssh_public_key(k).ok());
        let has_host_key = validated_hk.is_some();

        if seen_nodes.insert(lease.node_name.clone()) {
            if let Some(ref hk) = validated_hk {
                let _ = writeln!(kh, "{host_alias} {hk}");
            }
            write_host_stanza(
                &mut cfg,
                &host_alias,
                &host_alias,
                &connect_addr,
                member,
                identity_path,
                known_hosts_path,
                has_host_key,
            );
        }

        if !dev_alias_written {
            write_host_stanza(
                &mut cfg,
                "dev.gc",
                &host_alias,
                &connect_addr,
                member,
                identity_path,
                known_hosts_path,
                has_host_key,
            );
            dev_alias_written = true;
        }
    }

    (cfg, kh)
}

/// Returns the best SSH destination address for a lease:
/// - Public-IP datacenter nodes (`!behind_nat`): `public_ip` (falling back to `tailnet_ip`).
/// - Home/NAT nodes (`behind_nat`): `tailnet_ip` (`wg0` IP, reached via optional WG).
pub fn lease_connect_addr(lease: &LeaseSummary) -> Option<&str> {
    if !lease.behind_nat {
        if let Some(ref pub_ip) = lease.public_ip {
            if !pub_ip.trim().is_empty() {
                return Some(pub_ip.as_str());
            }
        }
    }
    lease.tailnet_ip.as_deref().filter(|s| !s.trim().is_empty())
}

#[allow(clippy::too_many_arguments)]
fn write_host_stanza(
    out: &mut String,
    host_pattern: &str,
    host_key_alias: &str,
    hostname: &str,
    user: &str,
    identity_path: Option<&Path>,
    known_hosts_path: &Path,
    strict_known_hosts: bool,
) {
    let _ = writeln!(out, "\nHost {host_pattern}");
    let _ = writeln!(out, "  HostName {hostname}");
    let _ = writeln!(out, "  HostKeyAlias {host_key_alias}");
    let _ = writeln!(out, "  User {user}");
    if let Some(id) = identity_path {
        let _ = writeln!(out, "  IdentityFile \"{}\"", id.display());
        let _ = writeln!(out, "  IdentitiesOnly yes");
    }
    let _ = writeln!(
        out,
        "  UserKnownHostsFile \"{}\"",
        known_hosts_path.display()
    );
    let _ = writeln!(
        out,
        "  StrictHostKeyChecking {}",
        if strict_known_hosts {
            "yes"
        } else {
            "accept-new"
        }
    );
}

/// Atomically writes `~/.config/groupcloud/ssh_config` and `~/.config/groupcloud/known_hosts`
/// with mode `0o600`.
pub fn write_managed_ssh_files(
    ssh_config_path: &Path,
    known_hosts_path: &Path,
    member: &str,
    identity_path: Option<&Path>,
    leases: &[LeaseSummary],
) -> Result<()> {
    let (cfg, kh) = render_managed_ssh_files(member, identity_path, known_hosts_path, leases);
    for (path, content) in [(ssh_config_path, cfg), (known_hosts_path, kh)] {
        write_secret_file_atomic(path, content.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

/// Idempotently prepends `Include "<managed_ssh_config>"` at the top of `user_ssh_config`
/// (`~/.ssh/config`) using atomic replacement. Returns `true` if the file was modified.
pub fn ensure_user_ssh_include(user_ssh_config: &Path, managed_ssh_config: &Path) -> Result<bool> {
    let include_line = format!("Include \"{}\"", managed_ssh_config.display());
    let existing = if user_ssh_config.exists() {
        std::fs::read_to_string(user_ssh_config)
            .with_context(|| format!("reading {}", user_ssh_config.display()))?
    } else {
        String::new()
    };

    if existing.lines().any(|l| l.trim() == include_line) {
        return Ok(false);
    }

    if let Some(parent) = user_ssh_config.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating dir {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let updated = if existing.is_empty() {
        format!("{include_line}\n")
    } else {
        format!("{include_line}\n\n{existing}")
    };
    write_secret_file_atomic(user_ssh_config, updated.as_bytes())
        .with_context(|| format!("writing {}", user_ssh_config.display()))?;
    Ok(true)
}
