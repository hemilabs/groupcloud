//! SHA-256-verified atomic `gcl self-update` from GitHub releases.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use groupcloud_types::sha256_bytes_hex;

/// Default release download base URL for `gcl self-update`.
pub const DEFAULT_SELF_UPDATE_BASE_URL: &str =
    "https://github.com/hemilabs/groupcloud/releases/latest/download";

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Returns the canonical release asset filename for the current OS and CPU architecture.
pub fn release_asset_name() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("gcl-linux-x86_64"),
        ("linux", "aarch64") => Ok("gcl-linux-aarch64"),
        ("macos", "aarch64") => Ok("gcl-darwin-arm64"),
        ("macos", "x86_64") => Ok("gcl-darwin-x86_64"),
        ("windows", "x86_64") => Ok("gcl-windows-x86_64.exe"),
        (os, arch) => bail!("unsupported platform for gcl self-update: {os}/{arch}"),
    }
}

/// Parses a standard `sha256sum` manifest (`<hex>  <filename>`) for `asset`.
pub fn lookup_sha256_in_sums(sums_text: &str, asset: &str) -> Result<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let clean_name = name.trim_start_matches('*');
        if clean_name == asset {
            let lower = hash.to_ascii_lowercase();
            if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("malformed SHA-256 digest for {asset} in SHA256SUMS");
            }
            return Ok(lower);
        }
    }
    bail!("asset '{asset}' not found in SHA256SUMS")
}

/// Downloads `SHA256SUMS` and the platform `gcl` binary from `release_base_url`, verifies the
/// SHA-256 digest, and atomically replaces `target_exe`.
pub async fn run_self_update(release_base_url: &str, target_exe: &Path) -> Result<String> {
    let asset = release_asset_name()?;
    run_self_update_for_asset(release_base_url, asset, target_exe).await
}

/// Inner testable helper allowing explicit asset selection.
pub async fn run_self_update_for_asset(
    release_base_url: &str,
    asset: &str,
    target_exe: &Path,
) -> Result<String> {
    let base = release_base_url.trim_end_matches('/');
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .context("building HTTP client for self-update")?;

    let sums_url = format!("{base}/SHA256SUMS");
    let sums_resp = http
        .get(&sums_url)
        .send()
        .await
        .with_context(|| format!("fetching {sums_url}"))?;
    if !sums_resp.status().is_success() {
        bail!("failed fetching {sums_url}: HTTP {}", sums_resp.status());
    }
    let sums_text = sums_resp.text().await?;
    let expected_sha = lookup_sha256_in_sums(&sums_text, asset)?;

    // Check if the current executable already matches the latest SHA-256.
    if let Ok(current_bytes) = std::fs::read(target_exe) {
        if sha256_bytes_hex(&current_bytes) == expected_sha {
            return Ok(format!(
                "gcl is already up to date ({asset}, sha256={expected_sha})"
            ));
        }
    }

    let bin_url = format!("{base}/{asset}");
    let bin_resp = http
        .get(&bin_url)
        .send()
        .await
        .with_context(|| format!("downloading {bin_url}"))?;
    if !bin_resp.status().is_success() {
        bail!("failed downloading {bin_url}: HTTP {}", bin_resp.status());
    }
    let bytes = bin_resp.bytes().await?;
    let actual_sha = sha256_bytes_hex(&bytes);
    if actual_sha != expected_sha {
        bail!("SHA-256 verification failed for {asset}: expected {expected_sha}, got {actual_sha}");
    }

    let parent = target_exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid target path {}", target_exe.display()))?;
    let tmp_path = parent.join(format!(".gcl-update-{}.tmp", std::process::id()));
    let guard = TempFileGuard::new(tmp_path.clone());
    std::fs::write(&tmp_path, &bytes)
        .with_context(|| format!("writing temp binary {}", tmp_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp_path, target_exe).with_context(|| {
        format!(
            "replacing {} with {}",
            target_exe.display(),
            tmp_path.display()
        )
    })?;
    // Prevent Drop from deleting the renamed file if anything lingered.
    std::mem::forget(guard);

    Ok(format!(
        "updated {} ({asset}, sha256={expected_sha})",
        target_exe.display()
    ))
}
