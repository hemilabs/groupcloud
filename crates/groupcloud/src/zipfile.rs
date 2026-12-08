//! Minimal, std-only ZIP archive writer (STORED entries with IEEE CRC-32 and Unix permissions).

use std::io::Write;
use std::path::Path;

use anyhow::{bail, Context, Result};

/// A single file entry to include in a ZIP archive.
#[derive(Debug, Clone)]
pub struct ZipEntry<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
    /// Unix file permission bits (e.g. `0o755` for scripts, `0o644` for text files).
    pub unix_mode: u32,
}

/// Computes standard IEEE 802.3 CRC-32 (PKZIP polynomial `0xedb8_8320`).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Encodes `entries` as a standard PKZIP archive using STORED (uncompressed) entries.
pub fn build_zip(entries: &[ZipEntry<'_>]) -> Result<Vec<u8>> {
    if entries.len() > usize::from(u16::MAX) {
        bail!("too many ZIP entries ({})", entries.len());
    }

    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    // Fixed DOS timestamp: 2026-01-01 00:00:00 (deterministic archives).
    let mod_time: u16 = 0;
    let mod_date: u16 = ((2026 - 1980) << 9) | (1 << 5) | 1;

    for entry in entries {
        let name_bytes = entry.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .with_context(|| format!("ZIP entry name too long: {}", entry.name))?;
        let data_len = u32::try_from(entry.data.len())
            .with_context(|| format!("ZIP entry data too large: {}", entry.name))?;
        let local_header_offset =
            u32::try_from(out.len()).context("ZIP archive exceeded 4 GiB offset limit")?;
        let checksum = crc32(entry.data);
        // UTF-8 filename flag (bit 11).
        let flags: u16 = 1 << 11;
        let compression_stored: u16 = 0;

        // Local file header (30 bytes + filename).
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&compression_stored.to_le_bytes());
        out.extend_from_slice(&mod_time.to_le_bytes());
        out.extend_from_slice(&mod_date.to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // extra field length
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(entry.data);

        // External attributes: regular file (0o100000) + unix_mode in high 16 bits.
        let ext_attr: u32 = ((0o100_000 | (entry.unix_mode & 0o7777)) << 16) & 0xffff_0000;

        // Central directory header (46 bytes + filename).
        central_dir.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        central_dir.extend_from_slice(&0x0314_u16.to_le_bytes()); // version made by: Unix (0x03), 2.0 (0x14)
        central_dir.extend_from_slice(&20_u16.to_le_bytes()); // version needed: 2.0
        central_dir.extend_from_slice(&flags.to_le_bytes());
        central_dir.extend_from_slice(&compression_stored.to_le_bytes());
        central_dir.extend_from_slice(&mod_time.to_le_bytes());
        central_dir.extend_from_slice(&mod_date.to_le_bytes());
        central_dir.extend_from_slice(&checksum.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0_u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0_u16.to_le_bytes()); // disk number start
        central_dir.extend_from_slice(&0_u16.to_le_bytes()); // internal file attrs
        central_dir.extend_from_slice(&ext_attr.to_le_bytes());
        central_dir.extend_from_slice(&local_header_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len()).context("ZIP central directory offset overflow")?;
    let cd_size =
        u32::try_from(central_dir.len()).context("ZIP central directory size overflow")?;
    let count = u16::try_from(entries.len()).context("ZIP entry count overflow")?;

    out.extend_from_slice(&central_dir);

    // End of central directory record (22 bytes).
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0_u16.to_le_bytes()); // disk with central dir
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // comment length

    Ok(out)
}

/// Writes `entries` to a ZIP file on disk, creating parent directories if needed.
pub fn write_zip_file(path: &Path, entries: &[ZipEntry<'_>]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
    }
    let bytes = build_zip(entries)?;
    let mut file =
        std::fs::File::create(path).with_context(|| format!("creating {}", path.display()))?;
    file.write_all(&bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}
