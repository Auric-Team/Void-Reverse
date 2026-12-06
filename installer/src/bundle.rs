use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Cursor, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PKG_MAGIC: &[u8; 8] = b"VREVPKG1";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_NAME: &str = "Void-Reverse";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadEntry {
    pub rel_path: String,
    pub uncompressed_size: u64,
    pub compressed_size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadManifest {
    pub version: String,
    pub app_name: String,
    pub total_uncompressed: u64,
    pub files: Vec<PayloadEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallRecord {
    pub version: String,
    pub install_dir: String,
    pub files: Vec<String>,
    pub create_desktop_shortcut: bool,
    pub create_start_menu: bool,
    pub associate_vrev: bool,
    pub add_context_menu: bool,
    pub add_to_path: bool,
    pub register_uninstall: bool,
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Packs `(rel_path, source_file_path)` pairs into a compressed, SHA-256 verified `.vpkg` bundle.
pub fn pack_bundle(items: &[(&str, &Path)], out_path: &Path) -> Result<PayloadManifest> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut entries = Vec::with_capacity(items.len());
    let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(items.len());
    let mut total_uncompressed = 0u64;

    for (rel_path, src_path) in items {
        let mut reader = BufReader::new(
            File::open(src_path)
                .with_context(|| format!("failed to open payload source {}", src_path.display()))?,
        );
        let mut hasher = Sha256::new();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
        let mut buf = [0u8; 131_072];
        let mut raw_len = 0u64;

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            raw_len += n as u64;
            hasher.update(&buf[..n]);
            encoder.write_all(&buf[..n])?;
        }
        let compressed = encoder.finish()?;
        let digest = hex_lower(&hasher.finalize());
        total_uncompressed += raw_len;

        entries.push(PayloadEntry {
            rel_path: (*rel_path).to_string(),
            uncompressed_size: raw_len,
            compressed_size: compressed.len() as u64,
            sha256: digest,
        });
        blobs.push(compressed);
    }

    let manifest = PayloadManifest {
        version: APP_VERSION.to_string(),
        app_name: APP_NAME.to_string(),
        total_uncompressed,
        files: entries,
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;

    let mut out = BufWriter::new(File::create(out_path)?);
    out.write_all(PKG_MAGIC)?;
    out.write_all(&(manifest_bytes.len() as u32).to_le_bytes())?;
    out.write_all(&manifest_bytes)?;
    for blob in blobs {
        out.write_all(&blob)?;
    }
    out.flush()?;
    Ok(manifest)
}

/// Parses the bundle header and returns `(manifest, data_start_offset)`.
pub fn read_manifest(pkg_bytes: &[u8]) -> Result<(PayloadManifest, usize)> {
    if pkg_bytes.len() < 12 || &pkg_bytes[..8] != PKG_MAGIC {
        bail!("invalid installer payload bundle header");
    }
    let mlen = u32::from_le_bytes(pkg_bytes[8..12].try_into().unwrap()) as usize;
    let end = 12usize
        .checked_add(mlen)
        .filter(|&e| e <= pkg_bytes.len())
        .context("corrupt payload manifest length")?;
    let manifest: PayloadManifest = serde_json::from_slice(&pkg_bytes[12..end])
        .context("failed to decode payload manifest JSON")?;
    Ok((manifest, end))
}

/// Streams and extracts every file in `pkg_bytes` into `dest_dir`, verifying SHA-256 on every file.
pub fn extract_bundle<F>(
    pkg_bytes: &[u8],
    dest_dir: &Path,
    mut on_progress: F,
) -> Result<PayloadManifest>
where
    F: FnMut(&str, u64, u64),
{
    let (manifest, mut cursor) = read_manifest(pkg_bytes)?;
    if manifest.files.is_empty() {
        bail!("installer payload is empty — run tools/build_installer.ps1 to bundle binaries");
    }
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("failed to create install directory {}", dest_dir.display()))?;

    let total = manifest.total_uncompressed.max(1);
    let mut written_total = 0u64;
    let mut buf = [0u8; 131_072];

    for entry in &manifest.files {
        let comp_len = entry.compressed_size as usize;
        let end = cursor
            .checked_add(comp_len)
            .filter(|&e| e <= pkg_bytes.len())
            .with_context(|| format!("truncated payload blob for {}", entry.rel_path))?;
        let slice = &pkg_bytes[cursor..end];
        cursor = end;

        let target_path = dest_dir.join(&entry.rel_path);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = dest_dir.join(format!("{}.tmp", entry.rel_path));

        let mut decoder = GzDecoder::new(Cursor::new(slice));
        let mut out = BufWriter::new(
            File::create(&tmp_path)
                .with_context(|| format!("cannot write {} (directory may require Administrator permissions or file is locked)", target_path.display()))?,
        );
        let mut hasher = Sha256::new();
        let mut file_bytes = 0u64;

        loop {
            let n = decoder.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
            file_bytes += n as u64;
            written_total += n as u64;
            on_progress(&entry.rel_path, written_total.min(total), total);
        }
        out.flush()?;
        drop(out);

        let actual_sha = hex_lower(&hasher.finalize());
        if file_bytes != entry.uncompressed_size || actual_sha != entry.sha256 {
            let _ = fs::remove_file(&tmp_path);
            bail!(
                "integrity verification failed for {} (expected sha256 {}, got {})",
                entry.rel_path,
                entry.sha256,
                actual_sha
            );
        }

        if target_path.exists() {
            if let Err(err) = fs::remove_file(&target_path) {
                let _ = fs::remove_file(&tmp_path);
                bail!(
                    "cannot replace {} (close any running Void-Reverse instance and retry): {err}",
                    target_path.display()
                );
            }
        }
        fs::rename(&tmp_path, &target_path)
            .with_context(|| format!("failed to finalize {}", target_path.display()))?;
    }

    Ok(manifest)
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}
