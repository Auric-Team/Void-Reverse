use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PKG_MAGIC: &[u8; 8] = b"VREVPKG1";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_NAME: &str = "Void-Reverse";
pub const APP_PUBLISHER: &str = "Auric-Team";
pub const APP_URL: &str = "https://github.com/Auric-Team/Void-Reverse";

static UNIQUE_NONCE: AtomicU64 = AtomicU64::new(1);

pub fn next_unique_suffix() -> String {
    let pid = std::process::id();
    let seq = UNIQUE_NONCE.fetch_add(1, AtomicOrdering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{pid}_{nanos}_{seq}")
}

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
    #[serde(default)]
    pub desktop_shortcut_path: Option<String>,
    #[serde(default)]
    pub start_menu_folder_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionRelation {
    Upgrade,
    Reinstall,
    Downgrade,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SimpleSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
}

fn parse_simple_semver(raw: &str) -> Option<SimpleSemver> {
    let s = raw.trim().trim_start_matches(['v', 'V']);
    if s.is_empty() {
        return None;
    }
    let without_build = s.split('+').next().unwrap_or(s);
    let (core, pre_part) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut nums = core.split('.');
    let major = nums.next()?.parse::<u64>().ok()?;
    let minor = nums.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = nums.next().unwrap_or("0").parse::<u64>().ok()?;
    if nums.next().is_some() {
        // Reject trailing garbage beyond major.minor.patch.rev
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() > 4 || parts.iter().any(|p| p.parse::<u64>().is_err()) {
            return None;
        }
    }
    let pre = pre_part
        .filter(|p| !p.is_empty())
        .map(|p| p.split('.').map(ToString::to_string).collect())
        .unwrap_or_default();
    Some(SimpleSemver {
        major,
        minor,
        patch,
        pre,
    })
}

fn cmp_semver(a: &SimpleSemver, b: &SimpleSemver) -> Ordering {
    (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| match (a.pre.is_empty(), b.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (pa, pb) in a.pre.iter().zip(b.pre.iter()) {
                    let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
                        (Ok(na), Ok(nb)) => na.cmp(&nb),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        (Err(_), Err(_)) => pa.cmp(pb),
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                a.pre.len().cmp(&b.pre.len())
            }
        })
}

/// Compares an existing installed version string against the setup package version.
pub fn compare_versions(existing: &str, target: &str) -> VersionRelation {
    let Some(cur) = parse_simple_semver(existing) else {
        return VersionRelation::Unknown;
    };
    let Some(new) = parse_simple_semver(target) else {
        return VersionRelation::Unknown;
    };
    match cmp_semver(&cur, &new) {
        Ordering::Less => VersionRelation::Upgrade,
        Ordering::Equal => VersionRelation::Reinstall,
        Ordering::Greater => VersionRelation::Downgrade,
    }
}

/// Safely returns up to `max_chars` ASCII prefix characters of a hex digest without panicking.
pub fn short_sha256(digest: &str, max_chars: usize) -> &str {
    match digest.char_indices().nth(max_chars) {
        Some((idx, _)) => &digest[..idx],
        None => digest,
    }
}

/// Validates that a bundle/manifest relative path strictly contains normal path components
/// (no `..`, `.`, root directory, drive prefix, or null/empty segments).
pub fn validate_rel_path(rel_path: &str) -> Result<PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        bail!("invalid empty or null payload relative path");
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') {
        bail!("unsafe absolute payload path: {rel_path}");
    }
    // Reject Windows drive letter prefixes or alternate data streams on any segment.
    let mut clean = PathBuf::new();
    let mut count = 0usize;
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." || s.contains(':') {
                    bail!("unsafe payload path component in: {rel_path}");
                }
                clean.push(seg);
                count += 1;
            }
            _ => bail!("unsafe traversal or rooted payload path: {rel_path}"),
        }
    }
    if count == 0 {
        bail!("invalid payload relative path: {rel_path}");
    }
    Ok(clean)
}

/// Atomically writes `data` to `target` using a sibling unique temp file and rollback-safe swap.
pub fn write_file_atomic(target: &Path, data: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create parent directory {}", parent.display()))?;

    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let suffix = next_unique_suffix();
    let tmp_path = parent.join(format!(".{fname}.vrev-tmp-{suffix}"));
    let bak_path = parent.join(format!(".{fname}.vrev-bak-{suffix}"));

    {
        let mut f = File::create(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        f.write_all(data)
            .with_context(|| format!("failed to write temp file {}", tmp_path.display()))?;
        f.flush()?;
    }

    let had_existing = target.exists();
    if had_existing
        && let Err(e) = fs::rename(target, &bak_path)
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("failed to back up {}", target.display()));
    }

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        if had_existing {
            let _ = fs::rename(&bak_path, target);
        }
        return Err(e).with_context(|| format!("failed to finalize {}", target.display()));
    }

    if had_existing {
        let _ = fs::remove_file(&bak_path);
    }
    Ok(())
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
        let _ = validate_rel_path(rel_path)?;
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
    let mlen_bytes: [u8; 4] = pkg_bytes[8..12]
        .try_into()
        .context("corrupt payload manifest header")?;
    let mlen = u32::from_le_bytes(mlen_bytes) as usize;
    let end = 12usize
        .checked_add(mlen)
        .filter(|&e| e <= pkg_bytes.len())
        .context("corrupt payload manifest length")?;
    let manifest: PayloadManifest = serde_json::from_slice(&pkg_bytes[12..end])
        .context("failed to decode payload manifest JSON")?;
    Ok((manifest, end))
}

struct StagedFile {
    rel_path: String,
    tmp_path: PathBuf,
    target_path: PathBuf,
    bak_path: PathBuf,
}

fn cleanup_staged(staged: &[StagedFile]) {
    for s in staged {
        let _ = fs::remove_file(&s.tmp_path);
    }
}

fn rollback_swap(placed: &[PathBuf], backups: &[(PathBuf, PathBuf)], staged: &[StagedFile]) {
    for p in placed.iter().rev() {
        let _ = fs::remove_file(p);
    }
    for (target, bak) in backups.iter().rev() {
        if bak.exists() {
            let _ = fs::rename(bak, target);
        }
    }
    cleanup_staged(staged);
}

/// Streams and extracts every file in `pkg_bytes` into `dest_dir` transactionally:
/// 1. Validates every relative path against directory traversal.
/// 2. Stages and SHA-256 verifies ALL files into unique `.vrev-tmp-*` files before touching targets.
/// 3. Moves existing targets to `.vrev-bak-*`, promotes staged files, and rolls back completely on error.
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

    // Validate all relative paths up front before writing anything.
    let mut validated_rels = Vec::with_capacity(manifest.files.len());
    for entry in &manifest.files {
        validated_rels.push(validate_rel_path(&entry.rel_path)?);
    }

    fs::create_dir_all(dest_dir)
        .with_context(|| format!("failed to create install directory {}", dest_dir.display()))?;

    let tx_id = next_unique_suffix();
    let total = manifest.total_uncompressed.max(1);
    let mut written_total = 0u64;
    let mut buf = [0u8; 131_072];
    let mut staged: Vec<StagedFile> = Vec::with_capacity(manifest.files.len());

    // Phase 1: decompress and verify SHA-256 for every entry into sibling temporary files.
    for (idx, (entry, clean_rel)) in manifest.files.iter().zip(validated_rels.iter()).enumerate() {
        let comp_len = entry.compressed_size as usize;
        let end = match cursor.checked_add(comp_len).filter(|&e| e <= pkg_bytes.len()) {
            Some(e) => e,
            None => {
                cleanup_staged(&staged);
                bail!("truncated payload blob for {}", entry.rel_path);
            }
        };
        let slice = &pkg_bytes[cursor..end];
        cursor = end;

        let target_path = dest_dir.join(clean_rel);
        let parent = target_path.parent().unwrap_or(dest_dir);
        if let Err(e) = fs::create_dir_all(parent) {
            cleanup_staged(&staged);
            return Err(e).with_context(|| format!("failed to create {}", parent.display()));
        }
        let leaf = target_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("entry");
        let tmp_path = parent.join(format!(".{leaf}.vrev-tmp-{tx_id}-{idx}"));
        let bak_path = parent.join(format!(".{leaf}.vrev-bak-{tx_id}-{idx}"));

        let write_result: Result<(u64, String)> = (|| {
            let mut decoder = GzDecoder::new(Cursor::new(slice));
            let mut out = BufWriter::new(File::create(&tmp_path).with_context(|| {
                format!(
                    "cannot write {} (directory may require Administrator permissions or file is locked)",
                    target_path.display()
                )
            })?);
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
            Ok((file_bytes, hex_lower(&hasher.finalize())))
        })();

        match write_result {
            Ok((file_bytes, actual_sha)) => {
                if file_bytes != entry.uncompressed_size || actual_sha != entry.sha256 {
                    let _ = fs::remove_file(&tmp_path);
                    cleanup_staged(&staged);
                    bail!(
                        "integrity verification failed for {} (expected sha256 {}, got {})",
                        entry.rel_path,
                        entry.sha256,
                        actual_sha
                    );
                }
                staged.push(StagedFile {
                    rel_path: entry.rel_path.clone(),
                    tmp_path,
                    target_path,
                    bak_path,
                });
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                cleanup_staged(&staged);
                return Err(e);
            }
        }
    }

    // Phase 2: back up every existing target to a sibling `.vrev-bak-*` path.
    let mut backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    for s in &staged {
        if s.target_path.exists() {
            if let Err(err) = fs::rename(&s.target_path, &s.bak_path) {
                rollback_swap(&[], &backups, &staged);
                bail!(
                    "cannot replace {} (close any running Void-Reverse instance and retry): {err}",
                    s.target_path.display()
                );
            }
            backups.push((s.target_path.clone(), s.bak_path.clone()));
        }
    }

    // Phase 3: promote all verified temp files into their final paths.
    let mut placed: Vec<PathBuf> = Vec::with_capacity(staged.len());
    for s in &staged {
        if let Err(err) = fs::rename(&s.tmp_path, &s.target_path) {
            rollback_swap(&placed, &backups, &staged);
            bail!(
                "failed to finalize {} ({}): {err}",
                s.rel_path,
                s.target_path.display()
            );
        }
        placed.push(s.target_path.clone());
    }

    // Phase 4: clean up backups now that every single file committed cleanly.
    for (_, bak) in &backups {
        let _ = fs::remove_file(bak);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("vrev_inst_test_{tag}_{}", next_unique_suffix()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rel_path_validation_blocks_traversal() {
        assert!(validate_rel_path("void-reverse.exe").is_ok());
        assert!(validate_rel_path("sub/file.dat").is_ok());
        assert!(validate_rel_path("").is_err());
        assert!(validate_rel_path("../escape.exe").is_err());
        assert!(validate_rel_path("a\\..\\escape.exe").is_err());
        assert!(validate_rel_path("/abs/path").is_err());
        assert!(validate_rel_path("\\abs\\path").is_err());
        assert!(validate_rel_path("C:\\evil.exe").is_err());
        assert!(validate_rel_path("foo:stream").is_err());
    }

    #[test]
    fn semver_relation_handles_upgrade_reinstall_downgrade_and_prerelease() {
        assert_eq!(compare_versions("0.2.0", "0.2.2"), VersionRelation::Upgrade);
        assert_eq!(compare_versions("v0.2.2", "0.2.2"), VersionRelation::Reinstall);
        assert_eq!(compare_versions("0.3.0", "0.2.2"), VersionRelation::Downgrade);
        assert_eq!(
            compare_versions("0.2.2-alpha.1", "0.2.2"),
            VersionRelation::Upgrade
        );
        assert_eq!(
            compare_versions("0.2.2-alpha.2", "0.2.2-alpha.10"),
            VersionRelation::Upgrade
        );
        assert_eq!(compare_versions("unknown", "0.2.2"), VersionRelation::Unknown);
    }

    #[test]
    fn short_sha256_never_panics_on_short_input() {
        assert_eq!(short_sha256("abcd", 12), "abcd");
        assert_eq!(short_sha256("0123456789abcdef", 12), "0123456789ab");
        assert_eq!(short_sha256("", 12), "");
    }

    #[test]
    fn extract_bundle_roundtrip_and_corrupt_rollback() {
        let root = temp_test_dir("roundtrip");
        let src_a = root.join("a.bin");
        let src_b = root.join("b.bin");
        fs::write(&src_a, b"new-payload-a").unwrap();
        fs::write(&src_b, b"new-payload-b").unwrap();

        let pkg_path = root.join("test.vpkg");
        pack_bundle(&[("a.bin", &src_a), ("b.bin", &src_b)], &pkg_path).unwrap();
        let pkg = fs::read(&pkg_path).unwrap();

        let dest = root.join("dest");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("a.bin"), b"orig-a").unwrap();
        fs::write(dest.join("b.bin"), b"orig-b").unwrap();

        // Corrupt last byte of gzip blob for b.bin -> a.bin must remain untouched ("orig-a")!
        let mut corrupt = pkg.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        assert!(extract_bundle(&corrupt, &dest, |_, _, _| {}).is_err());
        assert_eq!(fs::read(dest.join("a.bin")).unwrap(), b"orig-a");
        assert_eq!(fs::read(dest.join("b.bin")).unwrap(), b"orig-b");
        // Verify no leftover temp files.
        let leftovers: Vec<_> = fs::read_dir(&dest)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".vrev-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        // Valid extract commits both files cleanly and removes backups.
        extract_bundle(&pkg, &dest, |_, _, _| {}).unwrap();
        assert_eq!(fs::read(dest.join("a.bin")).unwrap(), b"new-payload-a");
        assert_eq!(fs::read(dest.join("b.bin")).unwrap(), b"new-payload-b");
        let leftovers2: Vec<_> = fs::read_dir(&dest)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".vrev-"))
            .collect();
        assert!(leftovers2.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn extract_bundle_rolls_back_when_second_target_is_locked() {
        let root = temp_test_dir("rollback_lock");
        let src_a = root.join("a.bin");
        let src_b = root.join("b.bin");
        fs::write(&src_a, b"v2-a").unwrap();
        fs::write(&src_b, b"v2-b").unwrap();

        let pkg_path = root.join("test.vpkg");
        pack_bundle(&[("a.bin", &src_a), ("b.bin", &src_b)], &pkg_path).unwrap();
        let pkg = fs::read(&pkg_path).unwrap();

        let dest = root.join("dest");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("a.bin"), b"v1-a").unwrap();
        fs::write(dest.join("b.bin"), b"v1-b").unwrap();

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let _lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(dest.join("b.bin"))
                .unwrap();

            let res = extract_bundle(&pkg, &dest, |_, _, _| {});
            assert!(res.is_err(), "expected failure while b.bin is exclusively locked");
            drop(_lock);

            // Original a.bin MUST be restored by rollback!
            assert_eq!(fs::read(dest.join("a.bin")).unwrap(), b"v1-a");
            assert_eq!(fs::read(dest.join("b.bin")).unwrap(), b"v1-b");
            let leftovers: Vec<_> = fs::read_dir(&dest)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().contains(".vrev-"))
                .collect();
            assert!(leftovers.is_empty(), "leftovers after rollback: {leftovers:?}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_file_atomic_replaces_without_leftovers() {
        let root = temp_test_dir("atomic_write");
        let p = root.join("install_manifest.json");
        write_file_atomic(&p, b"first").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"first");
        write_file_atomic(&p, b"second-version").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"second-version");
        let count = fs::read_dir(&root).unwrap().count();
        assert_eq!(count, 1);
        let _ = fs::remove_dir_all(&root);
    }
}
