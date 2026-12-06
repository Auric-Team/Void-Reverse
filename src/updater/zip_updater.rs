use crate::updater::config::UpdaterConfig;
use crate::updater::github_source::GitHubReleasesSource;
use crate::updater::types::{UpdateProgress, UpdateStage, UpdaterError};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zip::ZipArchive;

pub const MAX_ZIP_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_ZIP_EXTRACTED_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_ZIP_ENTRIES: usize = 4_096;

pub const DEFAULT_EXE_NAME: &str = "void-reverse.exe";
pub const HELPER_APPLY_FLAG: &str = "--void-apply-zip-update";
pub const HELPER_CLEANUP_FLAG: &str = "--void-updated-cleanup";
pub const HELPER_CLEANUP_DIR_FLAG: &str = "--void-cleanup-dir";

/// Result of extracting and validating a downloaded portable ZIP update.
#[derive(Debug, Clone)]
pub struct ExtractedPayload {
    /// Root staging directory to clean up once the update finishes.
    pub staging_dir: PathBuf,
    /// Directory containing `exe_name` and companion files to swap into target dir.
    pub payload_root: PathBuf,
    /// Name of the main executable verified inside `payload_root`.
    pub exe_name: String,
    /// Computed SHA-256 of the downloaded archive.
    pub archive_sha256: String,
    /// Total uncompressed bytes extracted.
    pub extracted_bytes: u64,
}

/// Parameters passed to the detached swap helper process (`--void-apply-zip-update`).
#[derive(Debug, Clone)]
pub struct SwapHelperArgs {
    pub wait_pid: u32,
    pub staged_root: PathBuf,
    pub target_dir: PathBuf,
    pub exe_name: String,
    pub relaunch: bool,
    pub release_tag: Option<String>,
    pub published_at: Option<String>,
    pub config_path: Option<PathBuf>,
    pub cleanup_root: Option<PathBuf>,
    pub allow_dev_dir: bool,
}

/// Compute lowercase hex SHA-256 digest of a file using streaming 64 KiB reads.
pub fn compute_file_sha256(path: &Path) -> Result<String, UpdaterError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Verify that `path` contains a structurally valid Windows PE header (`MZ` + `PE\0\0`).
pub fn verify_pe_header(path: &Path) -> Result<(), UpdaterError> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 0x40 {
        return Err(UpdaterError::InvalidPayload(format!(
            "{} is too small ({file_len} bytes) to be a PE executable",
            path.display()
        )));
    }
    let mut dos = [0u8; 0x40];
    file.read_exact(&mut dos)?;
    if &dos[0..2] != b"MZ" {
        return Err(UpdaterError::InvalidPayload(format!(
            "{} does not start with PE MZ header",
            path.display()
        )));
    }
    let e_lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
    if e_lfanew < 0x40 || e_lfanew.saturating_add(4) > file_len {
        return Err(UpdaterError::InvalidPayload(format!(
            "{} has invalid PE e_lfanew offset ({e_lfanew:#x})",
            path.display()
        )));
    }

    use std::io::Seek;
    file.seek(io::SeekFrom::Start(e_lfanew))?;
    let mut pe_sig = [0u8; 4];
    file.read_exact(&mut pe_sig)?;
    if &pe_sig != b"PE\0\0" {
        return Err(UpdaterError::InvalidPayload(format!(
            "{} does not contain valid PE\\0\\0 signature",
            path.display()
        )));
    }
    Ok(())
}

/// Download a ZIP release asset, verify its SHA-256 (fail-closed if expected hash
/// is provided), extract safely into a staging directory, and validate the PE binary.
pub fn download_verify_and_extract_zip<F>(
    source: &GitHubReleasesSource,
    download_url: &str,
    asset_name: &str,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    staging_root: &Path,
    expected_exe_name: &str,
    mut on_progress: F,
) -> Result<ExtractedPayload, UpdaterError>
where
    F: FnMut(UpdateProgress),
{
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging_dir = staging_root.join(format!("stage-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&staging_dir)?;

    let safe_name: String = asset_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe_name = if safe_name.is_empty() {
        "update.zip".to_string()
    } else {
        safe_name
    };
    let partial_path = staging_dir.join(format!("{safe_name}.partial"));
    let zip_path = staging_dir.join(&safe_name);

    on_progress(UpdateProgress::new(
        UpdateStage::Downloading,
        0.0,
        0,
        expected_size,
        format!("Downloading {asset_name}..."),
    ));

    let download_result = source.download_asset_to_file(
        download_url,
        &partial_path,
        MAX_ZIP_DOWNLOAD_BYTES,
        |downloaded, total| {
            let denom = total.or(expected_size);
            let pct = denom
                .filter(|&t| t > 0)
                .map(|t| (downloaded as f32 / t as f32) * 80.0)
                .unwrap_or(0.0);
            on_progress(UpdateProgress::new(
                UpdateStage::Downloading,
                pct,
                downloaded,
                denom,
                format!("Downloading {asset_name}..."),
            ));
        },
    );

    let downloaded_bytes = match download_result {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = fs::remove_file(&partial_path);
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    if let Some(exp_size) = expected_size
        && exp_size > 0
        && downloaded_bytes != exp_size
    {
        let _ = fs::remove_file(&partial_path);
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(UpdaterError::SizeMismatch {
            asset: asset_name.to_string(),
            expected: exp_size,
            actual: downloaded_bytes,
        });
    }

    on_progress(UpdateProgress::new(
        UpdateStage::Verifying,
        85.0,
        downloaded_bytes,
        expected_size.or(Some(downloaded_bytes)),
        "Verifying SHA-256 integrity...",
    ));

    let actual_sha256 = match compute_file_sha256(&partial_path) {
        Ok(hash) => hash,
        Err(err) => {
            let _ = fs::remove_file(&partial_path);
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };
    if let Some(expected) = expected_sha256 {
        let normalized_expected = expected.trim().to_ascii_lowercase();
        if !actual_sha256.eq_ignore_ascii_case(&normalized_expected) {
            let _ = fs::remove_file(&partial_path);
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(UpdaterError::ChecksumMismatch {
                asset: asset_name.to_string(),
                expected: normalized_expected,
                actual: actual_sha256,
            });
        }
    }

    if let Err(err) = fs::rename(&partial_path, &zip_path) {
        let _ = fs::remove_file(&partial_path);
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err.into());
    }

    on_progress(UpdateProgress::new(
        UpdateStage::Extracting,
        92.0,
        downloaded_bytes,
        expected_size.or(Some(downloaded_bytes)),
        "Extracting update archive...",
    ));

    let extract_dir = staging_dir.join("extracted");
    let extracted = match extract_zip_safely(&zip_path, &extract_dir, expected_exe_name) {
        Ok((payload_root, extracted_bytes)) => ExtractedPayload {
            staging_dir: staging_dir.clone(),
            payload_root,
            exe_name: expected_exe_name.to_string(),
            archive_sha256: actual_sha256,
            extracted_bytes,
        },
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    on_progress(UpdateProgress::new(
        UpdateStage::ReadyToRestart,
        100.0,
        downloaded_bytes,
        expected_size.or(Some(downloaded_bytes)),
        "Update verified and ready to install.",
    ));

    Ok(extracted)
}

/// Safely extract a ZIP archive with Zip-Slip protection, symlink rejection,
/// streaming zip-bomb size enforcement, layout resolution, and PE validation.
pub fn extract_zip_safely(
    zip_path: &Path,
    extract_dir: &Path,
    expected_exe_name: &str,
) -> Result<(PathBuf, u64), UpdaterError> {
    extract_zip_safely_with_limits(
        zip_path,
        extract_dir,
        expected_exe_name,
        MAX_ZIP_ENTRIES,
        MAX_ZIP_EXTRACTED_BYTES,
    )
}

pub fn extract_zip_safely_with_limits(
    zip_path: &Path,
    extract_dir: &Path,
    expected_exe_name: &str,
    max_entries: usize,
    max_uncompressed_bytes: u64,
) -> Result<(PathBuf, u64), UpdaterError> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| UpdaterError::UnsafeArchive(format!("corrupt or invalid ZIP archive: {e}")))?;

    if archive.is_empty() {
        return Err(UpdaterError::InvalidPayload(
            "ZIP archive contains no entries".to_string(),
        ));
    }
    if archive.len() > max_entries {
        return Err(UpdaterError::UnsafeArchive(format!(
            "ZIP entry count {} exceeds safety limit {max_entries}",
            archive.len()
        )));
    }

    fs::create_dir_all(extract_dir)?;
    let canonical_root = fs::canonicalize(extract_dir)?;
    let mut total_written: u64 = 0;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| UpdaterError::UnsafeArchive(format!("failed reading ZIP entry #{i}: {e}")))?;

        let raw_name = entry.name().to_string();
        validate_zip_entry_name(&raw_name)?;

        // Reject symbolic links encoded in Unix external attributes (S_IFLNK = 0o120000).
        if let Some(mode) = entry.unix_mode()
            && (mode & 0o170000) == 0o120000
        {
            return Err(UpdaterError::UnsafeArchive(format!(
                "ZIP entry '{raw_name}' is a symbolic link, which is forbidden"
            )));
        }

        let enclosed = entry.enclosed_name().ok_or_else(|| {
            UpdaterError::UnsafeArchive(format!("ZIP entry '{raw_name}' escapes destination root"))
        })?;
        let out_path = canonical_root.join(&enclosed);

        // Verify normalized path remains inside `canonical_root`.
        if !out_path.starts_with(&canonical_root) {
            return Err(UpdaterError::UnsafeArchive(format!(
                "ZIP entry '{raw_name}' resolved outside extraction root"
            )));
        }

        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
            verify_ancestor_within_root(&out_path, &canonical_root)?;
            continue;
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
            verify_ancestor_within_root(parent, &canonical_root)?;
        }

        let remaining = max_uncompressed_bytes.saturating_sub(total_written);
        let mut limited = entry.take(remaining.saturating_add(1));
        let mut out_file = File::create(&out_path)?;
        let written = io::copy(&mut limited, &mut out_file)?;
        out_file.sync_all().ok();

        total_written = total_written.saturating_add(written);
        if total_written > max_uncompressed_bytes {
            return Err(UpdaterError::UnsafeArchive(format!(
                "ZIP uncompressed size exceeds limit of {max_uncompressed_bytes} bytes"
            )));
        }
    }

    let payload_root = resolve_payload_root(&canonical_root, expected_exe_name)?;
    let exe_path = payload_root.join(expected_exe_name);
    verify_pe_header(&exe_path)?;

    Ok((payload_root, total_written))
}

fn validate_zip_entry_name(raw_name: &str) -> Result<(), UpdaterError> {
    if raw_name.is_empty() || raw_name.contains('\0') {
        return Err(UpdaterError::UnsafeArchive(
            "ZIP entry has empty or NUL-containing path".to_string(),
        ));
    }
    if raw_name.starts_with('/') || raw_name.starts_with('\\') {
        return Err(UpdaterError::UnsafeArchive(format!(
            "ZIP entry '{raw_name}' uses an absolute path"
        )));
    }
    // Reject Windows drive-letter prefixes such as "C:foo" or "C:\foo".
    let bytes = raw_name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(UpdaterError::UnsafeArchive(format!(
            "ZIP entry '{raw_name}' contains a drive prefix"
        )));
    }
    for segment in raw_name.split(['/', '\\']) {
        if segment == ".." {
            return Err(UpdaterError::UnsafeArchive(format!(
                "ZIP entry '{raw_name}' contains parent-directory traversal ('..')"
            )));
        }
    }
    for comp in Path::new(raw_name).components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(UpdaterError::UnsafeArchive(format!(
                    "ZIP entry '{raw_name}' has forbidden path component"
                )));
            }
        }
    }
    Ok(())
}

fn verify_ancestor_within_root(path: &Path, canonical_root: &Path) -> Result<(), UpdaterError> {
    let canonical_target = fs::canonicalize(path)?;
    if !canonical_target.starts_with(canonical_root) {
        return Err(UpdaterError::UnsafeArchive(format!(
            "extracted path '{}' escaped root '{}'",
            canonical_target.display(),
            canonical_root.display()
        )));
    }
    Ok(())
}

/// Locate the extracted directory containing `expected_exe_name`, supporting:
/// 1. Flat archive (`void-reverse.exe`)
/// 2. Velopack portable layout (`current/void-reverse.exe`)
/// 3. Single top-level folder (`Void-Reverse-0.2.0/void-reverse.exe` or `.../current/void-reverse.exe`)
pub fn resolve_payload_root(
    extract_dir: &Path,
    expected_exe_name: &str,
) -> Result<PathBuf, UpdaterError> {
    if extract_dir.join(expected_exe_name).is_file() {
        return Ok(extract_dir.to_path_buf());
    }
    let direct_current = extract_dir.join("current");
    if direct_current.join(expected_exe_name).is_file() {
        return Ok(direct_current);
    }

    let mut top_dirs = Vec::new();
    let mut top_files = Vec::new();
    for entry in fs::read_dir(extract_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            top_dirs.push(path);
        } else if path.is_file() {
            top_files.push(path);
        }
    }

    if top_dirs.len() == 1 && top_files.is_empty() {
        let only = &top_dirs[0];
        if only.join(expected_exe_name).is_file() {
            return Ok(only.clone());
        }
        let nested_current = only.join("current");
        if nested_current.join(expected_exe_name).is_file() {
            return Ok(nested_current);
        }
    }

    Err(UpdaterError::InvalidPayload(format!(
        "extracted archive does not contain '{expected_exe_name}' in root, single subfolder, or current/"
    )))
}

/// Returns `true` if `dir` appears to be a Cargo `target/debug` or `target/release` directory.
pub fn is_dev_build_dir(dir: &Path) -> bool {
    let comps: Vec<String> = dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    comps.windows(2).any(|w| {
        w[0] == "target" && matches!(w[1].as_str(), "debug" | "release" | "deps")
    })
}

/// Atomically swap all files from `staged_root` into `target_dir` with full backup
/// and rollback on any I/O or lock error.
pub fn apply_staged_directory_swap(
    staged_root: &Path,
    target_dir: &Path,
    exe_name: &str,
    allow_dev_dir: bool,
) -> Result<(), UpdaterError> {
    if !allow_dev_dir && is_dev_build_dir(target_dir) {
        return Err(UpdaterError::DevBuildProtected(target_dir.to_path_buf()));
    }
    let staged_exe = staged_root.join(exe_name);
    if !staged_exe.is_file() {
        return Err(UpdaterError::InvalidPayload(format!(
            "staged update missing executable '{}'",
            staged_exe.display()
        )));
    }
    verify_pe_header(&staged_exe)?;

    fs::create_dir_all(target_dir)?;

    let mut staged_files = Vec::new();
    collect_relative_files(staged_root, staged_root, &mut staged_files)?;
    if staged_files.is_empty() {
        return Err(UpdaterError::InvalidPayload(
            "staged directory has no files".to_string(),
        ));
    }

    let backup_dir = target_dir.join(format!(".void-update-backup-{}", std::process::id()));
    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    fs::create_dir_all(&backup_dir)?;

    let mut backed_up: Vec<PathBuf> = Vec::new();
    let mut installed: Vec<PathBuf> = Vec::new();

    let swap_result: Result<(), UpdaterError> = (|| {
        for rel in &staged_files {
            let src = staged_root.join(rel);
            let dst = target_dir.join(rel);
            let bkp = backup_dir.join(rel);

            if dst.exists() {
                if let Some(parent) = bkp.parent() {
                    fs::create_dir_all(parent)?;
                }
                move_file_with_retry(&dst, &bkp, 15, Duration::from_millis(120))?;
                backed_up.push(rel.clone());
            }

            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            copy_or_move_into_target(&src, &dst)?;
            installed.push(rel.clone());
        }
        Ok(())
    })();

    if let Err(err) = swap_result {
        // Roll back every newly written file and restore all backed-up originals.
        for rel in installed.iter().rev() {
            let _ = fs::remove_file(target_dir.join(rel));
        }
        for rel in backed_up.iter().rev() {
            let bkp = backup_dir.join(rel);
            let dst = target_dir.join(rel);
            if bkp.exists() {
                let _ = move_file_with_retry(&bkp, &dst, 10, Duration::from_millis(80));
            }
        }
        let _ = fs::remove_dir_all(&backup_dir);
        return Err(UpdaterError::ApplyFailed(format!(
            "swap failed and rolled back cleanly: {err}"
        )));
    }

    // Best-effort removal of backup folder (stale backups are also cleaned on startup).
    let _ = fs::remove_dir_all(&backup_dir);
    Ok(())
}

fn collect_relative_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), UpdaterError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| UpdaterError::ApplyFailed(e.to_string()))?;
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

fn move_file_with_retry(
    from: &Path,
    to: &Path,
    attempts: usize,
    delay: Duration,
) -> Result<(), UpdaterError> {
    let mut last_err = None;
    for attempt in 0..attempts.max(1) {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < attempts {
                    std::thread::sleep(delay);
                }
            }
        }
    }
    Err(UpdaterError::Io(last_err.unwrap_or_else(|| {
        io::Error::other("rename failed")
    })))
}

fn copy_or_move_into_target(src: &Path, dst: &Path) -> Result<(), UpdaterError> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    // Cross-volume fallback: write to sibling temp file in target_dir, then rename.
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("payload");
    let tmp = dst.with_file_name(format!(".{file_name}.void-new-{}", std::process::id()));
    let copy_res = fs::copy(src, &tmp);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(UpdaterError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(UpdaterError::Io(err));
    }
    Ok(())
}

/// Verify that `target_dir` (or its nearest existing ancestor if not yet created)
/// is writable by the current user before spawning a detached update helper.
pub fn verify_target_dir_writable(target_dir: &Path) -> Result<(), UpdaterError> {
    let probe_dir = if target_dir.exists() {
        if !target_dir.is_dir() {
            return Err(UpdaterError::ApplyFailed(format!(
                "installation path '{}' is not a directory",
                target_dir.display()
            )));
        }
        target_dir.to_path_buf()
    } else {
        target_dir
            .ancestors()
            .find(|a| a.exists() && a.is_dir())
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                UpdaterError::ApplyFailed(format!(
                    "installation directory '{}' has no existing writable ancestor",
                    target_dir.display()
                ))
            })?
    };

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe_path = probe_dir.join(format!(
        ".void-write-probe-{}-{nonce}",
        std::process::id()
    ));

    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe_path);
            Ok(())
        }
        Err(err) => Err(UpdaterError::ApplyFailed(format!(
            "installation directory '{}' is not writable ({err}); run Void-Reverse as Administrator or move it to a user-writable folder",
            target_dir.display()
        ))),
    }
}

/// Copy the current executable to `%TEMP%` and spawn it detached with
/// `--void-apply-zip-update` so it can wait for the current process to exit,
/// atomically replace `target_dir`, and optionally relaunch the updated binary.
pub fn spawn_detached_zip_swap_helper(
    helper_source_exe: &Path,
    args: &SwapHelperArgs,
) -> Result<PathBuf, UpdaterError> {
    if !args.allow_dev_dir && is_dev_build_dir(&args.target_dir) {
        return Err(UpdaterError::DevBuildProtected(args.target_dir.clone()));
    }
    verify_target_dir_writable(&args.target_dir)?;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let helper_path = std::env::temp_dir().join(format!(
        "void-reverse-zip-updater-{}-{nonce}.exe",
        std::process::id()
    ));
    fs::copy(helper_source_exe, &helper_path)?;

    let mut cmd = Command::new(&helper_path);
    cmd.arg(HELPER_APPLY_FLAG)
        .arg("--wait-pid")
        .arg(args.wait_pid.to_string())
        .arg("--staged")
        .arg(&args.staged_root)
        .arg("--target")
        .arg(&args.target_dir)
        .arg("--exe")
        .arg(&args.exe_name);

    if args.relaunch {
        cmd.arg("--relaunch");
    }
    if let Some(tag) = &args.release_tag {
        cmd.arg("--release-tag").arg(tag);
    }
    if let Some(published) = &args.published_at {
        cmd.arg("--published-at").arg(published);
    }
    if let Some(cfg_path) = &args.config_path {
        cmd.arg("--config-path").arg(cfg_path);
    }
    if let Some(cleanup_root) = &args.cleanup_root {
        cmd.arg("--cleanup-root").arg(cleanup_root);
    }
    if args.allow_dev_dir {
        cmd.arg("--allow-dev-dir");
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }

    cmd.spawn().map_err(|e| {
        let _ = fs::remove_file(&helper_path);
        UpdaterError::ApplyFailed(format!("failed to spawn swap helper: {e}"))
    })?;

    Ok(helper_path)
}

/// Wait for a Windows process ID to exit using standard WinXP+ `kernel32.dll`
/// exports (`OpenProcess(SYNCHRONIZE)`, `WaitForSingleObject`, `CloseHandle`).
/// Pass `timeout = None` to wait indefinitely (`INFINITE`) with zero CPU usage
/// (used for "Apply on Exit" mode).
#[cfg(windows)]
pub fn wait_for_pid_exit(pid: u32, timeout: Option<Duration>) -> bool {
    use std::ffi::c_void;

    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const INFINITE: u32 = 0xFFFF_FFFF;

    // Use `raw-dylib` without `.dll` suffix (rustc appends `.dll` automatically)
    // so MinGW `libkernel32.a` is never pulled ahead of `api-ms-win-core-synch-l1-2-0.dll`
    // and no malformed `kernel32.dll.dll` import is emitted on `x86_64-pc-windows-gnu`.
    #[link(name = "kernel32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    if pid == 0 {
        return true;
    }
    unsafe {
        let handle = OpenProcess(SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            // Process already exited (or inaccessible).
            return true;
        }
        let ms = match timeout {
            Some(dur) => dur.as_millis().min((INFINITE - 1) as u128) as u32,
            None => INFINITE,
        };
        let wait_res = WaitForSingleObject(handle, ms);
        let _ = CloseHandle(handle);
        wait_res == WAIT_OBJECT_0
    }
}

#[cfg(not(windows))]
pub fn wait_for_pid_exit(_pid: u32, _timeout: Option<Duration>) -> bool {
    std::thread::sleep(Duration::from_millis(250));
    true
}

/// Execute internal updater CLI modes (`--void-apply-zip-update` or `--void-updated-cleanup`)
/// and clean stale swap artifacts. Returns `Some(exit_code)` when the process was
/// invoked as the detached swap helper and must exit immediately.
pub fn handle_internal_args_and_cleanup(args: &[String]) -> Option<i32> {
    if args.iter().any(|a| a == HELPER_APPLY_FLAG) {
        return Some(execute_swap_helper_cli(args));
    }

    // Handle post-update cleanup arguments passed to the relaunched binary.
    let mut i = 0;
    while i < args.len() {
        if args[i] == HELPER_CLEANUP_FLAG && i + 1 < args.len() {
            let helper_path = PathBuf::from(&args[i + 1]);
            remove_file_best_effort_with_retry(&helper_path, 8, Duration::from_millis(120));
            i += 2;
        } else if args[i] == HELPER_CLEANUP_DIR_FLAG && i + 1 < args.len() {
            let dir_path = PathBuf::from(&args[i + 1]);
            let _ = fs::remove_dir_all(&dir_path);
            i += 2;
        } else {
            i += 1;
        }
    }

    cleanup_stale_artifacts_near_exe();
    None
}

struct ParsedSwapHelperCli {
    args: SwapHelperArgs,
    wait_timeout_ms: Option<u64>,
}

fn execute_swap_helper_cli(args: &[String]) -> i32 {
    let parsed_cli = match parse_swap_helper_cli(args) {
        Ok(p) => p,
        Err(msg) => {
            write_updater_log(&format!("invalid swap helper arguments: {msg}"));
            return 2;
        }
    };
    let parsed = parsed_cli.args;

    if parsed.wait_pid != 0 {
        // For "Apply on Exit" (`!relaunch`), wait indefinitely (`None` -> Win32 `INFINITE`)
        // unless an explicit `--wait-timeout-ms` override was supplied.
        let wait_timeout = match parsed_cli.wait_timeout_ms {
            Some(ms) => Some(Duration::from_millis(ms)),
            None if parsed.relaunch => Some(Duration::from_secs(60)),
            None => None,
        };
        if !wait_for_pid_exit(parsed.wait_pid, wait_timeout) {
            write_updater_log(&format!(
                "timed out waiting for parent PID {} to exit; aborting swap",
                parsed.wait_pid
            ));
            return 3;
        }
        // Brief settle pause for antivirus / NTFS handle teardown.
        std::thread::sleep(Duration::from_millis(150));
    }

    if let Err(err) = apply_staged_directory_swap(
        &parsed.staged_root,
        &parsed.target_dir,
        &parsed.exe_name,
        parsed.allow_dev_dir,
    ) {
        write_updater_log(&format!("portable zip swap failed: {err}"));
        return 1;
    }

    // Record the newly applied tag/timestamp so date-based checks never re-trigger.
    if parsed.release_tag.is_some() || parsed.published_at.is_some() {
        let cfg_path = parsed
            .config_path
            .clone()
            .unwrap_or_else(UpdaterConfig::default_config_path);
        let mut cfg = UpdaterConfig::load_from(&cfg_path).unwrap_or_default();
        if let Some(tag) = &parsed.release_tag {
            cfg.installed_release_tag = Some(tag.clone());
        }
        if let Some(ts) = &parsed.published_at {
            cfg.installed_published_at = Some(ts.clone());
        }
        cfg.skipped_version = None;
        let _ = cfg.save_to(&cfg_path);
    }

    if parsed.relaunch {
        let target_exe = parsed.target_dir.join(&parsed.exe_name);
        let mut relaunch = Command::new(&target_exe);
        if let Ok(self_exe) = std::env::current_exe() {
            relaunch.arg(HELPER_CLEANUP_FLAG).arg(self_exe);
        }
        if let Some(cleanup_root) = &parsed.cleanup_root {
            relaunch.arg(HELPER_CLEANUP_DIR_FLAG).arg(cleanup_root);
        }
        if let Err(err) = relaunch.spawn() {
            write_updater_log(&format!(
                "update applied, but failed to relaunch '{}': {err}",
                target_exe.display()
            ));
        }
    } else if let Some(cleanup_root) = &parsed.cleanup_root {
        let _ = fs::remove_dir_all(cleanup_root);
    }

    0
}

fn parse_swap_helper_cli(args: &[String]) -> Result<ParsedSwapHelperCli, String> {
    let mut wait_pid: u32 = 0;
    let mut wait_timeout_ms: Option<u64> = None;
    let mut staged_root: Option<PathBuf> = None;
    let mut target_dir: Option<PathBuf> = None;
    let mut exe_name = DEFAULT_EXE_NAME.to_string();
    let mut relaunch = false;
    let mut release_tag = None;
    let mut published_at = None;
    let mut config_path = None;
    let mut cleanup_root = None;
    let mut allow_dev_dir = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            HELPER_APPLY_FLAG => i += 1,
            "--wait-pid" if i + 1 < args.len() => {
                wait_pid = args[i + 1]
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --wait-pid '{}'", args[i + 1]))?;
                i += 2;
            }
            "--wait-timeout-ms" if i + 1 < args.len() => {
                let ms = args[i + 1]
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --wait-timeout-ms '{}'", args[i + 1]))?;
                wait_timeout_ms = Some(ms);
                i += 2;
            }
            "--staged" if i + 1 < args.len() => {
                staged_root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--target" if i + 1 < args.len() => {
                target_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--exe" if i + 1 < args.len() => {
                exe_name = args[i + 1].clone();
                i += 2;
            }
            "--relaunch" => {
                relaunch = true;
                i += 1;
            }
            "--release-tag" if i + 1 < args.len() => {
                release_tag = Some(args[i + 1].clone());
                i += 2;
            }
            "--published-at" if i + 1 < args.len() => {
                published_at = Some(args[i + 1].clone());
                i += 2;
            }
            "--config-path" if i + 1 < args.len() => {
                config_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--cleanup-root" if i + 1 < args.len() => {
                cleanup_root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--allow-dev-dir" => {
                allow_dev_dir = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    Ok(ParsedSwapHelperCli {
        args: SwapHelperArgs {
            wait_pid,
            staged_root: staged_root.ok_or_else(|| "missing --staged".to_string())?,
            target_dir: target_dir.ok_or_else(|| "missing --target".to_string())?,
            exe_name,
            relaunch,
            release_tag,
            published_at,
            config_path,
            cleanup_root,
            allow_dev_dir,
        },
        wait_timeout_ms,
    })
}

fn remove_file_best_effort_with_retry(path: &Path, attempts: usize, delay: Duration) {
    for i in 0..attempts {
        if !path.exists() || fs::remove_file(path).is_ok() {
            return;
        }
        if i + 1 < attempts {
            std::thread::sleep(delay);
        }
    }
}

pub fn cleanup_stale_artifacts_near_exe() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with(".void-update-backup-") {
            let _ = fs::remove_dir_all(entry.path());
        } else if name.ends_with(".exe.old") || name.contains(".void-new-") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn write_updater_log(message: &str) {
    let log_dir = UpdaterConfig::default_app_data_dir();
    let _ = fs::create_dir_all(&log_dir);
    let log_path = log_dir.join("updater.log");
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        use std::io::Write as _;
        let ts = crate::updater::config::now_unix_secs();
        let _ = writeln!(file, "[unix={ts}] {message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn minimal_pe_bytes(marker: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x80 + marker.len()];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x80..0x80 + marker.len()].copy_from_slice(marker);
        buf
    }

    #[test]
    fn rejects_zip_slip_paths() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("evil.zip");
        {
            let file = File::create(&zip_path).unwrap();
            let mut writer = ZipWriter::new(file);
            writer
                .start_file("../escape.txt", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"pwn").unwrap();
            writer.finish().unwrap();
        }
        let extract_dir = dir.path().join("out");
        let err = extract_zip_safely(&zip_path, &extract_dir, DEFAULT_EXE_NAME).unwrap_err();
        assert!(matches!(err, UpdaterError::UnsafeArchive(_)));
        assert!(!dir.path().join("escape.txt").exists());
    }

    #[test]
    fn extracts_valid_pe_and_swaps_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("release.zip");
        let new_exe = minimal_pe_bytes(b"VERSION-2");
        {
            let file = File::create(&zip_path).unwrap();
            let mut writer = ZipWriter::new(file);
            writer
                .start_file(
                    "Void-Reverse-0.2.0/void-reverse.exe",
                    SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(&new_exe).unwrap();
            writer.finish().unwrap();
        }

        let extract_dir = dir.path().join("extracted");
        let (payload_root, _) =
            extract_zip_safely(&zip_path, &extract_dir, DEFAULT_EXE_NAME).unwrap();

        let target_dir = dir.path().join("install");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join(DEFAULT_EXE_NAME), minimal_pe_bytes(b"VERSION-1")).unwrap();

        apply_staged_directory_swap(&payload_root, &target_dir, DEFAULT_EXE_NAME, true).unwrap();
        assert_eq!(fs::read(target_dir.join(DEFAULT_EXE_NAME)).unwrap(), new_exe);
    }

    #[test]
    fn dev_build_guard_protects_cargo_target() {
        assert!(is_dev_build_dir(Path::new(
            r"C:\Users\Abhi\Coding\projects\Void-Reverse\target\debug"
        )));
        assert!(is_dev_build_dir(Path::new(
            r"C:\Users\Abhi\Coding\projects\Void-Reverse\target\release"
        )));
        assert!(!is_dev_build_dir(Path::new(
            r"C:\Users\Abhi\AppData\Local\Void-Reverse\current"
        )));
    }

    #[test]
    fn swap_helper_aborts_with_code_3_on_wait_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        let target = dir.path().join("target_app");
        fs::create_dir_all(&staged).unwrap();
        fs::create_dir_all(&target).unwrap();
        let orig = minimal_pe_bytes(b"ORIG-V1");
        let next = minimal_pe_bytes(b"NEXT-V2");
        fs::write(target.join(DEFAULT_EXE_NAME), &orig).unwrap();
        fs::write(staged.join(DEFAULT_EXE_NAME), &next).unwrap();

        let args = vec![
            HELPER_APPLY_FLAG.to_string(),
            "--wait-pid".to_string(),
            std::process::id().to_string(),
            "--wait-timeout-ms".to_string(),
            "40".to_string(),
            "--staged".to_string(),
            staged.to_string_lossy().into_owned(),
            "--target".to_string(),
            target.to_string_lossy().into_owned(),
            "--exe".to_string(),
            DEFAULT_EXE_NAME.to_string(),
            "--relaunch".to_string(),
            "--allow-dev-dir".to_string(),
        ];

        assert_eq!(handle_internal_args_and_cleanup(&args), Some(3));
        assert_eq!(fs::read(target.join(DEFAULT_EXE_NAME)).unwrap(), orig);
    }

    #[test]
    fn verify_target_dir_writable_cleans_probe_and_rejects_file() {
        let dir = tempfile::tempdir().unwrap();
        verify_target_dir_writable(dir.path()).unwrap();
        // Verify nested non-existent subdir probes existing ancestor cleanly.
        verify_target_dir_writable(&dir.path().join("not-created-yet").join("sub")).unwrap();
        let leftovers: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert!(leftovers.is_empty(), "write probe left temp files behind");

        // Regular file passed as target_dir must fail with ApplyFailed.
        let file_path = dir.path().join("not_a_dir.bin");
        fs::write(&file_path, b"x").unwrap();
        let err = verify_target_dir_writable(&file_path).unwrap_err();
        assert!(matches!(err, UpdaterError::ApplyFailed(_)));
    }
}
