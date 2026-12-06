use crate::updater::config::{APP_VERSION, BUILD_TIMESTAMP_UTC, UpdaterConfig, now_unix_secs};
use crate::updater::github_source::{GitHubReleasesSource, GitHubSourceOptions};
use crate::updater::types::{
    ReleaseInfo, UpdateBackend, UpdateProgress, UpdateReason, UpdateStage, UpdaterError,
};
use crate::updater::version::{ReleaseComparison, compare_release, parse_release_version};
use crate::updater::zip_updater::{
    DEFAULT_EXE_NAME, ExtractedPayload, SwapHelperArgs, download_verify_and_extract_zip,
    spawn_detached_zip_swap_helper,
};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;
use velopack::locator::VelopackLocatorConfig;
use velopack::{UpdateCheck, UpdateInfo, UpdateManager, UpdateOptions, VelopackAsset};

/// Optional test/environment overrides for `UpdateCoordinator`.
#[derive(Debug, Clone, Default)]
pub struct CoordinatorOverrides {
    pub current_version: Option<String>,
    pub build_timestamp: Option<String>,
    pub locator: Option<VelopackLocatorConfig>,
    pub install_dir: Option<PathBuf>,
    pub exe_name: Option<String>,
    pub helper_source_exe: Option<PathBuf>,
    pub staging_root: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub allow_dev_dir: bool,
    pub metadata_timeout: Option<Duration>,
    pub download_timeout: Option<Duration>,
    pub max_retries: Option<u32>,
    pub retry_backoff: Option<Duration>,
    pub disable_velopack_autodetect: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ZipUpdatePlan {
    pub download_url: String,
    pub asset_name: String,
    pub expected_sha256: Option<String>,
    pub expected_size: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) enum UpdatePlan {
    Velopack(UpdateInfo),
    PortableZip(ZipUpdatePlan),
}

/// Discovered update ready to be downloaded and staged.
#[derive(Debug, Clone)]
pub struct CheckedUpdate {
    pub info: ReleaseInfo,
    pub(crate) plan: UpdatePlan,
}

impl CheckedUpdate {
    pub fn velopack_info(&self) -> Option<&UpdateInfo> {
        match &self.plan {
            UpdatePlan::Velopack(info) => Some(info),
            UpdatePlan::PortableZip(_) => None,
        }
    }
}

/// Result of checking GitHub Releases for a newer version or release date.
#[derive(Debug, Clone)]
pub enum UpdateCheckOutcome {
    UpToDate {
        checked_at: u64,
        current_version: String,
        backend: UpdateBackend,
    },
    UpdateAvailable(Box<CheckedUpdate>),
    RemoteIsEmpty {
        checked_at: u64,
        backend: UpdateBackend,
    },
}

#[derive(Debug, Clone)]
pub(crate) enum StagedPayload {
    Velopack(UpdateInfo),
    PortableZip(ExtractedPayload),
}

/// Verified, downloaded, and staged update ready to apply on restart or exit.
#[derive(Debug, Clone)]
pub struct StagedUpdate {
    pub info: ReleaseInfo,
    pub staged_path: PathBuf,
    pub(crate) payload: StagedPayload,
}

/// Unified auto-update coordinator combining native Velopack (`UpdateManager`)
/// with a hardened Portable ZIP auto-extract + atomic swap fallback.
pub struct UpdateCoordinator {
    config: UpdaterConfig,
    overrides: CoordinatorOverrides,
    source: GitHubReleasesSource,
    velopack_manager: Option<UpdateManager>,
    backend: UpdateBackend,
}

impl UpdateCoordinator {
    pub fn new(config: UpdaterConfig) -> Self {
        Self::with_overrides(config, CoordinatorOverrides::default())
    }

    pub fn with_overrides(config: UpdaterConfig, overrides: CoordinatorOverrides) -> Self {
        let mut src_opts = GitHubSourceOptions::new(
            config.effective_api_base_url(),
            config.repo_owner.clone(),
            config.repo_name.clone(),
            config.effective_github_token(),
            config.allow_prereleases,
        );
        if let Some(t) = overrides.metadata_timeout {
            src_opts.metadata_timeout = t;
        }
        if let Some(t) = overrides.download_timeout {
            src_opts.download_timeout = t;
        }
        if let Some(r) = overrides.max_retries {
            src_opts.max_retries = r;
        }
        if let Some(b) = overrides.retry_backoff {
            src_opts.retry_backoff = b;
        }

        let source = GitHubReleasesSource::new(src_opts);

        let um_options = UpdateOptions {
            AllowVersionDowngrade: config.allow_downgrade,
            ExplicitChannel: (!config.channel.trim().is_empty()).then(|| config.channel.clone()),
            MaximumDeltasBeforeFallback: 10,
        };

        let velopack_manager = if overrides.locator.is_some() {
            UpdateManager::new(source.clone(), Some(um_options), overrides.locator.clone()).ok()
        } else if !overrides.disable_velopack_autodetect {
            UpdateManager::new(source.clone(), Some(um_options), None).ok()
        } else {
            None
        };

        let backend = match &velopack_manager {
            Some(um) if um.get_is_portable() => UpdateBackend::VelopackPortable,
            Some(_) => UpdateBackend::VelopackInstalled,
            None => UpdateBackend::PortableZip,
        };

        Self {
            config,
            overrides,
            source,
            velopack_manager,
            backend,
        }
    }

    pub fn config(&self) -> &UpdaterConfig {
        &self.config
    }

    pub fn source(&self) -> &GitHubReleasesSource {
        &self.source
    }

    pub fn detect_backend(&self) -> UpdateBackend {
        self.backend
    }

    pub fn current_version(&self) -> String {
        if let Some(ver) = &self.overrides.current_version {
            return ver.clone();
        }
        if let Some(um) = &self.velopack_manager {
            return um.get_current_version_as_string();
        }
        APP_VERSION.to_string()
    }

    pub fn pending_velopack_restart(&self) -> Option<VelopackAsset> {
        self.velopack_manager
            .as_ref()
            .and_then(|um| um.get_update_pending_restart())
    }

    /// Check GitHub Releases for an available update.
    ///
    /// Uses native Velopack first when installed/portable via Velopack, and
    /// seamlessly falls back to Portable ZIP release discovery when running
    /// standalone or when the remote release ships only a `.zip` archive.
    pub fn check_for_updates(&self) -> Result<UpdateCheckOutcome, UpdaterError> {
        self.source.invalidate_cache();
        let checked_at = now_unix_secs();

        if let Some(um) = &self.velopack_manager {
            match um.check_for_updates() {
                Ok(UpdateCheck::UpdateAvailable(v_info)) => {
                    let info = self.build_velopack_release_info(&v_info);
                    return Ok(UpdateCheckOutcome::UpdateAvailable(Box::new(
                        CheckedUpdate {
                            info,
                            plan: UpdatePlan::Velopack(*v_info),
                        },
                    )));
                }
                Ok(UpdateCheck::NoUpdateAvailable) => {
                    return Ok(UpdateCheckOutcome::UpToDate {
                        checked_at,
                        current_version: self.current_version(),
                        backend: self.backend,
                    });
                }
                Ok(UpdateCheck::RemoteIsEmpty) => {
                    // Remote GitHub releases did not contain `releases.<channel>.json`
                    // (for example, a release publishing only a portable `.zip`).
                    // Reuse the already-cached release list for ZIP discovery.
                    return self.check_github_zip_releases(checked_at);
                }
                Err(err) => {
                    if let Some(rich) = self.source.take_last_error() {
                        return Err(rich);
                    }
                    return Err(map_velopack_error(err));
                }
            }
        }

        self.check_github_zip_releases(checked_at)
    }

    fn build_velopack_release_info(&self, v_info: &UpdateInfo) -> ReleaseInfo {
        let target = &v_info.TargetFullRelease;
        let gh_release = self.source.find_release_for_velopack_asset(target);

        let tag_name = gh_release
            .as_ref()
            .map(|r| r.tag_name.clone())
            .unwrap_or_else(|| format!("v{}", target.Version));
        let name = gh_release
            .as_ref()
            .map(|r| r.display_name().to_string())
            .unwrap_or_else(|| format!("Void-Reverse v{}", target.Version));
        let published_at = gh_release
            .as_ref()
            .map(|r| r.effective_published_at().to_string())
            .unwrap_or_default();
        let release_notes = gh_release
            .as_ref()
            .and_then(|r| r.body.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| target.NotesMarkdown.clone());
        let html_url = gh_release
            .as_ref()
            .and_then(|r| r.html_url.clone())
            .unwrap_or_else(|| {
                format!(
                    "https://github.com/{}/{}/releases/tag/{}",
                    self.config.repo_owner, self.config.repo_name, tag_name
                )
            });
        let is_prerelease = gh_release
            .as_ref()
            .map(|r| r.prerelease)
            .unwrap_or_else(|| target.Version.contains('-'));
        let download_url = gh_release
            .as_ref()
            .and_then(|r| r.find_asset_case_insensitive(&target.FileName))
            .and_then(|a| self.source.asset_download_url(a).ok())
            .unwrap_or_default();

        let is_delta = v_info.BaseRelease.is_some() && !v_info.DeltasToTarget.is_empty();
        let download_size = if is_delta {
            let delta_sum: u64 = v_info.DeltasToTarget.iter().map(|d| d.Size).sum();
            (delta_sum > 0).then_some(delta_sum)
        } else {
            (target.Size > 0).then_some(target.Size)
        };

        let sha256 = (!target.SHA256.is_empty()).then(|| target.SHA256.to_ascii_lowercase());
        let reason = if v_info.IsDowngrade {
            UpdateReason::DowngradeAllowed
        } else {
            UpdateReason::NewerVersion
        };

        ReleaseInfo {
            version: target.Version.clone(),
            tag_name,
            name,
            published_at,
            release_notes,
            html_url,
            is_prerelease,
            download_size,
            backend: self.backend,
            asset_name: target.FileName.clone(),
            download_url,
            sha256,
            reason,
            is_delta,
        }
    }

    fn check_github_zip_releases(&self, checked_at: u64) -> Result<UpdateCheckOutcome, UpdaterError> {
        let releases = self.source.fetch_releases()?;
        if releases.is_empty() {
            return Ok(UpdateCheckOutcome::RemoteIsEmpty {
                checked_at,
                backend: UpdateBackend::PortableZip,
            });
        }

        let current_ver = self.current_version();
        let build_ts = self
            .overrides
            .build_timestamp
            .as_deref()
            .unwrap_or(BUILD_TIMESTAMP_UTC);

        for release in &releases {
            let Some(asset) = GitHubReleasesSource::select_windows_zip_asset(release) else {
                continue;
            };
            let published_at = release.effective_published_at();
            let cmp = compare_release(
                &current_ver,
                Some(build_ts),
                self.config.installed_release_tag.as_deref(),
                self.config.installed_published_at.as_deref(),
                &release.tag_name,
                (!published_at.is_empty()).then_some(published_at),
                self.config.allow_downgrade,
            );

            let reason = match cmp {
                ReleaseComparison::NewerByVersion => UpdateReason::NewerVersion,
                ReleaseComparison::NewerByDate => UpdateReason::NewerReleaseDate,
                ReleaseComparison::Downgrade if self.config.allow_downgrade => {
                    UpdateReason::DowngradeAllowed
                }
                ReleaseComparison::Downgrade | ReleaseComparison::UpToDate => continue,
            };

            let download_url = self.source.asset_download_url(asset)?;
            let sha256 = self.source.resolve_asset_sha256(release, asset)?;
            let normalized_version = parse_release_version(&release.tag_name)
                .map(|v| v.to_string())
                .unwrap_or_else(|| release.tag_name.clone());

            let info = ReleaseInfo {
                version: normalized_version,
                tag_name: release.tag_name.clone(),
                name: release.display_name().to_string(),
                published_at: published_at.to_string(),
                release_notes: release.body.clone().unwrap_or_default(),
                html_url: release.html_url.clone().unwrap_or_else(|| {
                    format!(
                        "https://github.com/{}/{}/releases/tag/{}",
                        self.config.repo_owner, self.config.repo_name, release.tag_name
                    )
                }),
                is_prerelease: release.prerelease,
                download_size: (asset.size > 0).then_some(asset.size),
                backend: UpdateBackend::PortableZip,
                asset_name: asset.name.clone(),
                download_url: download_url.clone(),
                sha256: sha256.clone(),
                reason,
                is_delta: false,
            };

            return Ok(UpdateCheckOutcome::UpdateAvailable(Box::new(
                CheckedUpdate {
                    info,
                    plan: UpdatePlan::PortableZip(ZipUpdatePlan {
                        download_url,
                        asset_name: asset.name.clone(),
                        expected_sha256: sha256,
                        expected_size: (asset.size > 0).then_some(asset.size),
                    }),
                },
            )));
        }

        Ok(UpdateCheckOutcome::UpToDate {
            checked_at,
            current_version: current_ver,
            backend: UpdateBackend::PortableZip,
        })
    }

    /// Download, verify integrity, and stage the update on disk.
    pub fn download_and_stage<F>(
        &self,
        checked: &CheckedUpdate,
        mut on_progress: F,
    ) -> Result<StagedUpdate, UpdaterError>
    where
        F: FnMut(UpdateProgress) + Send,
    {
        match &checked.plan {
            UpdatePlan::Velopack(v_info) => {
                let um = self.velopack_manager.as_ref().ok_or_else(|| {
                    UpdaterError::Velopack("Velopack UpdateManager is not initialized".to_string())
                })?;

                on_progress(UpdateProgress::new(
                    UpdateStage::Downloading,
                    0.0,
                    0,
                    checked.info.download_size,
                    format!("Downloading {}...", checked.info.asset_name),
                ));

                let (tx, rx) = mpsc::channel::<i16>();
                let total_size = checked.info.download_size;
                let asset_name = checked.info.asset_name.clone();

                let download_res: Result<(), velopack::Error> = std::thread::scope(|s| {
                    let progress_cb = &mut on_progress;
                    let progress_handle = s.spawn(move || {
                        while let Ok(pct) = rx.recv() {
                            let pct_f = (pct as f32).clamp(0.0, 100.0);
                            let approx_bytes = total_size
                                .map(|t| ((t as f64) * (pct_f as f64 / 100.0)) as u64)
                                .unwrap_or(0);
                            let stage = if pct >= 100 {
                                UpdateStage::Verifying
                            } else {
                                UpdateStage::Downloading
                            };
                            let msg = if pct >= 100 {
                                "Verifying package checksum...".to_string()
                            } else {
                                format!("Downloading {asset_name} ({pct}%)...")
                            };
                            progress_cb(UpdateProgress::new(
                                stage,
                                pct_f,
                                approx_bytes,
                                total_size,
                                msg,
                            ));
                        }
                    });

                    let res = um.download_updates(v_info, Some(tx));
                    let _ = progress_handle.join();
                    res
                });

                if let Err(err) = download_res {
                    cleanup_failed_velopack_partials(
                        &err,
                        v_info,
                        self.overrides.locator.as_ref(),
                    );
                    if let Some(rich) = self.source.take_last_error() {
                        return Err(rich);
                    }
                    return Err(map_velopack_error(err));
                }

                on_progress(UpdateProgress::new(
                    UpdateStage::ReadyToRestart,
                    100.0,
                    total_size.unwrap_or(0),
                    total_size,
                    "Update downloaded and verified. Ready to restart.",
                ));

                let staged_path = self
                    .overrides
                    .locator
                    .as_ref()
                    .map(|l| l.PackagesDir.join(&v_info.TargetFullRelease.FileName))
                    .unwrap_or_else(|| PathBuf::from(&v_info.TargetFullRelease.FileName));

                Ok(StagedUpdate {
                    info: checked.info.clone(),
                    staged_path,
                    payload: StagedPayload::Velopack(v_info.clone()),
                })
            }
            UpdatePlan::PortableZip(zip_plan) => {
                let staging_root = self
                    .overrides
                    .staging_root
                    .clone()
                    .unwrap_or_else(UpdaterConfig::default_staging_root);
                let exe_name = self.resolved_exe_name();

                let extracted = download_verify_and_extract_zip(
                    &self.source,
                    &zip_plan.download_url,
                    &zip_plan.asset_name,
                    zip_plan.expected_sha256.as_deref(),
                    zip_plan.expected_size,
                    &staging_root,
                    &exe_name,
                    on_progress,
                )?;

                Ok(StagedUpdate {
                    info: checked.info.clone(),
                    staged_path: extracted.payload_root.clone(),
                    payload: StagedPayload::PortableZip(extracted),
                })
            }
        }
    }

    /// Spawn the platform updater (`Update.exe` for Velopack, or pure-Rust detached
    /// helper for Portable ZIP) configured to wait for the current process to exit,
    /// atomically apply the staged update, and optionally relaunch the app.
    ///
    /// Does NOT call `std::process::exit(0)` so callers (such as GPUI) can exit
    /// gracefully via `cx.quit()`.
    pub fn prepare_apply(&self, staged: &StagedUpdate, restart: bool) -> Result<(), UpdaterError> {
        match &staged.payload {
            StagedPayload::Velopack(v_info) => {
                let um = self.velopack_manager.as_ref().ok_or_else(|| {
                    UpdaterError::Velopack("Velopack UpdateManager is not initialized".to_string())
                })?;
                um.wait_exit_then_apply_updates(v_info, false, restart, Vec::<String>::new())
                    .map_err(map_velopack_error)?;
                Ok(())
            }
            StagedPayload::PortableZip(extracted) => {
                let target_dir = self.resolved_install_dir()?;
                let helper_source = self.resolved_helper_source_exe()?;
                let config_path = self
                    .overrides
                    .config_path
                    .clone()
                    .unwrap_or_else(UpdaterConfig::default_config_path);

                let args = SwapHelperArgs {
                    wait_pid: std::process::id(),
                    staged_root: extracted.payload_root.clone(),
                    target_dir,
                    exe_name: extracted.exe_name.clone(),
                    relaunch: restart,
                    release_tag: Some(staged.info.tag_name.clone()),
                    published_at: (!staged.info.published_at.is_empty())
                        .then(|| staged.info.published_at.clone()),
                    config_path: Some(config_path),
                    cleanup_root: Some(extracted.staging_dir.clone()),
                    allow_dev_dir: self.overrides.allow_dev_dir,
                };

                let _helper = spawn_detached_zip_swap_helper(&helper_source, &args)?;
                Ok(())
            }
        }
    }

    pub fn prepare_apply_and_restart(&self, staged: &StagedUpdate) -> Result<(), UpdaterError> {
        self.prepare_apply(staged, true)
    }

    pub fn prepare_apply_on_exit(&self, staged: &StagedUpdate) -> Result<(), UpdaterError> {
        self.prepare_apply(staged, false)
    }

    fn resolved_exe_name(&self) -> String {
        if let Some(name) = &self.overrides.exe_name {
            return name.clone();
        }
        std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| DEFAULT_EXE_NAME.to_string())
    }

    fn resolved_install_dir(&self) -> Result<PathBuf, UpdaterError> {
        if let Some(dir) = &self.overrides.install_dir {
            return Ok(dir.clone());
        }
        let exe = std::env::current_exe()?;
        exe.parent()
            .map(PathBuf::from)
            .ok_or_else(|| UpdaterError::ApplyFailed("cannot resolve executable directory".into()))
    }

    fn resolved_helper_source_exe(&self) -> Result<PathBuf, UpdaterError> {
        if let Some(exe) = &self.overrides.helper_source_exe {
            return Ok(exe.clone());
        }
        Ok(std::env::current_exe()?)
    }
}

fn cleanup_failed_velopack_partials(
    err: &velopack::Error,
    v_info: &UpdateInfo,
    explicit_locator: Option<&VelopackLocatorConfig>,
) {
    match err {
        velopack::Error::ChecksumInvalid(path, ..) | velopack::Error::SizeInvalid(path, ..) => {
            let _ = std::fs::remove_file(path);
        }
        _ => {}
    }

    let packages_dir = explicit_locator
        .map(|l| l.PackagesDir.clone())
        .or_else(|| {
            velopack::locator::auto_locate_app_manifest(
                velopack::locator::LocationContext::FromCurrentExe,
            )
            .ok()
            .map(|l| l.get_packages_dir())
        });

    if let Some(dir) = packages_dir {
        let target_partial = dir.join(
            std::path::Path::new(&v_info.TargetFullRelease.FileName).with_extension("partial"),
        );
        let _ = std::fs::remove_file(&target_partial);
        for delta in &v_info.DeltasToTarget {
            let delta_partial =
                dir.join(std::path::Path::new(&delta.FileName).with_extension("partial"));
            let _ = std::fs::remove_file(&delta_partial);
        }
    }
}

fn map_velopack_error(err: velopack::Error) -> UpdaterError {
    match err {
        velopack::Error::ChecksumInvalid(path, expected, actual) => {
            UpdaterError::ChecksumMismatch {
                asset: path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("package")
                    .to_string(),
                expected,
                actual,
            }
        }
        velopack::Error::SizeInvalid(path, expected, actual) => UpdaterError::SizeMismatch {
            asset: path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("package")
                .to_string(),
            expected,
            actual,
        },
        velopack::Error::Io(io_err) => UpdaterError::Io(io_err),
        other => UpdaterError::Velopack(other.to_string()),
    }
}
