pub mod config;
pub mod github_source;
pub mod manager;
pub mod types;
pub mod version;
pub mod zip_updater;

pub use config::{
    APP_VERSION, BUILD_TIMESTAMP_UTC, DEFAULT_API_BASE_URL, DEFAULT_CHANNEL,
    DEFAULT_CHECK_INTERVAL_SECS, DEFAULT_REPO_NAME, DEFAULT_REPO_OWNER, UpdaterConfig,
    now_unix_secs,
};
pub use github_source::{GitHubRelease, GitHubReleaseAsset, GitHubReleasesSource, GitHubSourceOptions};
pub use manager::{
    CheckedUpdate, CoordinatorOverrides, StagedUpdate, UpdateCheckOutcome, UpdateCoordinator,
};
pub use types::{
    ReleaseInfo, UpdateBackend, UpdateProgress, UpdateReason, UpdateStage, UpdateStatus,
    UpdaterError,
};
pub use version::{ReleaseComparison, compare_release, format_unix_rfc3339, parse_release_version, parse_rfc3339_unix};

/// Must be invoked at the very start of `main()`, before crash handlers or GUI
/// initialization. Handles Velopack installer/updater lifecycle hooks
/// (`--veloapp-install`, `--veloapp-updated`, `--veloapp-obsolete`,
/// `--veloapp-uninstall`) and auto-applies pending local Velopack packages.
///
/// Safe no-op when running outside a Velopack installation (e.g. `cargo run`
/// or legacy portable ZIP).
pub fn run_velopack_bootstrap() {
    if std::env::args()
        .skip(1)
        .any(|a| a == zip_updater::HELPER_APPLY_FLAG)
    {
        return;
    }
    let mut app = velopack::VelopackApp::build()
        .set_auto_apply_on_startup(true)
        .on_restarted(|ver| {
            log::info!("Void-Reverse restarted after Velopack update to v{ver}");
        });
    app.run();
}

/// Handles internal portable-ZIP swap helper invocations (`--void-apply-zip-update`),
/// post-update helper/staging cleanup (`--void-updated-cleanup`), and stale
/// backup artifact cleanup. Exits the process immediately if invoked as the
/// detached swap helper.
pub fn handle_internal_updater_args_or_cleanup() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(exit_code) = zip_updater::handle_internal_args_and_cleanup(&args) {
        std::process::exit(exit_code);
    }
}
