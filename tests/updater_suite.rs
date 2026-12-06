mod updater_helpers;

use serde_json::json;
use std::fs;
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use updater_helpers::{
    build_nupkg_bytes, build_zip_bytes, build_zip_with_symlink, create_synthetic_velopack_root,
    minimal_pe_bytes, mock_native_exe_path, sha1_and_sha256_hex, sha256_hex, wait_for_file_text,
    MockHttpServer, MockResponse,
};
use void_reverse::updater::zip_updater::{
    apply_staged_directory_swap, extract_zip_safely, extract_zip_safely_with_limits,
    handle_internal_args_and_cleanup, is_dev_build_dir, spawn_detached_zip_swap_helper,
    verify_pe_header, SwapHelperArgs, DEFAULT_EXE_NAME, HELPER_APPLY_FLAG, HELPER_CLEANUP_DIR_FLAG,
    HELPER_CLEANUP_FLAG,
};
use void_reverse::updater::{
    CoordinatorOverrides, UpdateBackend, UpdateCheckOutcome, UpdateCoordinator, UpdateProgress,
    UpdateReason, UpdateStage, UpdaterConfig, UpdaterError,
};

fn base_config(api_base: &str) -> UpdaterConfig {
    UpdaterConfig {
        api_base_url: Some(api_base.to_string()),
        repo_owner: "Auric-Team".to_string(),
        repo_name: "Void-Reverse".to_string(),
        channel: "win".to_string(),
        allow_prereleases: true,
        allow_downgrade: false,
        ..UpdaterConfig::default()
    }
}

fn fast_overrides() -> CoordinatorOverrides {
    CoordinatorOverrides {
        metadata_timeout: Some(Duration::from_secs(5)),
        download_timeout: Some(Duration::from_secs(10)),
        max_retries: Some(0),
        retry_backoff: Some(Duration::from_millis(10)),
        disable_velopack_autodetect: true,
        ..CoordinatorOverrides::default()
    }
}

// ============================================================================
// 1. NATIVE VELOPACK E2E (UpdateManager + GitHubReleasesSource + Update.exe)
// ============================================================================

#[test]
fn velopack_installed_e2e_check_download_single_api_call_and_apply_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("VoidReverseApp");
    let locator = create_synthetic_velopack_root(&root, "0.1.0", "win", false);

    let new_exe = minimal_pe_bytes(b"VOID-V0.2.0");
    let nupkg_name = "VoidReverse-0.2.0-full.nupkg";
    let nupkg_bytes = build_nupkg_bytes(
        "VoidReverse",
        "0.2.0",
        DEFAULT_EXE_NAME,
        "win",
        &new_exe,
        "Velopack v0.2.0 release notes",
    );
    let (sha1, sha256) = sha1_and_sha256_hex(&nupkg_bytes);
    let nupkg_size = nupkg_bytes.len() as u64;

    let feed_json = json!({
        "Assets": [{
            "PackageId": "VoidReverse",
            "Version": "0.2.0",
            "Type": "Full",
            "FileName": nupkg_name,
            "SHA1": sha1,
            "SHA256": sha256,
            "Size": nupkg_size,
            "NotesMarkdown": "Feed markdown notes",
            "NotesHTML": "<p>Feed html notes</p>"
        }]
    })
    .to_string();

    let nupkg_clone = nupkg_bytes.clone();
    let feed_clone = feed_json.clone();
    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);

    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/Auric-Team/Void-Reverse/releases") {
            let body = json!([{
                "tag_name": "v0.2.0",
                "name": "Void-Reverse v0.2.0",
                "body": "GitHub release notes for 0.2.0",
                "html_url": "https://github.com/Auric-Team/Void-Reverse/releases/tag/v0.2.0",
                "draft": false,
                "prerelease": false,
                "published_at": "2026-12-07T12:30:00Z",
                "assets": [
                    {
                        "name": "releases.win.json",
                        "browser_download_url": format!("{base}/assets/releases.win.json"),
                        "size": feed_clone.len()
                    },
                    {
                        "name": nupkg_name,
                        "browser_download_url": format!("{base}/assets/{nupkg_name}"),
                        "size": nupkg_clone.len()
                    }
                ]
            }])
            .to_string();
            MockResponse::ok_json(body)
        } else if req.path == "/assets/releases.win.json" {
            MockResponse::ok_json(feed_clone.clone())
        } else if req.path == format!("/assets/{nupkg_name}") {
            MockResponse::ok_bytes(nupkg_clone.clone())
        } else {
            MockResponse::status(404, "Not Found", vec![], "not found")
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let cfg = base_config(&server.base_url());
    let mut ov = fast_overrides();
    ov.locator = Some(locator.clone());
    let coord = UpdateCoordinator::with_overrides(cfg, ov);

    assert_eq!(coord.detect_backend(), UpdateBackend::VelopackInstalled);
    assert_eq!(coord.current_version(), "0.1.0");
    assert!(coord.pending_velopack_restart().is_none());

    let outcome = coord.check_for_updates().expect("check_for_updates");
    let checked = match outcome {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("expected UpdateAvailable, got {other:?}"),
    };
    assert_eq!(checked.info.version, "0.2.0");
    assert_eq!(checked.info.tag_name, "v0.2.0");
    assert_eq!(checked.info.published_at, "2026-12-07T12:30:00Z");
    assert_eq!(checked.info.release_notes, "GitHub release notes for 0.2.0");
    assert_eq!(checked.info.backend, UpdateBackend::VelopackInstalled);
    assert_eq!(checked.info.reason, UpdateReason::NewerVersion);
    assert_eq!(checked.info.asset_name, nupkg_name);
    assert!(checked.velopack_info().is_some());

    let mut progress_events: Vec<UpdateProgress> = Vec::new();
    let staged = coord
        .download_and_stage(&checked, |p| progress_events.push(p))
        .expect("download_and_stage");

    assert!(!progress_events.is_empty());
    assert_eq!(
        progress_events.last().unwrap().stage,
        UpdateStage::ReadyToRestart
    );
    assert_eq!(progress_events.last().unwrap().percent, 100.0);
    assert!(locator.PackagesDir.join(nupkg_name).is_file());

    let pending = coord
        .pending_velopack_restart()
        .expect("pending_velopack_restart should detect downloaded nupkg");
    assert_eq!(pending.Version, "0.2.0");
    assert_eq!(pending.FileName, nupkg_name);

    // Single-API-call caching assertion across check + download!
    let release_list_hits = server.count_requests_matching(|r| {
        r.path.starts_with("/repos/Auric-Team/Void-Reverse/releases")
    });
    assert_eq!(
        release_list_hits, 1,
        "GitHub /releases endpoint must be called once across check + download, got {release_list_hits}"
    );

    // Verify User-Agent & GitHub API headers on /releases call.
    let api_req = server
        .requests()
        .into_iter()
        .find(|r| r.path.starts_with("/repos/Auric-Team/Void-Reverse/releases"))
        .unwrap();
    assert!(api_req
        .header("user-agent")
        .unwrap_or("")
        .starts_with("Void-Reverse/"));
    assert_eq!(api_req.header("x-github-api-version"), Some("2022-11-28"));

    // Verify wait_exit_then_apply_updates spawns mock Update.exe with exact Velopack args.
    coord
        .prepare_apply_and_restart(&staged)
        .expect("prepare_apply_and_restart");

    let args_log = wait_for_file_text(&root.join("invoked_args.log"), Duration::from_secs(5));
    let lines: Vec<&str> = args_log.lines().collect();
    assert!(lines.contains(&"apply"), "missing apply arg: {lines:?}");
    assert!(lines.contains(&"--package"), "missing --package: {lines:?}");
    assert!(
        lines.iter().any(|l| l.ends_with(nupkg_name)),
        "missing nupkg path: {lines:?}"
    );
    assert!(lines.contains(&"--waitPid"), "missing --waitPid: {lines:?}");
    assert!(
        lines.contains(&std::process::id().to_string().as_str()),
        "missing current pid in --waitPid: {lines:?}"
    );
    assert!(lines.contains(&"--root"), "missing --root: {lines:?}");
    assert!(
        lines.contains(&"--packageDir"),
        "missing --packageDir: {lines:?}"
    );
    assert!(
        !lines.contains(&"--norestart"),
        "restart=true must not pass --norestart: {lines:?}"
    );
}

#[test]
fn velopack_portable_mode_e2e_and_apply_on_exit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("VoidReversePortable");
    let locator = create_synthetic_velopack_root(&root, "0.1.0", "win", true);

    let nupkg_name = "VoidReverse-0.2.1-full.nupkg";
    let nupkg_bytes = build_nupkg_bytes(
        "VoidReverse",
        "0.2.1",
        DEFAULT_EXE_NAME,
        "win",
        &minimal_pe_bytes(b"VOID-V0.2.1"),
        "Portable update",
    );
    let (sha1, sha256) = sha1_and_sha256_hex(&nupkg_bytes);
    let feed_json = json!({
        "Assets": [{
            "PackageId": "VoidReverse",
            "Version": "0.2.1",
            "Type": "Full",
            "FileName": nupkg_name,
            "SHA1": sha1,
            "SHA256": sha256,
            "Size": nupkg_bytes.len(),
            "NotesMarkdown": "Portable notes",
            "NotesHTML": ""
        }]
    })
    .to_string();

    let nupkg_clone = nupkg_bytes.clone();
    let feed_clone = feed_json.clone();
    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);

    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/Auric-Team/Void-Reverse/releases") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.1",
                    "name": "v0.2.1",
                    "body": "Portable release",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-08T00:00:00Z",
                    "assets": [
                        { "name": "releases.win.json", "browser_download_url": format!("{base}/feed") },
                        { "name": nupkg_name, "browser_download_url": format!("{base}/pkg") }
                    ]
                }])
                .to_string(),
            )
        } else if req.path == "/feed" {
            MockResponse::ok_json(feed_clone.clone())
        } else if req.path == "/pkg" {
            MockResponse::ok_bytes(nupkg_clone.clone())
        } else {
            MockResponse::status(404, "Not Found", vec![], "")
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let mut ov = fast_overrides();
    ov.locator = Some(locator);
    let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);

    assert_eq!(coord.detect_backend(), UpdateBackend::VelopackPortable);

    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("expected UpdateAvailable, got {other:?}"),
    };
    assert_eq!(checked.info.backend, UpdateBackend::VelopackPortable);

    let staged = coord.download_and_stage(&checked, |_| {}).unwrap();
    coord.prepare_apply_on_exit(&staged).unwrap();

    let args_log = wait_for_file_text(&root.join("invoked_args.log"), Duration::from_secs(5));
    let lines: Vec<&str> = args_log.lines().collect();
    assert!(lines.contains(&"apply"), "missing apply: {lines:?}");
    assert!(
        lines.contains(&"--norestart"),
        "apply_on_exit must pass --norestart: {lines:?}"
    );
    assert!(lines.contains(&"--waitPid"), "missing --waitPid: {lines:?}");
}

#[test]
fn velopack_up_to_date_and_downgrade_guard() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("App");
    let locator = create_synthetic_velopack_root(&root, "0.2.0", "win", false);

    let nupkg_name = "VoidReverse-0.1.0-full.nupkg";
    let nupkg_bytes = build_nupkg_bytes(
        "VoidReverse",
        "0.1.0",
        DEFAULT_EXE_NAME,
        "win",
        &minimal_pe_bytes(b"V0.1.0"),
        "Older release",
    );
    let (sha1, sha256) = sha1_and_sha256_hex(&nupkg_bytes);
    let feed_json = json!({
        "Assets": [{
            "PackageId": "VoidReverse",
            "Version": "0.1.0",
            "Type": "Full",
            "FileName": nupkg_name,
            "SHA1": sha1,
            "SHA256": sha256,
            "Size": nupkg_bytes.len(),
            "NotesMarkdown": "",
            "NotesHTML": ""
        }]
    })
    .to_string();

    let feed_clone = feed_json.clone();
    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);
    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.1.0",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-01T00:00:00Z",
                    "assets": [
                        { "name": "releases.win.json", "browser_download_url": format!("{base}/feed") }
                    ]
                }])
                .to_string(),
            )
        } else {
            MockResponse::ok_json(feed_clone.clone())
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    // Default: downgrade rejected -> UpToDate.
    let mut ov = fast_overrides();
    ov.locator = Some(locator.clone());
    let coord_no_down = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);
    assert!(matches!(
        coord_no_down.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpToDate { .. }
    ));

    // Explicitly allowing downgrade -> UpdateAvailable with DowngradeAllowed.
    let mut cfg_down = base_config(&server.base_url());
    cfg_down.allow_downgrade = true;
    let mut ov2 = fast_overrides();
    ov2.locator = Some(locator);
    let coord_down = UpdateCoordinator::with_overrides(cfg_down, ov2);
    match coord_down.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => {
            assert_eq!(c.info.version, "0.1.0");
            assert_eq!(c.info.reason, UpdateReason::DowngradeAllowed);
        }
        other => panic!("expected DowngradeAllowed UpdateAvailable, got {other:?}"),
    }
}

// ============================================================================
// 2. INTEGRITY & CORRUPTION RESISTANCE (.nupkg and .zip)
// ============================================================================

#[test]
fn velopack_rejects_corrupt_nupkg_sha256_mismatch_and_cleans_partial() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("App");
    let locator = create_synthetic_velopack_root(&root, "0.1.0", "win", false);

    let nupkg_name = "VoidReverse-0.2.0-full.nupkg";
    let good_bytes = build_nupkg_bytes(
        "VoidReverse",
        "0.2.0",
        DEFAULT_EXE_NAME,
        "win",
        &minimal_pe_bytes(b"GOOD"),
        "",
    );
    let mut tampered = good_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xFF;

    let (good_sha1, good_sha256) = sha1_and_sha256_hex(&good_bytes);
    let feed_json = json!({
        "Assets": [{
            "PackageId": "VoidReverse",
            "Version": "0.2.0",
            "Type": "Full",
            "FileName": nupkg_name,
            "SHA1": good_sha1,
            "SHA256": good_sha256,
            "Size": good_bytes.len(),
            "NotesMarkdown": "",
            "NotesHTML": ""
        }]
    })
    .to_string();

    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);
    let feed_clone = feed_json.clone();
    let tampered_clone = tampered.clone();
    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.0",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-07T00:00:00Z",
                    "assets": [
                        { "name": "releases.win.json", "browser_download_url": format!("{base}/feed") },
                        { "name": nupkg_name, "browser_download_url": format!("{base}/pkg") }
                    ]
                }])
                .to_string(),
            )
        } else if req.path == "/feed" {
            MockResponse::ok_json(feed_clone.clone())
        } else {
            MockResponse::ok_bytes(tampered_clone.clone())
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let mut ov = fast_overrides();
    ov.locator = Some(locator.clone());
    let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);

    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("expected UpdateAvailable, got {other:?}"),
    };
    let err = coord
        .download_and_stage(&checked, |_| {})
        .expect_err("corrupt nupkg SHA-256 must fail");
    assert!(
        matches!(err, UpdaterError::ChecksumMismatch { .. }),
        "expected ChecksumMismatch, got {err:?}"
    );
    assert!(!locator.PackagesDir.join(nupkg_name).exists());
    assert!(coord.pending_velopack_restart().is_none());

    // Existing install untouched.
    assert_eq!(
        fs::read(locator.CurrentBinaryDir.join(DEFAULT_EXE_NAME)).unwrap(),
        minimal_pe_bytes(b"VOID-V1")
    );

    // No corrupt `.partial` file should remain on disk!
    let leftover_partials: Vec<_> = fs::read_dir(&locator.PackagesDir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".partial")
        })
        .collect();
    assert!(
        leftover_partials.is_empty(),
        "corrupt .partial file was not cleaned up: {leftover_partials:?}"
    );
}

#[test]
fn velopack_rejects_nupkg_size_mismatch_and_cleans_partial() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("App");
    let locator = create_synthetic_velopack_root(&root, "0.1.0", "win", false);

    let nupkg_name = "VoidReverse-0.2.0-full.nupkg";
    let good_bytes = build_nupkg_bytes(
        "VoidReverse",
        "0.2.0",
        DEFAULT_EXE_NAME,
        "win",
        &minimal_pe_bytes(b"GOOD"),
        "",
    );
    let short_bytes = good_bytes[..good_bytes.len() - 40].to_vec();
    let (good_sha1, good_sha256) = sha1_and_sha256_hex(&good_bytes);
    let feed_json = json!({
        "Assets": [{
            "PackageId": "VoidReverse",
            "Version": "0.2.0",
            "Type": "Full",
            "FileName": nupkg_name,
            "SHA1": good_sha1,
            "SHA256": good_sha256,
            "Size": good_bytes.len(),
            "NotesMarkdown": "",
            "NotesHTML": ""
        }]
    })
    .to_string();

    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);
    let feed_clone = feed_json.clone();
    let short_clone = short_bytes.clone();
    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.0",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-07T00:00:00Z",
                    "assets": [
                        { "name": "releases.win.json", "browser_download_url": format!("{base}/feed") },
                        { "name": nupkg_name, "browser_download_url": format!("{base}/pkg") }
                    ]
                }])
                .to_string(),
            )
        } else if req.path == "/feed" {
            MockResponse::ok_json(feed_clone.clone())
        } else {
            MockResponse::ok_bytes(short_clone.clone())
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let mut ov = fast_overrides();
    ov.locator = Some(locator.clone());
    let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);

    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("expected UpdateAvailable, got {other:?}"),
    };
    let err = coord
        .download_and_stage(&checked, |_| {})
        .expect_err("size mismatch nupkg must fail");
    assert!(
        matches!(err, UpdaterError::SizeMismatch { .. }),
        "expected SizeMismatch, got {err:?}"
    );
    assert!(!locator.PackagesDir.join(nupkg_name).exists());

    let leftover_partials: Vec<_> = fs::read_dir(&locator.PackagesDir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".partial")
        })
        .collect();
    assert!(
        leftover_partials.is_empty(),
        "size-mismatch .partial file was not cleaned up: {leftover_partials:?}"
    );
}

#[test]
fn portable_zip_rejects_sha256sums_mismatch_and_cleans_staging() {
    let dir = tempfile::tempdir().unwrap();
    let staging = dir.path().join("staging");
    let zip_bytes = build_zip_bytes(&[(DEFAULT_EXE_NAME, &minimal_pe_bytes(b"V2"))]);
    let bad_hash = "0".repeat(64);
    let sums = format!("{bad_hash}  Void-Reverse-0.2.0-x64-portable.zip\n");

    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);
    let zip_clone = zip_bytes.clone();
    let sums_clone = sums.clone();
    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.0",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-07T00:00:00Z",
                    "assets": [
                        {
                            "name": "Void-Reverse-0.2.0-x64-portable.zip",
                            "browser_download_url": format!("{base}/app.zip"),
                            "size": zip_clone.len()
                        },
                        {
                            "name": "SHA256SUMS.txt",
                            "browser_download_url": format!("{base}/SHA256SUMS.txt"),
                            "size": sums_clone.len()
                        }
                    ]
                }])
                .to_string(),
            )
        } else if req.path == "/SHA256SUMS.txt" {
            MockResponse::ok_text(sums_clone.clone())
        } else {
            MockResponse::ok_bytes(zip_clone.clone())
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let mut ov = fast_overrides();
    ov.current_version = Some("0.1.0".into());
    ov.staging_root = Some(staging.clone());
    ov.exe_name = Some(DEFAULT_EXE_NAME.into());
    let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);

    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("expected UpdateAvailable, got {other:?}"),
    };
    let err = coord
        .download_and_stage(&checked, |_| {})
        .expect_err("wrong SHA256SUMS must fail closed");
    assert!(
        matches!(err, UpdaterError::ChecksumMismatch { .. }),
        "expected ChecksumMismatch, got {err:?}"
    );
    // Staging directory must have no leftover stage-* dirs or .partial files.
    let remaining: Vec<_> = fs::read_dir(&staging)
        .map(|rd| rd.flatten().collect())
        .unwrap_or_default();
    assert!(remaining.is_empty(), "leftover staging files: {remaining:?}");
}

#[test]
fn portable_zip_rejects_github_asset_digest_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let staging = dir.path().join("staging");
    let zip_bytes = build_zip_bytes(&[(DEFAULT_EXE_NAME, &minimal_pe_bytes(b"V2"))]);
    let wrong_digest = format!("sha256:{}", "f".repeat(64));

    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);
    let zip_clone = zip_bytes.clone();
    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.0",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-07T00:00:00Z",
                    "assets": [{
                        "name": "Void-Reverse-0.2.0-x64-portable.zip",
                        "browser_download_url": format!("{base}/app.zip"),
                        "size": zip_clone.len(),
                        "digest": wrong_digest
                    }]
                }])
                .to_string(),
            )
        } else {
            MockResponse::ok_bytes(zip_clone.clone())
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let mut ov = fast_overrides();
    ov.current_version = Some("0.1.0".into());
    ov.staging_root = Some(staging);
    ov.exe_name = Some(DEFAULT_EXE_NAME.into());
    let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);

    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("expected UpdateAvailable, got {other:?}"),
    };
    let err = coord
        .download_and_stage(&checked, |_| {})
        .expect_err("wrong asset.digest must fail closed");
    assert!(matches!(err, UpdaterError::ChecksumMismatch { .. }));
}

#[test]
fn portable_zip_verifies_both_sha256sums_and_asset_digest_sources() {
    let zip_bytes = build_zip_bytes(&[(DEFAULT_EXE_NAME, &minimal_pe_bytes(b"VALID-V2"))]);
    let good_hash = sha256_hex(&zip_bytes);

    // Case A: verified via SHA256SUMS.txt
    {
        let dir = tempfile::tempdir().unwrap();
        let sums = format!("{good_hash}  Void-Reverse-0.2.0-x64-portable.zip\n");
        let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
        let base_for_handler = Arc::clone(&base_holder);
        let zc = zip_bytes.clone();
        let sc = sums.clone();
        let server = MockHttpServer::start(move |req, _| {
            let base = base_for_handler.lock().unwrap().clone();
            if req.path.starts_with("/repos/") {
                MockResponse::ok_json(
                    json!([{
                        "tag_name": "v0.2.0",
                        "draft": false,
                        "prerelease": false,
                        "published_at": "2026-12-07T00:00:00Z",
                        "assets": [
                            { "name": "Void-Reverse-0.2.0-x64-portable.zip", "browser_download_url": format!("{base}/z"), "size": zc.len() },
                            { "name": "SHA256SUMS.txt", "browser_download_url": format!("{base}/s"), "size": sc.len() }
                        ]
                    }])
                    .to_string(),
                )
            } else if req.path == "/s" {
                MockResponse::ok_text(sc.clone())
            } else {
                MockResponse::ok_bytes(zc.clone())
            }
        });
        *base_holder.lock().unwrap() = server.base_url();

        let mut ov = fast_overrides();
        ov.current_version = Some("0.1.0".into());
        ov.staging_root = Some(dir.path().join("stage"));
        ov.exe_name = Some(DEFAULT_EXE_NAME.into());
        let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);
        let checked = match coord.check_for_updates().unwrap() {
            UpdateCheckOutcome::UpdateAvailable(c) => *c,
            other => panic!("got {other:?}"),
        };
        assert_eq!(checked.info.sha256.as_deref(), Some(good_hash.as_str()));
        let staged = coord.download_and_stage(&checked, |_| {}).unwrap();
        assert!(staged.staged_path.join(DEFAULT_EXE_NAME).is_file());
    }

    // Case B: verified via GitHub asset.digest without SHA256SUMS.txt
    {
        let dir = tempfile::tempdir().unwrap();
        let digest_field = format!("sha256:{good_hash}");
        let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
        let base_for_handler = Arc::clone(&base_holder);
        let zc = zip_bytes.clone();
        let server = MockHttpServer::start(move |req, _| {
            let base = base_for_handler.lock().unwrap().clone();
            if req.path.starts_with("/repos/") {
                MockResponse::ok_json(
                    json!([{
                        "tag_name": "v0.2.0",
                        "draft": false,
                        "prerelease": false,
                        "published_at": "2026-12-07T00:00:00Z",
                        "assets": [{
                            "name": "Void-Reverse-0.2.0-x64-portable.zip",
                            "browser_download_url": format!("{base}/z"),
                            "size": zc.len(),
                            "digest": digest_field
                        }]
                    }])
                    .to_string(),
                )
            } else {
                MockResponse::ok_bytes(zc.clone())
            }
        });
        *base_holder.lock().unwrap() = server.base_url();

        let mut ov = fast_overrides();
        ov.current_version = Some("0.1.0".into());
        ov.staging_root = Some(dir.path().join("stage"));
        ov.exe_name = Some(DEFAULT_EXE_NAME.into());
        let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);
        let checked = match coord.check_for_updates().unwrap() {
            UpdateCheckOutcome::UpdateAvailable(c) => *c,
            other => panic!("got {other:?}"),
        };
        assert_eq!(checked.info.sha256.as_deref(), Some(good_hash.as_str()));
        let staged = coord.download_and_stage(&checked, |_| {}).unwrap();
        assert!(staged.staged_path.join(DEFAULT_EXE_NAME).is_file());
    }
}

#[test]
fn download_rejects_truncated_http_body_and_cleans_partial() {
    let dir = tempfile::tempdir().unwrap();
    let staging = dir.path().join("stage");
    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);
    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.0",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-07T00:00:00Z",
                    "assets": [{
                        "name": "Void-Reverse-0.2.0-x64-portable.zip",
                        "browser_download_url": format!("{base}/trunc.zip"),
                        "size": 8192
                    }]
                }])
                .to_string(),
            )
        } else {
            MockResponse::Truncated {
                declared_length: 8192,
                partial_body: vec![0x50; 256],
            }
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let mut ov = fast_overrides();
    ov.current_version = Some("0.1.0".into());
    ov.staging_root = Some(staging.clone());
    ov.exe_name = Some(DEFAULT_EXE_NAME.into());
    let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);

    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("got {other:?}"),
    };
    let err = coord
        .download_and_stage(&checked, |_| {})
        .expect_err("truncated body must fail");
    assert!(
        matches!(err, UpdaterError::SizeMismatch { .. } | UpdaterError::Io(_)),
        "expected SizeMismatch or Io, got {err:?}"
    );
    let remaining: Vec<_> = fs::read_dir(&staging)
        .map(|rd| rd.flatten().collect())
        .unwrap_or_default();
    assert!(remaining.is_empty(), "staging not cleaned: {remaining:?}");
}

// ============================================================================
// 3. ZIP SECURITY & EXTRACTION HARDENING
// ============================================================================

#[test]
fn zip_rejects_all_zip_slip_vectors() {
    let vectors = [
        ("../../escape_unix.txt", "escape_unix.txt"),
        ("..\\..\\escape_win.txt", "escape_win.txt"),
        ("/abs_unix.txt", "abs_unix.txt"),
        ("C:\\abs_drive.txt", "abs_drive.txt"),
        ("subdir/../../escape_nested.txt", "escape_nested.txt"),
    ];

    for (evil_entry, probe_name) in vectors {
        let dir = tempfile::tempdir().unwrap();
        let nested_root = dir.path().join("a").join("b");
        fs::create_dir_all(&nested_root).unwrap();
        let zip_path = nested_root.join("evil.zip");
        let zip_bytes = build_zip_bytes(&[
            (DEFAULT_EXE_NAME, &minimal_pe_bytes(b"OK")),
            (evil_entry, b"owned"),
        ]);
        fs::write(&zip_path, zip_bytes).unwrap();

        let extract_dir = nested_root.join("extract");
        let err = extract_zip_safely(&zip_path, &extract_dir, DEFAULT_EXE_NAME)
            .expect_err(&format!("expected Zip-Slip rejection for '{evil_entry}'"));
        assert!(
            matches!(err, UpdaterError::UnsafeArchive(_)),
            "expected UnsafeArchive for '{evil_entry}', got {err:?}"
        );
        assert!(!dir.path().join(probe_name).exists());
        assert!(!nested_root.join(probe_name).exists());
    }
}

#[test]
fn zip_rejects_symlink_entries() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("symlink.zip");
    let bytes = build_zip_with_symlink(
        &[(DEFAULT_EXE_NAME, &minimal_pe_bytes(b"OK"))],
        "link_to_etc",
        "C:\\Windows\\System32",
    );
    fs::write(&zip_path, bytes).unwrap();

    let err = extract_zip_safely(&zip_path, &dir.path().join("out"), DEFAULT_EXE_NAME)
        .expect_err("symlink entry must be rejected");
    assert!(matches!(err, UpdaterError::UnsafeArchive(_)));
}

#[test]
fn zip_rejects_zip_bomb_uncompressed_and_entry_limits() {
    let dir = tempfile::tempdir().unwrap();

    // Case A: Highly compressible zero-filled payload exceeding max_uncompressed_bytes.
    let bomb_zip = dir.path().join("bomb_bytes.zip");
    let big_zeros = vec![0u8; 2 * 1024 * 1024]; // 2 MiB compresses to ~2 KiB
    let bytes = build_zip_bytes(&[
        (DEFAULT_EXE_NAME, &minimal_pe_bytes(b"OK")),
        ("huge.bin", &big_zeros),
    ]);
    fs::write(&bomb_zip, bytes).unwrap();

    let err = extract_zip_safely_with_limits(
        &bomb_zip,
        &dir.path().join("out_bytes"),
        DEFAULT_EXE_NAME,
        100,
        64 * 1024, // 64 KiB cap
    )
    .expect_err("zip bomb exceeding byte budget must fail");
    assert!(matches!(err, UpdaterError::UnsafeArchive(_)));

    // Case B: Entry count exceeding max_entries.
    let many_zip = dir.path().join("bomb_entries.zip");
    let mut owned_names: Vec<String> = (0..25).map(|i| format!("file_{i:02}.txt")).collect();
    owned_names.push(DEFAULT_EXE_NAME.to_string());
    let pe = minimal_pe_bytes(b"OK");
    let entries: Vec<(&str, &[u8])> = owned_names
        .iter()
        .map(|n| {
            if n == DEFAULT_EXE_NAME {
                (n.as_str(), pe.as_slice())
            } else {
                (n.as_str(), b"x".as_slice())
            }
        })
        .collect();
    fs::write(&many_zip, build_zip_bytes(&entries)).unwrap();

    let err2 = extract_zip_safely_with_limits(
        &many_zip,
        &dir.path().join("out_entries"),
        DEFAULT_EXE_NAME,
        10,
        1024 * 1024,
    )
    .expect_err("archive exceeding max_entries must fail");
    assert!(matches!(err2, UpdaterError::UnsafeArchive(_)));
}

#[test]
fn zip_rejects_non_pe_and_corrupt_pe_executables() {
    let dir = tempfile::tempdir().unwrap();

    // Case 1: Plain text disguised as exe.
    let z1 = dir.path().join("text.zip");
    fs::write(&z1, build_zip_bytes(&[(DEFAULT_EXE_NAME, b"not a PE file")])).unwrap();
    let e1 = extract_zip_safely(&z1, &dir.path().join("o1"), DEFAULT_EXE_NAME).unwrap_err();
    assert!(matches!(e1, UpdaterError::InvalidPayload(_)));

    // Case 2: MZ header with out-of-bounds e_lfanew.
    let mut bad_offset = vec![0u8; 0x80];
    bad_offset[0..2].copy_from_slice(b"MZ");
    bad_offset[0x3C..0x40].copy_from_slice(&0x9999u32.to_le_bytes());
    let z2 = dir.path().join("bad_off.zip");
    fs::write(&z2, build_zip_bytes(&[(DEFAULT_EXE_NAME, &bad_offset)])).unwrap();
    let e2 = extract_zip_safely(&z2, &dir.path().join("o2"), DEFAULT_EXE_NAME).unwrap_err();
    assert!(matches!(e2, UpdaterError::InvalidPayload(_)));

    // Case 3: MZ header + valid e_lfanew pointing to wrong signature.
    let mut bad_sig = vec![0u8; 0x80];
    bad_sig[0..2].copy_from_slice(b"MZ");
    bad_sig[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    bad_sig[0x40..0x44].copy_from_slice(b"NOPE");
    let z3 = dir.path().join("bad_sig.zip");
    fs::write(&z3, build_zip_bytes(&[(DEFAULT_EXE_NAME, &bad_sig)])).unwrap();
    let e3 = extract_zip_safely(&z3, &dir.path().join("o3"), DEFAULT_EXE_NAME).unwrap_err();
    assert!(matches!(e3, UpdaterError::InvalidPayload(_)));

    // Direct verify_pe_header passes on valid PE.
    let good_pe = dir.path().join("good.exe");
    fs::write(&good_pe, minimal_pe_bytes(b"OK")).unwrap();
    verify_pe_header(&good_pe).unwrap();
}

#[test]
fn zip_extracts_all_three_valid_layouts() {
    let dir = tempfile::tempdir().unwrap();
    let pe = minimal_pe_bytes(b"LAYOUT-TEST");

    // Layout 1: Flat archive (`void-reverse.exe` + `README.md`)
    let flat_zip = dir.path().join("flat.zip");
    fs::write(
        &flat_zip,
        build_zip_bytes(&[(DEFAULT_EXE_NAME, &pe), ("README.md", b"flat readme")]),
    )
    .unwrap();
    let (flat_root, flat_bytes) =
        extract_zip_safely(&flat_zip, &dir.path().join("out_flat"), DEFAULT_EXE_NAME).unwrap();
    assert!(flat_root.join(DEFAULT_EXE_NAME).is_file());
    assert!(flat_root.join("README.md").is_file());
    assert!(flat_bytes > pe.len() as u64);

    // Layout 2: Single top-level directory (`Void-Reverse-0.2.0/void-reverse.exe`)
    let nested_zip = dir.path().join("nested.zip");
    fs::write(
        &nested_zip,
        build_zip_bytes(&[
            ("Void-Reverse-0.2.0/void-reverse.exe", &pe),
            ("Void-Reverse-0.2.0/README.md", b"nested readme"),
        ]),
    )
    .unwrap();
    let (nested_root, _) =
        extract_zip_safely(&nested_zip, &dir.path().join("out_nested"), DEFAULT_EXE_NAME).unwrap();
    assert_eq!(
        nested_root.file_name().unwrap().to_string_lossy(),
        "Void-Reverse-0.2.0"
    );
    assert!(nested_root.join(DEFAULT_EXE_NAME).is_file());

    // Layout 3: Velopack portable layout (`Update.exe` + `.portable` + `current/void-reverse.exe`)
    let vpk_zip = dir.path().join("velopack_portable.zip");
    fs::write(
        &vpk_zip,
        build_zip_bytes(&[
            ("Update.exe", &minimal_pe_bytes(b"UPDATE-EXE")),
            (".portable", b""),
            ("current/void-reverse.exe", &pe),
            ("current/README.md", b"velopack current"),
        ]),
    )
    .unwrap();
    let (vpk_root, _) =
        extract_zip_safely(&vpk_zip, &dir.path().join("out_vpk"), DEFAULT_EXE_NAME).unwrap();
    assert_eq!(vpk_root.file_name().unwrap().to_string_lossy(), "current");
    assert!(vpk_root.join(DEFAULT_EXE_NAME).is_file());
}

// ============================================================================
// 4. PORTABLE ZIP E2E + ATOMIC SWAP + ROLLBACK + DEV GUARD + REAL PID-WAIT
// ============================================================================

#[test]
fn portable_zip_e2e_download_extract_swap_and_anti_loop() {
    let dir = tempfile::tempdir().unwrap();
    let install_dir = dir.path().join("install");
    let staging_root = dir.path().join("staging");
    let cfg_path = dir.path().join("updater.json");
    fs::create_dir_all(&install_dir).unwrap();
    fs::write(install_dir.join(DEFAULT_EXE_NAME), minimal_pe_bytes(b"V1")).unwrap();
    fs::write(install_dir.join("README.md"), b"v0.1.0").unwrap();

    let new_exe = minimal_pe_bytes(b"V2-NEW-RELEASE");
    let zip_bytes = build_zip_bytes(&[
        ("Void-Reverse-0.2.0/void-reverse.exe", &new_exe),
        ("Void-Reverse-0.2.0/README.md", b"v0.2.0 updated"),
    ]);
    let hash = sha256_hex(&zip_bytes);
    let sums = format!("{hash}  Void-Reverse-0.2.0-x64-portable.zip\n");

    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);
    let zc = zip_bytes.clone();
    let sc = sums.clone();
    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.0",
                    "name": "Void-Reverse 0.2.0",
                    "body": "Portable ZIP release",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-07T15:00:00Z",
                    "assets": [
                        { "name": "Void-Reverse-0.2.0-x64-portable.zip", "browser_download_url": format!("{base}/app.zip"), "size": zc.len() },
                        { "name": "SHA256SUMS.txt", "browser_download_url": format!("{base}/sums"), "size": sc.len() }
                    ]
                }])
                .to_string(),
            )
        } else if req.path == "/sums" {
            MockResponse::ok_text(sc.clone())
        } else {
            MockResponse::ok_bytes(zc.clone())
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let mut cfg = base_config(&server.base_url());
    cfg.save_to(&cfg_path).unwrap();

    let mut ov = fast_overrides();
    ov.current_version = Some("0.1.0".into());
    ov.install_dir = Some(install_dir.clone());
    ov.staging_root = Some(staging_root);
    ov.exe_name = Some(DEFAULT_EXE_NAME.into());
    ov.config_path = Some(cfg_path.clone());
    let coord = UpdateCoordinator::with_overrides(cfg.clone(), ov.clone());

    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("expected UpdateAvailable, got {other:?}"),
    };
    assert_eq!(checked.info.backend, UpdateBackend::PortableZip);
    assert_eq!(checked.info.version, "0.2.0");

    let mut stages_seen = Vec::new();
    let staged = coord
        .download_and_stage(&checked, |p| stages_seen.push(p.stage))
        .unwrap();
    assert!(stages_seen.contains(&UpdateStage::Downloading));
    assert!(stages_seen.contains(&UpdateStage::Verifying));
    assert!(stages_seen.contains(&UpdateStage::Extracting));
    assert_eq!(*stages_seen.last().unwrap(), UpdateStage::ReadyToRestart);

    // Apply staged swap into install_dir.
    apply_staged_directory_swap(&staged.staged_path, &install_dir, DEFAULT_EXE_NAME, true)
        .unwrap();
    assert_eq!(fs::read(install_dir.join(DEFAULT_EXE_NAME)).unwrap(), new_exe);
    assert_eq!(
        fs::read_to_string(install_dir.join("README.md")).unwrap(),
        "v0.2.0 updated"
    );

    // Persist installed tag + published_at (as the swap helper does) and verify anti-loop!
    cfg.installed_release_tag = Some(checked.info.tag_name.clone());
    cfg.installed_published_at = Some(checked.info.published_at.clone());
    cfg.save_to(&cfg_path).unwrap();

    let reloaded = UpdaterConfig::load_from(&cfg_path).unwrap();
    let mut ov_after = ov;
    ov_after.current_version = Some("0.2.0".into());
    let coord_after = UpdateCoordinator::with_overrides(reloaded, ov_after);
    assert!(
        matches!(
            coord_after.check_for_updates().unwrap(),
            UpdateCheckOutcome::UpToDate { .. }
        ),
        "re-checking after installing v0.2.0 must return UpToDate"
    );
}

#[test]
fn portable_zip_swap_rolls_back_cleanly_on_target_failure() {
    let dir = tempfile::tempdir().unwrap();
    let target_dir = dir.path().join("install");
    let staged_dir = dir.path().join("staged");
    fs::create_dir_all(target_dir.join("sub")).unwrap();
    fs::create_dir_all(staged_dir.join("sub")).unwrap();

    // Original v1 installation files.
    let v1_exe = minimal_pe_bytes(b"ORIGINAL-V1-EXE");
    fs::write(target_dir.join(DEFAULT_EXE_NAME), &v1_exe).unwrap();
    fs::write(target_dir.join("aaa_first.txt"), b"v1-first").unwrap();
    fs::write(target_dir.join("sub/keep.dat"), b"v1-nested").unwrap();

    // Create a locked/non-replaceable obstacle at target_dir/zzz_collision:
    // A directory containing a file locked open by a child process or a non-empty dir
    // where staged tries to write a file with the same path name.
    // On Windows, renaming a directory that holds a running/open file handle fails with
    // ERROR_SHARING_VIOLATION/ERROR_ACCESS_DENIED, deterministically triggering rollback
    // AFTER earlier files (`aaa_first.txt`, `void-reverse.exe`) were already replaced!
    let obstacle_dir = target_dir.join("zzz_blocked");
    fs::create_dir_all(&obstacle_dir).unwrap();
    let locked_inside = obstacle_dir.join("locked.bin");
    fs::write(&locked_inside, b"locked").unwrap();

    // Hold a file handle open inside `obstacle_dir` with zero delete/rename sharing?
    // Even simpler & 100% deterministic: open `target_dir/zzz_locked.dat` with exclusive
    // Windows share_mode(0) so `fs::rename` fails after all retries!
    let locked_target_file = target_dir.join("zzz_locked.dat");
    fs::write(&locked_target_file, b"v1-locked-original").unwrap();

    // Staged v2 payload modifies earlier files AND tries to replace `zzz_locked.dat`.
    fs::write(staged_dir.join(DEFAULT_EXE_NAME), minimal_pe_bytes(b"NEW-V2")).unwrap();
    fs::write(staged_dir.join("aaa_first.txt"), b"v2-first").unwrap();
    fs::write(staged_dir.join("sub/keep.dat"), b"v2-nested").unwrap();
    fs::write(staged_dir.join("zzz_locked.dat"), b"v2-locked").unwrap();

    #[cfg(windows)]
    let _exclusive_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_target_file)
            .expect("open exclusive handle on zzz_locked.dat")
    };

    let err = apply_staged_directory_swap(&staged_dir, &target_dir, DEFAULT_EXE_NAME, true)
        .expect_err("swap must fail when a target file is exclusively locked");
    assert!(
        matches!(err, UpdaterError::ApplyFailed(_)),
        "expected ApplyFailed, got {err:?}"
    );

    #[cfg(windows)]
    drop(_exclusive_lock);

    // Every single original v1 file MUST be restored byte-for-byte!
    assert_eq!(fs::read(target_dir.join(DEFAULT_EXE_NAME)).unwrap(), v1_exe);
    assert_eq!(
        fs::read_to_string(target_dir.join("aaa_first.txt")).unwrap(),
        "v1-first"
    );
    assert_eq!(
        fs::read_to_string(target_dir.join("sub/keep.dat")).unwrap(),
        "v1-nested"
    );
    assert_eq!(
        fs::read_to_string(&locked_target_file).unwrap(),
        "v1-locked-original"
    );

    // Backup folder must be cleaned up after rollback.
    let leftover_backups: Vec<_> = fs::read_dir(&target_dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".void-update-backup-")
        })
        .collect();
    assert!(
        leftover_backups.is_empty(),
        "backup folder not cleaned up: {leftover_backups:?}"
    );
}

#[test]
fn portable_zip_dev_build_guard_refuses_cargo_target_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let dev_debug = dir.path().join("repo").join("target").join("debug");
    let dev_release = dir.path().join("repo").join("target").join("release");
    let staged = dir.path().join("staged");
    fs::create_dir_all(&dev_debug).unwrap();
    fs::create_dir_all(&dev_release).unwrap();
    fs::create_dir_all(&staged).unwrap();

    fs::write(staged.join(DEFAULT_EXE_NAME), minimal_pe_bytes(b"V2")).unwrap();
    fs::write(dev_debug.join(DEFAULT_EXE_NAME), minimal_pe_bytes(b"DEV")).unwrap();

    assert!(is_dev_build_dir(&dev_debug));
    assert!(is_dev_build_dir(&dev_release));

    let err_swap =
        apply_staged_directory_swap(&staged, &dev_debug, DEFAULT_EXE_NAME, false).unwrap_err();
    assert!(matches!(err_swap, UpdaterError::DevBuildProtected(_)));
    assert_eq!(
        fs::read(dev_debug.join(DEFAULT_EXE_NAME)).unwrap(),
        minimal_pe_bytes(b"DEV")
    );

    let err_spawn = spawn_detached_zip_swap_helper(
        mock_native_exe_path(),
        &SwapHelperArgs {
            wait_pid: 0,
            staged_root: staged,
            target_dir: dev_release,
            exe_name: DEFAULT_EXE_NAME.into(),
            relaunch: false,
            release_tag: None,
            published_at: None,
            config_path: None,
            cleanup_root: None,
            allow_dev_dir: false,
        },
    )
    .unwrap_err();
    assert!(matches!(err_spawn, UpdaterError::DevBuildProtected(_)));
}

#[test]
fn portable_zip_real_pid_wait_swap_relaunch_and_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let target_dir = dir.path().join("install");
    let staging_root = dir.path().join("stage_root");
    let staged_payload = staging_root.join("payload");
    let cfg_path = dir.path().join("updater.json");
    fs::create_dir_all(&target_dir).unwrap();
    fs::create_dir_all(&staged_payload).unwrap();

    let target_exe = target_dir.join(DEFAULT_EXE_NAME);
    // Old v1 executable is a copy of mock_native_exe_path so we can spawn it as a live process!
    fs::copy(mock_native_exe_path(), &target_exe).unwrap();
    fs::write(target_dir.join("version.txt"), b"0.1.0").unwrap();

    // New v2 executable is also a valid native PE that logs relaunch CLI args on launch.
    let v2_exe = staged_payload.join(DEFAULT_EXE_NAME);
    fs::copy(mock_native_exe_path(), &v2_exe).unwrap();
    fs::write(staged_payload.join("version.txt"), b"0.2.0").unwrap();

    // Spawn v1 process holding itself running for 450ms!
    let mut child = Command::new(&target_exe)
        .arg("--sleep-ms")
        .arg("450")
        .arg("--lock-file")
        .arg(&target_exe)
        .spawn()
        .expect("spawn simulated running v1 app");
    let child_pid = child.id();

    let started = Instant::now();
    let args = vec![
        HELPER_APPLY_FLAG.to_string(),
        "--wait-pid".to_string(),
        child_pid.to_string(),
        "--staged".to_string(),
        staged_payload.to_string_lossy().into_owned(),
        "--target".to_string(),
        target_dir.to_string_lossy().into_owned(),
        "--exe".to_string(),
        DEFAULT_EXE_NAME.to_string(),
        "--relaunch".to_string(),
        "--release-tag".to_string(),
        "v0.2.0".to_string(),
        "--published-at".to_string(),
        "2026-12-07T16:00:00Z".to_string(),
        "--config-path".to_string(),
        cfg_path.to_string_lossy().into_owned(),
        "--cleanup-root".to_string(),
        staging_root.to_string_lossy().into_owned(),
        "--allow-dev-dir".to_string(),
    ];

    let exit_code = handle_internal_args_and_cleanup(&args);
    let elapsed = started.elapsed();
    let _ = child.wait();

    assert_eq!(exit_code, Some(0), "swap helper CLI must exit 0");
    assert!(
        elapsed >= Duration::from_millis(350),
        "helper must wait for child PID to exit before swapping (elapsed={elapsed:?})"
    );
    assert_eq!(
        fs::read_to_string(target_dir.join("version.txt")).unwrap(),
        "0.2.0"
    );

    // Config must record applied tag + timestamp.
    let saved_cfg = UpdaterConfig::load_from(&cfg_path).unwrap();
    assert_eq!(saved_cfg.installed_release_tag.as_deref(), Some("v0.2.0"));
    assert_eq!(
        saved_cfg.installed_published_at.as_deref(),
        Some("2026-12-07T16:00:00Z")
    );

    // Relaunched v2 exe must have received --void-updated-cleanup and --void-cleanup-dir!
    let relaunch_log =
        wait_for_file_text(&target_dir.join("invoked_args.log"), Duration::from_secs(5));
    let relaunch_args: Vec<&str> = relaunch_log.lines().collect();
    assert!(
        relaunch_args.contains(&HELPER_CLEANUP_FLAG),
        "relaunch missing cleanup flag: {relaunch_args:?}"
    );
    assert!(
        relaunch_args.contains(&HELPER_CLEANUP_DIR_FLAG),
        "relaunch missing cleanup dir flag: {relaunch_args:?}"
    );

    // Now test the cleanup handler itself removes helper exe + staging directory.
    let dummy_helper = dir.path().join("dummy_helper.exe");
    fs::write(&dummy_helper, b"temp helper").unwrap();
    assert!(staging_root.exists());

    let cleanup_res = handle_internal_args_and_cleanup(&[
        HELPER_CLEANUP_FLAG.to_string(),
        dummy_helper.to_string_lossy().into_owned(),
        HELPER_CLEANUP_DIR_FLAG.to_string(),
        staging_root.to_string_lossy().into_owned(),
    ]);
    assert_eq!(cleanup_res, None, "cleanup must continue normal startup");
    assert!(!dummy_helper.exists(), "helper exe was not deleted");
    assert!(!staging_root.exists(), "staging root was not deleted");
}

// ============================================================================
// 5. VERSION & PUBLISHED_AT DATE SEMANTICS
// ============================================================================

#[test]
fn version_date_draft_prerelease_downgrade_and_skip_matrix() {
    let zip_bytes = build_zip_bytes(&[(DEFAULT_EXE_NAME, &minimal_pe_bytes(b"V"))]);
    let zip_len = zip_bytes.len();

    // Helper: create mock server returning provided releases JSON.
    let make_coord = |releases_val: serde_json::Value,
                      cur_ver: &str,
                      build_ts: &str,
                      cfg_tweak: &dyn Fn(&mut UpdaterConfig)| {
        let releases_str = releases_val.to_string();
        let server = MockHttpServer::start(move |_, _| MockResponse::ok_json(releases_str.clone()));
        let mut cfg = base_config(&server.base_url());
        cfg_tweak(&mut cfg);
        let mut ov = fast_overrides();
        ov.current_version = Some(cur_ver.to_string());
        ov.build_timestamp = Some(build_ts.to_string());
        let coord = UpdateCoordinator::with_overrides(cfg, ov);
        (server, coord)
    };

    // 1. Draft v9.9.9 MUST always be ignored.
    let (_s1, c1) = make_coord(
        json!([{
            "tag_name": "v9.9.9",
            "draft": true,
            "prerelease": false,
            "published_at": "2026-12-09T00:00:00Z",
            "assets": [{ "name": "Void-Reverse-9.9.9-x64-portable.zip", "browser_download_url": "http://127.0.0.1/a.zip", "size": zip_len }]
        }]),
        "0.1.0",
        "2026-12-06T09:00:00Z",
        &|_| {},
    );
    assert!(matches!(
        c1.check_for_updates().unwrap(),
        UpdateCheckOutcome::RemoteIsEmpty { .. }
    ));

    // 2. Prerelease toggle: false skips prerelease, true accepts prerelease.
    let pre_json = json!([{
        "tag_name": "v0.2.0-alpha.1",
        "draft": false,
        "prerelease": true,
        "published_at": "2026-12-07T00:00:00Z",
        "assets": [{ "name": "Void-Reverse-0.2.0-alpha.1-x64-portable.zip", "browser_download_url": "http://127.0.0.1/a.zip", "size": zip_len }]
    }]);
    let (_s2a, c2a) = make_coord(pre_json.clone(), "0.1.0", "2026-12-06T09:00:00Z", &|c| {
        c.allow_prereleases = false;
    });
    assert!(matches!(
        c2a.check_for_updates().unwrap(),
        UpdateCheckOutcome::RemoteIsEmpty { .. }
    ));

    let (_s2b, c2b) = make_coord(pre_json, "0.1.0", "2026-12-06T09:00:00Z", &|c| {
        c.allow_prereleases = true;
    });
    match c2b.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(u) => {
            assert_eq!(u.info.version, "0.2.0-alpha.1");
            assert!(u.info.is_prerelease);
            assert_eq!(u.info.reason, UpdateReason::NewerVersion);
        }
        other => panic!("expected prerelease update, got {other:?}"),
    }

    // 3. SemVer ordering: 0.1.0-alpha -> 0.1.0 (stable beats alpha), 0.1.0-alpha.1 -> 0.1.0-alpha.2, alpha-0.0.1 -> 0.1.0-alpha.
    let (_s3a, c3a) = make_coord(
        json!([{
            "tag_name": "v0.1.0",
            "draft": false,
            "prerelease": false,
            "published_at": "2026-12-06T09:05:00Z",
            "assets": [{ "name": "Void-Reverse-0.1.0-x64-portable.zip", "browser_download_url": "http://127.0.0.1/a.zip", "size": zip_len }]
        }]),
        "0.1.0-alpha",
        "2026-12-06T09:00:00Z",
        &|_| {},
    );
    assert!(matches!(
        c3a.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpdateAvailable(u) if u.info.reason == UpdateReason::NewerVersion
    ));

    let (_s3b, c3b) = make_coord(
        json!([{
            "tag_name": "v0.1.0-alpha.2",
            "draft": false,
            "prerelease": true,
            "published_at": "2026-12-06T09:05:00Z",
            "assets": [{ "name": "Void-Reverse-0.1.0-alpha.2-x64-portable.zip", "browser_download_url": "http://127.0.0.1/a.zip", "size": zip_len }]
        }]),
        "0.1.0-alpha.1",
        "2026-12-06T09:00:00Z",
        &|_| {},
    );
    assert!(matches!(
        c3b.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpdateAvailable(u) if u.info.version == "0.1.0-alpha.2"
    ));

    let (_s3c, c3c) = make_coord(
        json!([{
            "tag_name": "v0.1.0-alpha",
            "draft": false,
            "prerelease": true,
            "published_at": "2026-12-06T09:50:43Z",
            "assets": [{ "name": "Void-Reverse-0.1.0-x64-portable.zip", "browser_download_url": "http://127.0.0.1/a.zip", "size": zip_len }]
        }]),
        "alpha-0.0.1",
        "2026-12-05T17:28:04Z",
        &|_| {},
    );
    assert!(matches!(
        c3c.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpdateAvailable(u) if u.info.version == "0.1.0-alpha"
    ));

    // 4. Date-based update: same version republished later -> NewerReleaseDate;
    //    once installed_release_tag + installed_published_at match -> UpToDate;
    //    if republished AGAIN with later date -> NewerReleaseDate again!
    let republished = json!([{
        "tag_name": "v0.1.0-alpha",
        "draft": false,
        "prerelease": true,
        "published_at": "2026-12-06T14:00:00Z",
        "assets": [{ "name": "Void-Reverse-0.1.0-x64-portable.zip", "browser_download_url": "http://127.0.0.1/a.zip", "size": zip_len }]
    }]);
    let (_s4a, c4a) = make_coord(
        republished.clone(),
        "0.1.0-alpha",
        "2026-12-06T09:00:00Z",
        &|_| {},
    );
    assert!(matches!(
        c4a.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpdateAvailable(u) if u.info.reason == UpdateReason::NewerReleaseDate
    ));

    let (_s4b, c4b) = make_coord(
        republished,
        "0.1.0-alpha",
        "2026-12-06T09:00:00Z",
        &|c| {
            c.installed_release_tag = Some("v0.1.0-alpha".into());
            c.installed_published_at = Some("2026-12-06T14:00:00Z".into());
        },
    );
    assert!(matches!(
        c4b.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpToDate { .. }
    ));

    let republished_again = json!([{
        "tag_name": "v0.1.0-alpha",
        "draft": false,
        "prerelease": true,
        "published_at": "2026-12-06T18:00:00Z",
        "assets": [{ "name": "Void-Reverse-0.1.0-x64-portable.zip", "browser_download_url": "http://127.0.0.1/a.zip", "size": zip_len }]
    }]);
    let (_s4c, c4c) = make_coord(
        republished_again,
        "0.1.0-alpha",
        "2026-12-06T09:00:00Z",
        &|c| {
            c.installed_release_tag = Some("v0.1.0-alpha".into());
            c.installed_published_at = Some("2026-12-06T14:00:00Z".into());
        },
    );
    assert!(matches!(
        c4c.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpdateAvailable(u) if u.info.reason == UpdateReason::NewerReleaseDate
    ));

    // 5. Rolling non-semver date release ("nightly") triggers by published_at.
    let (_s5, c5) = make_coord(
        json!([{
            "tag_name": "nightly",
            "draft": false,
            "prerelease": true,
            "published_at": "2026-12-08T01:00:00Z",
            "assets": [{ "name": "Void-Reverse-nightly-x64-portable.zip", "browser_download_url": "http://127.0.0.1/a.zip", "size": zip_len }]
        }]),
        "0.1.0",
        "2026-12-06T09:00:00Z",
        &|_| {},
    );
    assert!(matches!(
        c5.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpdateAvailable(u) if u.info.reason == UpdateReason::NewerReleaseDate && u.info.tag_name == "nightly"
    ));

    // 6. Downgrade blocked unless allow_downgrade = true.
    let old_rel = json!([{
        "tag_name": "v0.1.0",
        "draft": false,
        "prerelease": false,
        "published_at": "2026-12-09T00:00:00Z",
        "assets": [{ "name": "Void-Reverse-0.1.0-x64-portable.zip", "browser_download_url": "http://127.0.0.1/a.zip", "size": zip_len }]
    }]);
    let (_s6a, c6a) = make_coord(old_rel.clone(), "0.2.0", "2026-12-06T09:00:00Z", &|_| {});
    assert!(matches!(
        c6a.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpToDate { .. }
    ));

    let (_s6b, c6b) = make_coord(old_rel, "0.2.0", "2026-12-06T09:00:00Z", &|c| {
        c.allow_downgrade = true;
    });
    assert!(matches!(
        c6b.check_for_updates().unwrap(),
        UpdateCheckOutcome::UpdateAvailable(u) if u.info.reason == UpdateReason::DowngradeAllowed
    ));
}

// ============================================================================
// 6. HTTP / NETWORK RESILIENCE & AUTH HYGIENE
// ============================================================================

#[test]
fn http_rate_limit_403_and_429_parsed_accurately_for_both_backends() {
    // HTTP 403 with X-RateLimit-Remaining: 0 & X-RateLimit-Reset
    let srv403 = MockHttpServer::start(|_, _| {
        MockResponse::status(
            403,
            "Forbidden",
            vec![
                ("X-RateLimit-Remaining", "0"),
                ("X-RateLimit-Reset", "1796550000"),
            ],
            r#"{"message":"API rate limit exceeded"}"#,
        )
    });

    // PortableZip backend
    let coord_zip = UpdateCoordinator::with_overrides(base_config(&srv403.base_url()), fast_overrides());
    let err403 = coord_zip.check_for_updates().unwrap_err();
    assert!(
        matches!(
            err403,
            UpdaterError::RateLimited {
                reset_unix: Some(1_796_550_000),
                ..
            }
        ),
        "expected RateLimited(1796550000), got {err403:?}"
    );
    assert_eq!(err403.rate_limit_reset_unix(), Some(1_796_550_000));

    // Velopack backend must preserve rich RateLimited error (not collapse to generic string!)
    let dir = tempfile::tempdir().unwrap();
    let locator = create_synthetic_velopack_root(&dir.path().join("App"), "0.1.0", "win", false);
    let mut ov_vpk = fast_overrides();
    ov_vpk.locator = Some(locator);
    let coord_vpk = UpdateCoordinator::with_overrides(base_config(&srv403.base_url()), ov_vpk);
    let err403_vpk = coord_vpk.check_for_updates().unwrap_err();
    assert!(
        matches!(
            err403_vpk,
            UpdaterError::RateLimited {
                reset_unix: Some(1_796_550_000),
                ..
            }
        ),
        "Velopack path must preserve RateLimited reset_unix, got {err403_vpk:?}"
    );

    // HTTP 429 Too Many Requests
    let srv429 = MockHttpServer::start(|_, _| {
        MockResponse::status(
            429,
            "Too Many Requests",
            vec![("X-RateLimit-Reset", "1796551111"), ("Retry-After", "60")],
            "secondary rate limit",
        )
    });
    let coord_429 = UpdateCoordinator::with_overrides(base_config(&srv429.base_url()), fast_overrides());
    let err429 = coord_429.check_for_updates().unwrap_err();
    assert!(matches!(
        err429,
        UpdaterError::RateLimited {
            reset_unix: Some(1_796_551_111),
            ..
        }
    ));
}

#[test]
fn http_transient_502_503_retries_and_recovers() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = Arc::clone(&attempts);
    let server = MockHttpServer::start(move |_, _| {
        let n = attempts_bg.fetch_add(1, Ordering::SeqCst);
        match n {
            0 => MockResponse::status(502, "Bad Gateway", vec![], "upstream 502"),
            1 => MockResponse::status(503, "Service Unavailable", vec![], "upstream 503"),
            _ => MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.3.0",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-08T00:00:00Z",
                    "assets": [{
                        "name": "Void-Reverse-0.3.0-x64-portable.zip",
                        "browser_download_url": "http://127.0.0.1/z.zip",
                        "size": 123
                    }]
                }])
                .to_string(),
            ),
        }
    });

    let mut ov = fast_overrides();
    ov.current_version = Some("0.1.0".into());
    ov.max_retries = Some(2);
    ov.retry_backoff = Some(Duration::from_millis(10));
    let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);

    match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(u) => assert_eq!(u.info.version, "0.3.0"),
        other => panic!("expected recovery on 3rd attempt, got {other:?}"),
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
}

#[test]
fn http_permanent_500_404_malformed_json_and_connection_refused() {
    // Persistent 500
    let srv500 = MockHttpServer::start(|_, _| {
        MockResponse::status(500, "Internal Server Error", vec![], "boom")
    });
    let c500 = UpdateCoordinator::with_overrides(base_config(&srv500.base_url()), fast_overrides());
    let e500 = c500.check_for_updates().unwrap_err();
    assert!(matches!(e500, UpdaterError::Http { status: Some(500), .. }));
    assert!(e500.is_retryable());

    // 404 Not Found
    let srv404 = MockHttpServer::start(|_, _| {
        MockResponse::status(404, "Not Found", vec![], "repo not found")
    });
    let c404 = UpdateCoordinator::with_overrides(base_config(&srv404.base_url()), fast_overrides());
    let e404 = c404.check_for_updates().unwrap_err();
    assert!(matches!(e404, UpdaterError::Http { status: Some(404), .. }));
    assert!(!e404.is_retryable());

    // Malformed JSON
    let srv_bad_json = MockHttpServer::start(|_, _| MockResponse::ok_json("{broken json"));
    let c_bad =
        UpdateCoordinator::with_overrides(base_config(&srv_bad_json.base_url()), fast_overrides());
    let e_bad = c_bad.check_for_updates().unwrap_err();
    assert!(matches!(e_bad, UpdaterError::InvalidResponse(_)));
    assert!(!e_bad.is_retryable());

    // Connection refused (bind ephemeral port then close immediately)
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let c_refused = UpdateCoordinator::with_overrides(
        base_config(&format!("http://127.0.0.1:{dead_port}")),
        fast_overrides(),
    );
    let e_refused = c_refused.check_for_updates().unwrap_err();
    assert!(matches!(
        e_refused,
        UpdaterError::Http { status: None, .. }
    ));
    assert!(e_refused.is_retryable());
}

#[test]
fn http_stalled_socket_enforces_timeout() {
    let srv = MockHttpServer::start(|_, _| MockResponse::Stall {
        duration: Duration::from_secs(4),
    });
    let mut ov = fast_overrides();
    ov.metadata_timeout = Some(Duration::from_millis(250));
    ov.max_retries = Some(0);
    let coord = UpdateCoordinator::with_overrides(base_config(&srv.base_url()), ov);

    let start = Instant::now();
    let err = coord.check_for_updates().expect_err("stalled socket must time out");
    let elapsed = start.elapsed();

    assert!(
        matches!(err, UpdaterError::Timeout(_)),
        "expected Timeout, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "timeout took too long: {elapsed:?}"
    );
}

#[test]
fn http_redirect_never_leaks_github_auth_token_cross_origin() {
    let dir = tempfile::tempdir().unwrap();
    let zip_bytes = build_zip_bytes(&[(DEFAULT_EXE_NAME, &minimal_pe_bytes(b"AUTH-OK"))]);
    let hash = sha256_hex(&zip_bytes);

    // CDN server on separate ephemeral port (different origin!).
    let zip_for_cdn = zip_bytes.clone();
    let cdn_server = MockHttpServer::start(move |req, _| {
        if req.path == "/cdn/blob.zip" {
            MockResponse::ok_bytes(zip_for_cdn.clone())
        } else {
            MockResponse::status(404, "Not Found", vec![], "")
        }
    });
    let cdn_url = format!("{}/cdn/blob.zip", cdn_server.base_url());

    // API server returns asset.url pointing to itself, which 302-redirects to CDN.
    let api_base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let api_base_handler = Arc::clone(&api_base_holder);
    let zip_len = zip_bytes.len();
    let digest_str = format!("sha256:{hash}");
    let cdn_redirect_target = cdn_url.clone();

    let api_server = MockHttpServer::start(move |req, _| {
        let base = api_base_handler.lock().unwrap().clone();
        if req.path == "/repos/Auric-Team/Void-Reverse/releases/assets/99" {
            MockResponse::redirect(cdn_redirect_target.clone())
        } else if req.path.starts_with("/repos/") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.0",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-07T00:00:00Z",
                    "assets": [{
                        "name": "Void-Reverse-0.2.0-x64-portable.zip",
                        "url": format!("{base}/repos/Auric-Team/Void-Reverse/releases/assets/99"),
                        "browser_download_url": format!("{base}/browser/ignored.zip"),
                        "size": zip_len,
                        "digest": digest_str
                    }]
                }])
                .to_string(),
            )
        } else {
            MockResponse::status(404, "Not Found", vec![], "")
        }
    });
    *api_base_holder.lock().unwrap() = api_server.base_url();

    let mut cfg = base_config(&api_server.base_url());
    cfg.github_token = Some("ghp_test_secret_token_12345".into());

    let mut ov = fast_overrides();
    ov.current_version = Some("0.1.0".into());
    ov.staging_root = Some(dir.path().join("stage"));
    ov.exe_name = Some(DEFAULT_EXE_NAME.into());
    let coord = UpdateCoordinator::with_overrides(cfg, ov);

    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("got {other:?}"),
    };
    let staged = coord.download_and_stage(&checked, |_| {}).unwrap();
    assert!(staged.staged_path.join(DEFAULT_EXE_NAME).is_file());

    // API server MUST have received Bearer token on both /releases and asset redirect endpoint.
    let api_reqs = api_server.requests();
    assert_eq!(api_reqs.len(), 2, "expected 2 api requests: {api_reqs:?}");
    for r in &api_reqs {
        assert_eq!(
            r.header("authorization"),
            Some("Bearer ghp_test_secret_token_12345"),
            "API request missing Bearer token: {r:?}"
        );
    }

    // CDN server on separate origin MUST NOT receive Authorization header!
    let cdn_reqs = cdn_server.requests();
    assert_eq!(cdn_reqs.len(), 1, "expected 1 cdn request: {cdn_reqs:?}");
    assert_eq!(
        cdn_reqs[0].header("authorization"),
        None,
        "Authorization header leaked across redirect to CDN: {:?}",
        cdn_reqs[0]
    );
}

// ============================================================================
// 7. VELOPACK -> PORTABLE ZIP FALLBACK
// ============================================================================

#[test]
fn velopack_falls_back_to_portable_zip_when_release_has_no_velopack_feed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("VelopackApp");
    let locator = create_synthetic_velopack_root(&root, "0.1.0", "win", false);

    let zip_bytes = build_zip_bytes(&[(DEFAULT_EXE_NAME, &minimal_pe_bytes(b"ZIP-FALLBACK-V2"))]);
    let hash = sha256_hex(&zip_bytes);
    let sums = format!("{hash}  Void-Reverse-0.2.0-x64-portable.zip\n");

    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);
    let zc = zip_bytes.clone();
    let sc = sums.clone();

    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/") {
            // Release intentionally has NO `releases.win.json` — only portable zip + SHA256SUMS.txt.
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.0",
                    "name": "ZIP-only release",
                    "body": "No Velopack feed here",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-08T10:00:00Z",
                    "assets": [
                        { "name": "Void-Reverse-0.2.0-x64-portable.zip", "browser_download_url": format!("{base}/z.zip"), "size": zc.len() },
                        { "name": "SHA256SUMS.txt", "browser_download_url": format!("{base}/sums"), "size": sc.len() }
                    ]
                }])
                .to_string(),
            )
        } else if req.path == "/sums" {
            MockResponse::ok_text(sc.clone())
        } else {
            MockResponse::ok_bytes(zc.clone())
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let mut ov = fast_overrides();
    ov.locator = Some(locator);
    ov.staging_root = Some(dir.path().join("stage"));
    ov.exe_name = Some(DEFAULT_EXE_NAME.into());
    let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);

    // Installed layout detected as VelopackInstalled...
    assert_eq!(coord.detect_backend(), UpdateBackend::VelopackInstalled);

    // ...yet check_for_updates transparently falls back to PortableZip and stages the ZIP!
    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("expected PortableZip fallback UpdateAvailable, got {other:?}"),
    };
    assert_eq!(checked.info.backend, UpdateBackend::PortableZip);
    assert_eq!(checked.info.version, "0.2.0");
    assert!(checked.velopack_info().is_none());

    // Verify /releases was STILL only hit once (fallback reused cached release list!).
    assert_eq!(
        server.count_requests_matching(|r| r.path.starts_with("/repos/")),
        1
    );

    let staged = coord.download_and_stage(&checked, |_| {}).unwrap();
    assert_eq!(
        fs::read(staged.staged_path.join(DEFAULT_EXE_NAME)).unwrap(),
        minimal_pe_bytes(b"ZIP-FALLBACK-V2")
    );
}

// ============================================================================
// 8. CONFIG PERSISTENCE, THROTTLING, ENV KILL-SWITCH & DEV-MODE DEFAULT
// ============================================================================

#[test]
fn config_atomic_persistence_corrupt_json_throttling_and_env_guard() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("updater.json");

    let mut cfg = UpdaterConfig::default();
    cfg.auto_check_on_startup = true;
    cfg.auto_download = false;
    cfg.allow_prereleases = false;
    cfg.skipped_version = Some("v0.2.5".into());
    cfg.check_interval_secs = 3_600;
    cfg.last_checked_unix = 0;

    cfg.save_to(&cfg_path).unwrap();
    let loaded = UpdaterConfig::load_from(&cfg_path).unwrap();
    assert_eq!(loaded, cfg);
    assert!(loaded.is_version_skipped("0.2.5"));
    assert!(loaded.is_version_skipped("v0.2.5"));
    assert!(!loaded.is_version_skipped("0.2.6"));

    // No temp files left behind after atomic save.
    let tmp_leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(tmp_leftovers.is_empty());

    // Corrupt JSON produces typed UpdaterError::Config.
    let bad_path = dir.path().join("corrupt.json");
    fs::write(&bad_path, "{ not valid json").unwrap();
    assert!(matches!(
        UpdaterConfig::load_from(&bad_path).unwrap_err(),
        UpdaterError::Config(_)
    ));

    // Env guard with automatic restore on drop (single test owns this env var).
    struct EnvRestore(Option<String>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            unsafe {
                match &self.0 {
                    Some(v) => std::env::set_var("VOID_REVERSE_DISABLE_AUTO_UPDATE", v),
                    None => std::env::remove_var("VOID_REVERSE_DISABLE_AUTO_UPDATE"),
                }
            }
        }
    }
    let _restore = EnvRestore(std::env::var("VOID_REVERSE_DISABLE_AUTO_UPDATE").ok());

    unsafe {
        std::env::remove_var("VOID_REVERSE_DISABLE_AUTO_UPDATE");
    }
    assert!(!UpdaterConfig::is_auto_update_disabled_by_env());

    // Throttling semantics.
    let mut throttle_cfg = UpdaterConfig::default();
    throttle_cfg.auto_check_on_startup = true;
    throttle_cfg.check_interval_secs = 3_600;
    throttle_cfg.last_checked_unix = 0;
    assert!(throttle_cfg.should_auto_check(1_700_000_000));

    throttle_cfg.last_checked_unix = 1_700_000_000;
    assert!(!throttle_cfg.should_auto_check(1_700_001_000));
    assert!(throttle_cfg.should_auto_check(1_700_003_600));

    throttle_cfg.auto_check_on_startup = false;
    assert!(!throttle_cfg.should_auto_check(1_800_000_000));

    // Env kill-switch disables auto-check regardless of config.
    throttle_cfg.auto_check_on_startup = true;
    throttle_cfg.last_checked_unix = 0;
    unsafe {
        std::env::set_var("VOID_REVERSE_DISABLE_AUTO_UPDATE", "1");
    }
    assert!(UpdaterConfig::is_auto_update_disabled_by_env());
    assert!(!throttle_cfg.should_auto_check(1_800_000_000));

    // Default UpdateCoordinator::new in non-installed dev test runner degrades cleanly to PortableZip.
    let dev_coord = UpdateCoordinator::new(UpdaterConfig::default());
    assert_eq!(dev_coord.detect_backend(), UpdateBackend::PortableZip);
    assert!(dev_coord.pending_velopack_restart().is_none());
}

#[test]
fn portable_zip_spawn_detached_helper_passes_exact_flags() {
    let dir = tempfile::tempdir().unwrap();
    let staged = dir.path().join("staged");
    let target = dir.path().join("target_app");
    let cfg_path = dir.path().join("updater.json");
    let cleanup_root = dir.path().join("cleanup");
    fs::create_dir_all(&staged).unwrap();
    fs::create_dir_all(&target).unwrap();

    let log_path = std::env::temp_dir().join("invoked_args.log");
    let _ = fs::remove_file(&log_path);

    // Use mock_native_exe_path as helper source so detached process logs its exact argv beside itself.
    let helper_copy = spawn_detached_zip_swap_helper(
        mock_native_exe_path(),
        &SwapHelperArgs {
            wait_pid: 4242,
            staged_root: staged.clone(),
            target_dir: target.clone(),
            exe_name: DEFAULT_EXE_NAME.to_string(),
            relaunch: true,
            release_tag: Some("v0.2.5".to_string()),
            published_at: Some("2026-12-09T08:00:00Z".to_string()),
            config_path: Some(cfg_path.clone()),
            cleanup_root: Some(cleanup_root.clone()),
            allow_dev_dir: true,
        },
    )
    .expect("spawn_detached_zip_swap_helper");

    assert!(helper_copy.is_file(), "copied helper exe must exist in temp dir");
    let log_text = wait_for_file_text(&log_path, Duration::from_secs(5));
    let args: Vec<&str> = log_text.lines().collect();

    assert!(args.contains(&HELPER_APPLY_FLAG), "missing apply flag: {args:?}");
    assert!(args.contains(&"--wait-pid"), "missing --wait-pid: {args:?}");
    assert!(args.contains(&"4242"), "missing pid value: {args:?}");
    assert!(args.contains(&"--staged"), "missing --staged: {args:?}");
    assert!(args.contains(&"--target"), "missing --target: {args:?}");
    assert!(args.contains(&"--exe"), "missing --exe: {args:?}");
    assert!(args.contains(&DEFAULT_EXE_NAME), "missing exe name: {args:?}");
    assert!(args.contains(&"--relaunch"), "missing --relaunch: {args:?}");
    assert!(args.contains(&"--release-tag"), "missing --release-tag: {args:?}");
    assert!(args.contains(&"v0.2.5"), "missing release tag: {args:?}");
    assert!(args.contains(&"--published-at"), "missing --published-at: {args:?}");
    assert!(args.contains(&"--config-path"), "missing --config-path: {args:?}");
    assert!(args.contains(&"--cleanup-root"), "missing --cleanup-root: {args:?}");
    assert!(args.contains(&"--allow-dev-dir"), "missing --allow-dev-dir: {args:?}");

    // Best-effort cleanup of temp helper & log file.
    let _ = fs::remove_file(&log_path);
    for _ in 0..10 {
        if fs::remove_file(&helper_copy).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn portable_zip_rejects_corrupt_zip_bytes_and_cleans_staging() {
    let dir = tempfile::tempdir().unwrap();
    let staging = dir.path().join("staging");
    let garbage = b"definitely not a valid zip archive header!".to_vec();
    let hash = sha256_hex(&garbage);

    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_holder);
    let gc = garbage.clone();
    let digest = format!("sha256:{hash}");
    let server = MockHttpServer::start(move |req, _| {
        let base = base_for_handler.lock().unwrap().clone();
        if req.path.starts_with("/repos/") {
            MockResponse::ok_json(
                json!([{
                    "tag_name": "v0.2.0",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-08T00:00:00Z",
                    "assets": [{
                        "name": "Void-Reverse-0.2.0-x64-portable.zip",
                        "browser_download_url": format!("{base}/garbage.zip"),
                        "size": gc.len(),
                        "digest": digest
                    }]
                }])
                .to_string(),
            )
        } else {
            MockResponse::ok_bytes(gc.clone())
        }
    });
    *base_holder.lock().unwrap() = server.base_url();

    let mut ov = fast_overrides();
    ov.current_version = Some("0.1.0".into());
    ov.staging_root = Some(staging.clone());
    ov.exe_name = Some(DEFAULT_EXE_NAME.into());
    let coord = UpdateCoordinator::with_overrides(base_config(&server.base_url()), ov);

    let checked = match coord.check_for_updates().unwrap() {
        UpdateCheckOutcome::UpdateAvailable(c) => *c,
        other => panic!("got {other:?}"),
    };
    let err = coord
        .download_and_stage(&checked, |_| {})
        .expect_err("corrupt non-zip bytes must be rejected");
    assert!(
        matches!(err, UpdaterError::UnsafeArchive(_)),
        "expected UnsafeArchive, got {err:?}"
    );
    let remaining: Vec<_> = fs::read_dir(&staging)
        .map(|rd| rd.flatten().collect())
        .unwrap_or_default();
    assert!(remaining.is_empty(), "corrupt staging dir not cleaned: {remaining:?}");
}

#[test]
fn startup_hooks_are_safe_outside_velopack_install() {
    // Non-updater CLI args must return None (continue normal app startup).
    assert_eq!(
        handle_internal_args_and_cleanup(&["--no-auto-update".to_string(), "--modal".to_string(), "update".to_string()]),
        None
    );

    // Invalid helper invocation returns non-zero exit code without panicking.
    assert_eq!(
        handle_internal_args_and_cleanup(&[HELPER_APPLY_FLAG.to_string()]),
        Some(2)
    );

    // VelopackApp::build().run() with normal args outside a Velopack install returns cleanly.
    let mut app = velopack::VelopackApp::build()
        .set_args(vec!["--no-auto-update".to_string()])
        .set_auto_apply_on_startup(false);
    app.run();
}

