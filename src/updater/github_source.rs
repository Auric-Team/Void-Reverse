use crate::updater::config::APP_VERSION;
use crate::updater::types::UpdaterError;
use crate::updater::version::{parse_release_version, parse_rfc3339_unix};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use ureq::config::RedirectAuthHeaders;
use url::Url;
use velopack::bundle::Manifest;
use velopack::sources::UpdateSource;
use velopack::{VelopackAsset, VelopackAssetFeed};

pub const DEFAULT_METADATA_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
pub const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_millis(400);
pub const DEFAULT_MAX_RETRIES: u32 = 2;
const GITHUB_API_VERSION: &str = "2022-11-28";

/// Deserialized GitHub Releases API object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubRelease {
    #[serde(default)]
    pub tag_name: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub assets: Vec<GitHubReleaseAsset>,
}

impl GitHubRelease {
    pub fn effective_published_at(&self) -> &str {
        self.published_at
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.created_at.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("")
    }

    pub fn display_name(&self) -> &str {
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.tag_name.as_str())
    }

    pub fn find_asset_case_insensitive(&self, asset_name: &str) -> Option<&GitHubReleaseAsset> {
        self.assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(asset_name))
    }
}

/// Deserialized GitHub Release asset metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubReleaseAsset {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub browser_download_url: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
}

/// Configuration for `GitHubReleasesSource`.
#[derive(Debug, Clone)]
pub struct GitHubSourceOptions {
    pub api_base_url: String,
    pub repo_owner: String,
    pub repo_name: String,
    pub access_token: Option<String>,
    pub allow_prereleases: bool,
    pub metadata_timeout: Duration,
    pub download_timeout: Duration,
    pub max_retries: u32,
    pub retry_backoff: Duration,
    pub user_agent: String,
}

impl GitHubSourceOptions {
    pub fn new(
        api_base_url: impl Into<String>,
        repo_owner: impl Into<String>,
        repo_name: impl Into<String>,
        access_token: Option<String>,
        allow_prereleases: bool,
    ) -> Self {
        Self {
            api_base_url: api_base_url.into().trim_end_matches('/').to_string(),
            repo_owner: repo_owner.into(),
            repo_name: repo_name.into(),
            access_token: access_token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            allow_prereleases,
            metadata_timeout: DEFAULT_METADATA_TIMEOUT,
            download_timeout: DEFAULT_DOWNLOAD_TIMEOUT,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
            user_agent: format!("Void-Reverse/{APP_VERSION}"),
        }
    }
}

struct GitHubSourceInner {
    opts: GitHubSourceOptions,
    releases_cache: Mutex<Option<Vec<GitHubRelease>>>,
    sha256sums_cache: Mutex<HashMap<String, HashMap<String, String>>>,
    last_error: Mutex<Option<LastSourceError>>,
}

#[derive(Debug, Clone)]
struct LastSourceError {
    rate_limit_reset_unix: Option<u64>,
    is_rate_limit: bool,
    is_timeout: bool,
    status: Option<u16>,
    message: String,
}

/// Production-hardened GitHub Releases update source implementing Velopack's
/// `UpdateSource` trait with single-call caching, explicit timeouts, draft
/// filtering, rate-limit diagnostics, and portable ZIP + SHA-256 discovery.
#[derive(Clone)]
pub struct GitHubReleasesSource {
    inner: Arc<GitHubSourceInner>,
}

impl GitHubReleasesSource {
    pub fn new(opts: GitHubSourceOptions) -> Self {
        Self {
            inner: Arc::new(GitHubSourceInner {
                opts,
                releases_cache: Mutex::new(None),
                sha256sums_cache: Mutex::new(HashMap::new()),
                last_error: Mutex::new(None),
            }),
        }
    }

    pub fn options(&self) -> &GitHubSourceOptions {
        &self.inner.opts
    }

    pub fn releases_endpoint(&self) -> String {
        format!(
            "{}/repos/{}/{}/releases?per_page=25&page=1",
            self.inner.opts.api_base_url.trim_end_matches('/'),
            self.inner.opts.repo_owner,
            self.inner.opts.repo_name
        )
    }

    pub fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.inner.releases_cache.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.inner.sha256sums_cache.lock() {
            guard.clear();
        }
        self.clear_last_error();
    }

    pub fn cached_releases(&self) -> Option<Vec<GitHubRelease>> {
        self.inner
            .releases_cache
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    pub(crate) fn take_last_error(&self) -> Option<UpdaterError> {
        let recorded = self.inner.last_error.lock().ok()?.take()?;
        if recorded.is_rate_limit {
            Some(UpdaterError::RateLimited {
                reset_unix: recorded.rate_limit_reset_unix,
                message: recorded.message,
            })
        } else if recorded.is_timeout {
            Some(UpdaterError::Timeout(recorded.message))
        } else {
            Some(UpdaterError::Http {
                status: recorded.status,
                message: recorded.message,
            })
        }
    }

    fn clear_last_error(&self) {
        if let Ok(mut guard) = self.inner.last_error.lock() {
            *guard = None;
        }
    }

    fn record_error(&self, err: &UpdaterError) {
        if let Ok(mut guard) = self.inner.last_error.lock() {
            *guard = match err {
                UpdaterError::RateLimited {
                    reset_unix,
                    message,
                } => Some(LastSourceError {
                    rate_limit_reset_unix: *reset_unix,
                    is_rate_limit: true,
                    is_timeout: false,
                    status: Some(429),
                    message: message.clone(),
                }),
                UpdaterError::Timeout(msg) => Some(LastSourceError {
                    rate_limit_reset_unix: None,
                    is_rate_limit: false,
                    is_timeout: true,
                    status: None,
                    message: msg.clone(),
                }),
                UpdaterError::Http { status, message } => Some(LastSourceError {
                    rate_limit_reset_unix: None,
                    is_rate_limit: false,
                    is_timeout: false,
                    status: *status,
                    message: message.clone(),
                }),
                _ => None,
            };
        }
    }

    fn build_agent(&self, timeout: Duration) -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .redirect_auth_headers(RedirectAuthHeaders::Never)
            .build()
            .into()
    }

    fn should_send_auth(&self, url: &str) -> bool {
        if self.inner.opts.access_token.is_none() {
            return false;
        }
        let Ok(target) = Url::parse(url) else {
            return false;
        };
        let Ok(base) = Url::parse(&self.inner.opts.api_base_url) else {
            return false;
        };
        let same_origin = target.scheme().eq_ignore_ascii_case(base.scheme())
            && target.host_str() == base.host_str()
            && target.port() == base.port();
        let is_github = target.scheme().eq_ignore_ascii_case("https")
            && target.host_str().is_some_and(|h| {
                h.eq_ignore_ascii_case("api.github.com") || h.eq_ignore_ascii_case("github.com")
            });
        same_origin || is_github
    }

    fn get_string_with_retries(&self, url: &str, accept: &str) -> Result<String, UpdaterError> {
        let mut attempt = 0u32;
        loop {
            match self.get_string_once(url, accept) {
                Ok(body) => return Ok(body),
                Err(err) => {
                    let retryable_transient = matches!(
                        err,
                        UpdaterError::Http {
                            status: Some(500 | 502 | 503 | 504),
                            ..
                        }
                    );
                    if retryable_transient && attempt < self.inner.opts.max_retries {
                        attempt += 1;
                        let backoff = self.inner.opts.retry_backoff.saturating_mul(attempt);
                        std::thread::sleep(backoff);
                        continue;
                    }
                    self.record_error(&err);
                    return Err(err);
                }
            }
        }
    }

    fn get_string_once(&self, url: &str, accept: &str) -> Result<String, UpdaterError> {
        let agent = self.build_agent(self.inner.opts.metadata_timeout);
        let mut req = agent
            .get(url)
            .header("User-Agent", &self.inner.opts.user_agent)
            .header("Accept", accept)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION);

        if self.should_send_auth(url)
            && let Some(token) = &self.inner.opts.access_token
        {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }

        let response = req.call().map_err(map_ureq_error)?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();

        if status == 403 || status == 429 {
            let remaining = header_str(&headers, "x-ratelimit-remaining");
            let reset_unix = header_str(&headers, "x-ratelimit-reset")
                .and_then(|v| v.parse::<u64>().ok());
            let retry_after = header_str(&headers, "retry-after");
            let body_snippet = read_error_snippet(response);
            let looks_rate_limited = status == 429
                || remaining == Some("0")
                || retry_after.is_some()
                || body_snippet.to_ascii_lowercase().contains("rate limit");

            if looks_rate_limited {
                let reset_msg = reset_unix
                    .map(|ts| format!(" (resets at unix {ts})"))
                    .or_else(|| retry_after.map(|ra| format!(" (retry after {ra}s)")))
                    .unwrap_or_default();
                return Err(UpdaterError::RateLimited {
                    reset_unix,
                    message: format!("HTTP {status}{reset_msg}: {body_snippet}"),
                });
            }
            return Err(UpdaterError::Http {
                status: Some(status),
                message: body_snippet,
            });
        }

        if !(200..=299).contains(&status) {
            let snippet = read_error_snippet(response);
            return Err(UpdaterError::Http {
                status: Some(status),
                message: snippet,
            });
        }

        let mut body = response.into_body();
        body.read_to_string().map_err(map_ureq_error)
    }

    /// Fetch and filter GitHub Releases (cached in-memory so check + download
    /// execute only a single `/releases` API request).
    pub fn fetch_releases(&self) -> Result<Vec<GitHubRelease>, UpdaterError> {
        if let Ok(guard) = self.inner.releases_cache.lock()
            && let Some(cached) = guard.as_ref()
        {
            return Ok(cached.clone());
        }

        self.clear_last_error();
        let endpoint = self.releases_endpoint();
        let raw = self.get_string_with_retries(&endpoint, "application/vnd.github+json")?;
        let mut releases: Vec<GitHubRelease> = serde_json::from_str(&raw).map_err(|e| {
            UpdaterError::InvalidResponse(format!("failed to parse GitHub releases JSON: {e}"))
        })?;

        // Always filter drafts; honor allow_prereleases flag.
        releases.retain(|r| !r.draft && (self.inner.opts.allow_prereleases || !r.prerelease));

        // Sort newest-first by (SemVer, published_at).
        releases.sort_by(|a, b| {
            let sv_a = parse_release_version(&a.tag_name);
            let sv_b = parse_release_version(&b.tag_name);
            let ts_a = parse_rfc3339_unix(a.effective_published_at());
            let ts_b = parse_rfc3339_unix(b.effective_published_at());
            sv_b.cmp(&sv_a).then_with(|| ts_b.cmp(&ts_a))
        });

        if let Ok(mut guard) = self.inner.releases_cache.lock() {
            *guard = Some(releases.clone());
        }
        Ok(releases)
    }

    pub fn asset_download_url(&self, asset: &GitHubReleaseAsset) -> Result<String, UpdaterError> {
        if self.inner.opts.access_token.is_none()
            && let Some(url) = asset
                .browser_download_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        {
            return Ok(url.to_string());
        }
        if let Some(url) = asset.url.as_deref().filter(|s| !s.trim().is_empty()) {
            return Ok(url.to_string());
        }
        if let Some(url) = asset
            .browser_download_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            return Ok(url.to_string());
        }
        Err(UpdaterError::InvalidResponse(format!(
            "asset '{}' has no download URL",
            asset.name
        )))
    }

    /// Select the best Windows x64 `.zip` asset in a release, ignoring macOS/Linux/ARM64 zips.
    ///
    /// Ranks explicit x64 portable archives (`Void-Reverse-<ver>-x64-portable.zip`, score 5)
    /// strictly above generic Windows portable zips (`VoidReverse-win-Portable.zip`, score 4),
    /// with deterministic case-insensitive alphabetical tie-breaking independent of upload order.
    pub fn select_windows_zip_asset(release: &GitHubRelease) -> Option<&GitHubReleaseAsset> {
        let mut best: Option<(u8, String, &GitHubReleaseAsset)> = None;
        for asset in &release.assets {
            let lower = asset.name.to_ascii_lowercase();
            if !lower.ends_with(".zip") {
                continue;
            }
            if is_non_windows_x64_asset(&lower) {
                continue;
            }
            let has_portable = lower.contains("portable");
            let has_explicit_x64 = lower.contains("x64")
                || lower.contains("x86_64")
                || lower.contains("amd64");
            let has_win = lower.contains("win");
            let score = match (has_portable, has_explicit_x64, has_win) {
                (true, true, _) => 5,
                (true, false, true) => 4,
                (true, false, false) => 3,
                (false, true, _) => 2,
                (false, false, true) => 1,
                (false, false, false) => 0,
            };
            let is_better = match &best {
                None => true,
                Some((best_score, best_lower, _)) => {
                    score > *best_score || (score == *best_score && lower < *best_lower)
                }
            };
            if is_better {
                best = Some((score, lower, asset));
            }
        }
        best.map(|(_, _, asset)| asset)
    }

    /// Resolve expected SHA-256 hex digest for an asset via GitHub's `digest`
    /// field or a companion `SHA256SUMS.txt` release asset.
    pub fn resolve_asset_sha256(
        &self,
        release: &GitHubRelease,
        asset: &GitHubReleaseAsset,
    ) -> Result<Option<String>, UpdaterError> {
        if let Some(digest) = asset.digest.as_deref()
            && let Some(hex) = parse_sha256_digest_field(digest)
        {
            return Ok(Some(hex));
        }

        let sums_asset = release.assets.iter().find(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower == "sha256sums.txt" || lower == "sha256sums"
        });
        let Some(sums_asset) = sums_asset else {
            return Ok(None);
        };

        let map = {
            let cached = self
                .inner
                .sha256sums_cache
                .lock()
                .ok()
                .and_then(|g| g.get(&release.tag_name).cloned());
            if let Some(m) = cached {
                m
            } else {
                let url = self.asset_download_url(sums_asset)?;
                let body = self.get_string_with_retries(&url, "application/octet-stream")?;
                let parsed = parse_sha256sums_text(&body);
                if let Ok(mut guard) = self.inner.sha256sums_cache.lock() {
                    guard.insert(release.tag_name.clone(), parsed.clone());
                }
                parsed
            }
        };

        let key = asset.name.to_ascii_lowercase();
        Ok(map.get(&key).cloned())
    }

    /// Stream an asset URL to `dest` with bounded size, explicit timeout,
    /// `Content-Length` truncation guard, and progress callback.
    pub fn download_asset_to_file<F>(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        mut on_progress: F,
    ) -> Result<u64, UpdaterError>
    where
        F: FnMut(u64, Option<u64>),
    {
        let agent = self.build_agent(self.inner.opts.download_timeout);
        let mut req = agent
            .get(url)
            .header("User-Agent", &self.inner.opts.user_agent)
            .header("Accept", "application/octet-stream");

        if self.should_send_auth(url)
            && let Some(token) = &self.inner.opts.access_token
        {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }

        let response = req.call().map_err(map_ureq_error)?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();

        if status == 403 || status == 429 {
            let remaining = header_str(&headers, "x-ratelimit-remaining");
            let reset_unix = header_str(&headers, "x-ratelimit-reset")
                .and_then(|v| v.parse::<u64>().ok());
            let snippet = read_error_snippet(response);
            if status == 429
                || remaining == Some("0")
                || snippet.to_ascii_lowercase().contains("rate limit")
            {
                return Err(UpdaterError::RateLimited {
                    reset_unix,
                    message: format!("HTTP {status}: {snippet}"),
                });
            }
            return Err(UpdaterError::Http {
                status: Some(status),
                message: snippet,
            });
        }

        if !(200..=299).contains(&status) {
            let snippet = read_error_snippet(response);
            return Err(UpdaterError::Http {
                status: Some(status),
                message: snippet,
            });
        }

        let total_size = header_str(&headers, "content-length").and_then(|v| v.parse::<u64>().ok());
        if let Some(total) = total_size
            && total > max_bytes
        {
            return Err(UpdaterError::UnsafeArchive(format!(
                "remote asset size {total} bytes exceeds limit {max_bytes} bytes"
            )));
        }

        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = File::create(dest)?;
        let mut reader = response.into_body().into_reader();
        let mut buf = vec![0u8; 64 * 1024];
        let mut downloaded = 0u64;

        loop {
            let read_n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(file);
                    let _ = std::fs::remove_file(dest);
                    return Err(UpdaterError::Io(e));
                }
            };
            downloaded = downloaded.saturating_add(read_n as u64);
            if downloaded > max_bytes {
                drop(file);
                let _ = std::fs::remove_file(dest);
                return Err(UpdaterError::UnsafeArchive(format!(
                    "download exceeded maximum allowed size ({max_bytes} bytes)"
                )));
            }
            file.write_all(&buf[..read_n])?;
            on_progress(downloaded, total_size);
        }

        file.flush()?;
        drop(file);

        if let Some(expected) = total_size
            && downloaded != expected
        {
            let _ = std::fs::remove_file(dest);
            return Err(UpdaterError::SizeMismatch {
                asset: dest
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("asset")
                    .to_string(),
                expected,
                actual: downloaded,
            });
        }

        Ok(downloaded)
    }

    /// Find the GitHub release that owns a Velopack asset or matches a version string.
    pub fn find_release_for_velopack_asset(
        &self,
        asset: &VelopackAsset,
    ) -> Option<GitHubRelease> {
        let releases = self.cached_releases()?;
        if let Some(r) = releases
            .iter()
            .find(|r| r.find_asset_case_insensitive(&asset.FileName).is_some())
        {
            return Some(r.clone());
        }
        let target_sv = parse_release_version(&asset.Version);
        releases
            .into_iter()
            .find(|r| parse_release_version(&r.tag_name) == target_sv && target_sv.is_some())
    }
}

impl UpdateSource for GitHubReleasesSource {
    fn get_release_feed(
        &self,
        channel: &str,
        _app: &Manifest,
        _staged_user_id: &str,
    ) -> Result<VelopackAssetFeed, velopack::Error> {
        let releases = self
            .fetch_releases()
            .map_err(|e| velopack::Error::Other(e.to_string()))?;

        let feed_file_name = format!("releases.{channel}.json");
        let mut all_assets: Vec<VelopackAsset> = Vec::new();

        for release in &releases {
            let Some(feed_asset) = release.find_asset_case_insensitive(&feed_file_name) else {
                continue;
            };
            let Ok(url) = self.asset_download_url(feed_asset) else {
                continue;
            };
            match self.get_string_with_retries(&url, "application/octet-stream") {
                Ok(json) => match serde_json::from_str::<VelopackAssetFeed>(&json) {
                    Ok(feed) => all_assets.extend(feed.Assets),
                    Err(e) => {
                        log::warn!(
                            "Failed to parse Velopack feed '{}' from release '{}': {}",
                            feed_file_name,
                            release.tag_name,
                            e
                        );
                    }
                },
                Err(e) => {
                    log::warn!(
                        "Failed to download Velopack feed '{}' from release '{}': {}",
                        feed_file_name,
                        release.tag_name,
                        e
                    );
                }
            }
        }

        Ok(VelopackAssetFeed { Assets: all_assets })
    }

    fn download_release_entry(
        &self,
        asset: &VelopackAsset,
        local_file: &Path,
        progress_sender: Option<Sender<i16>>,
    ) -> Result<(), velopack::Error> {
        let releases = self
            .fetch_releases()
            .map_err(|e| velopack::Error::Other(e.to_string()))?;

        for release in &releases {
            if let Some(gh_asset) = release.find_asset_case_insensitive(&asset.FileName) {
                let url = self
                    .asset_download_url(gh_asset)
                    .map_err(|e| velopack::Error::Other(e.to_string()))?;

                let mut last_pct: i16 = -1;
                let max_bytes = asset
                    .Size
                    .saturating_mul(2)
                    .max(crate::updater::zip_updater::MAX_ZIP_DOWNLOAD_BYTES);

                self.download_asset_to_file(&url, local_file, max_bytes, |downloaded, total| {
                    if let Some(tx) = &progress_sender {
                        let denom = total.or((asset.Size > 0).then_some(asset.Size));
                        if let Some(total_bytes) = denom
                            && total_bytes > 0
                        {
                            let pct = ((downloaded as f64 / total_bytes as f64) * 100.0)
                                .round()
                                .clamp(0.0, 100.0) as i16;
                            if pct != last_pct {
                                last_pct = pct;
                                let _ = tx.send(pct);
                            }
                        }
                    }
                })
                .map_err(|e| velopack::Error::Other(e.to_string()))?;

                if let Some(tx) = &progress_sender
                    && last_pct < 100
                {
                    let _ = tx.send(100);
                }
                return Ok(());
            }
        }

        Err(velopack::Error::Other(format!(
            "Could not find Velopack asset '{}' in any GitHub release.",
            asset.FileName
        )))
    }
}

fn is_non_windows_x64_asset(lower: &str) -> bool {
    let other_os = lower.contains("macos")
        || lower.contains("darwin")
        || lower.contains("osx")
        || lower.contains("linux")
        || lower.contains("ubuntu")
        || lower.contains("appimage")
        || lower.contains("freebsd");
    let other_arch = lower.contains("arm64")
        || lower.contains("aarch64")
        || lower.contains("i686")
        || lower.contains("win32")
        || (lower.contains("x86") && !lower.contains("x86_64"));
    other_os || other_arch
}

pub fn parse_sha256_digest_field(digest: &str) -> Option<String> {
    let trimmed = digest.trim();
    let hex = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))?;
    if is_valid_sha256_hex(hex) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn parse_sha256sums_text(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash) = parts.next().map(str::trim) else {
            continue;
        };
        let Some(rest) = parts.next().map(str::trim) else {
            continue;
        };
        if !is_valid_sha256_hex(hash) || rest.is_empty() {
            continue;
        }
        let filename = rest.trim_start_matches('*').trim();
        let basename = filename
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(filename)
            .to_ascii_lowercase();
        if !basename.is_empty() {
            map.insert(basename, hash.to_ascii_lowercase());
        }
    }
    map
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn header_str<'a>(headers: &'a ureq::http::HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim)
}

fn read_error_snippet(response: ureq::http::Response<ureq::Body>) -> String {
    let mut body = response.into_body();
    let text = body.read_to_string().unwrap_or_default();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return "empty response body".to_string();
    }
    if trimmed.len() > 240 {
        format!("{}...", &trimmed[..240])
    } else {
        trimmed.to_string()
    }
}

fn map_ureq_error(err: ureq::Error) -> UpdaterError {
    match err {
        ureq::Error::Timeout(kind) => UpdaterError::Timeout(format!("{kind:?}")),
        other => UpdaterError::Http {
            status: None,
            message: other.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sha256sums_and_digest() {
        let hex = "a".repeat(64);
        let text = format!(
            "# checksums\n{hex}  Void-Reverse-0.2.0-x64-portable.zip\n{hex} *dist/VoidReverse-win-Portable.zip\n"
        );
        let map = parse_sha256sums_text(&text);
        assert_eq!(map.get("void-reverse-0.2.0-x64-portable.zip"), Some(&hex));
        assert_eq!(map.get("voidreverse-win-portable.zip"), Some(&hex));
        assert_eq!(parse_sha256_digest_field(&format!("sha256:{hex}")), Some(hex));
        assert_eq!(parse_sha256_digest_field("sha256:short"), None);
    }

    #[test]
    fn selects_best_windows_x64_zip_asset() {
        let release = GitHubRelease {
            tag_name: "v0.2.0".into(),
            name: None,
            body: None,
            html_url: None,
            draft: false,
            prerelease: false,
            published_at: None,
            created_at: None,
            assets: vec![
                GitHubReleaseAsset {
                    name: "void-reverse-linux-x86_64.zip".into(),
                    url: None,
                    browser_download_url: Some("https://example/linux.zip".into()),
                    size: 100,
                    digest: None,
                    content_type: None,
                },
                GitHubReleaseAsset {
                    name: "void-reverse-win-arm64.zip".into(),
                    url: None,
                    browser_download_url: Some("https://example/arm64.zip".into()),
                    size: 100,
                    digest: None,
                    content_type: None,
                },
                GitHubReleaseAsset {
                    name: "Void-Reverse-0.2.0-x64-portable.zip".into(),
                    url: None,
                    browser_download_url: Some("https://example/win-portable.zip".into()),
                    size: 100,
                    digest: None,
                    content_type: None,
                },
            ],
        };
        let picked = GitHubReleasesSource::select_windows_zip_asset(&release).unwrap();
        assert_eq!(picked.name, "Void-Reverse-0.2.0-x64-portable.zip");
    }

    #[test]
    fn select_windows_zip_ranks_explicit_x64_above_generic_win_deterministically() {
        let mk = |name: &str| GitHubReleaseAsset {
            name: name.into(),
            url: None,
            browser_download_url: Some(format!("https://example/{name}")),
            size: 100,
            digest: None,
            content_type: None,
        };
        let mk_rel = |assets: Vec<GitHubReleaseAsset>| GitHubRelease {
            tag_name: "v0.2.0".into(),
            name: None,
            body: None,
            html_url: None,
            draft: false,
            prerelease: false,
            published_at: None,
            created_at: None,
            assets,
        };

        let r1 = mk_rel(vec![
            mk("VoidReverse-win-Portable.zip"),
            mk("Void-Reverse-0.2.0-x64-portable.zip"),
        ]);
        let r2 = mk_rel(vec![
            mk("Void-Reverse-0.2.0-x64-portable.zip"),
            mk("VoidReverse-win-Portable.zip"),
        ]);
        assert_eq!(
            GitHubReleasesSource::select_windows_zip_asset(&r1).unwrap().name,
            "Void-Reverse-0.2.0-x64-portable.zip"
        );
        assert_eq!(
            GitHubReleasesSource::select_windows_zip_asset(&r2).unwrap().name,
            "Void-Reverse-0.2.0-x64-portable.zip"
        );

        // Falls back cleanly to Velopack generic win portable ZIP when it's the only asset.
        let r3 = mk_rel(vec![mk("VoidReverse-win-Portable.zip")]);
        assert_eq!(
            GitHubReleasesSource::select_windows_zip_asset(&r3).unwrap().name,
            "VoidReverse-win-Portable.zip"
        );

        // Deterministic alphabetical tie-break when two assets share the same score.
        let r4 = mk_rel(vec![
            mk("z-app-x64-portable.zip"),
            mk("a-app-x64-portable.zip"),
        ]);
        assert_eq!(
            GitHubReleasesSource::select_windows_zip_asset(&r4).unwrap().name,
            "a-app-x64-portable.zip"
        );
    }
}
