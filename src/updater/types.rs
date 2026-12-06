use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

/// Which update delivery backend is active for the current installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateBackend {
    /// Installed via Velopack `Setup.exe` (`Update.exe` + `current/sq.version`, non-portable).
    VelopackInstalled,
    /// Portable Velopack bundle (`.portable` marker + `Update.exe` + `current/sq.version`).
    VelopackPortable,
    /// Standalone executable or legacy portable ZIP (auto-extract + pure-Rust atomic swap).
    PortableZip,
}

impl UpdateBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::VelopackInstalled => "Velopack",
            Self::VelopackPortable => "Velopack (Portable)",
            Self::PortableZip => "Portable ZIP",
        }
    }

    pub fn is_velopack(self) -> bool {
        matches!(self, Self::VelopackInstalled | Self::VelopackPortable)
    }
}

/// Why a remote GitHub Release qualifies as an update over the running build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateReason {
    /// Remote SemVer is strictly newer than the running version.
    NewerVersion,
    /// Remote release was published more recently (date-based / refreshed build).
    NewerReleaseDate,
    /// Remote version is older but explicitly permitted by `allow_downgrade`.
    DowngradeAllowed,
}

/// Metadata describing an available release discovered from GitHub Releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub version: String,
    pub tag_name: String,
    pub name: String,
    pub published_at: String,
    pub release_notes: String,
    pub html_url: String,
    pub is_prerelease: bool,
    pub download_size: Option<u64>,
    pub backend: UpdateBackend,
    pub asset_name: String,
    pub download_url: String,
    pub sha256: Option<String>,
    pub reason: UpdateReason,
    pub is_delta: bool,
}

/// Fine-grained phase of an in-progress update operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateStage {
    Checking,
    Downloading,
    Verifying,
    Extracting,
    ReadyToRestart,
}

impl UpdateStage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Checking => "Checking for updates",
            Self::Downloading => "Downloading update",
            Self::Verifying => "Verifying SHA-256",
            Self::Extracting => "Extracting archive",
            Self::ReadyToRestart => "Ready to restart",
        }
    }
}

/// Incremental progress snapshot emitted during download/verify/extract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateProgress {
    pub stage: UpdateStage,
    pub percent: f32,
    pub bytes_downloaded: u64,
    pub total_bytes: Option<u64>,
    pub message: String,
}

impl UpdateProgress {
    pub fn new(
        stage: UpdateStage,
        percent: f32,
        bytes_downloaded: u64,
        total_bytes: Option<u64>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            percent: percent.clamp(0.0, 100.0),
            bytes_downloaded,
            total_bytes,
            message: message.into(),
        }
    }
}

/// High-level UI-facing state machine for auto-updates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UpdateStatus {
    Idle,
    Checking,
    UpToDate {
        checked_at: u64,
        current_version: String,
    },
    Available(ReleaseInfo),
    Downloading {
        info: ReleaseInfo,
        progress: UpdateProgress,
    },
    ReadyToApply {
        info: ReleaseInfo,
        staged_path: PathBuf,
    },
    Error {
        message: String,
        retryable: bool,
        rate_limit_reset_unix: Option<u64>,
    },
}

impl Default for UpdateStatus {
    fn default() -> Self {
        Self::Idle
    }
}

/// Errors produced by update discovery, download, verification, extraction, or swap.
#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("HTTP request failed{}: {message}", status.map(|s| format!(" (status {s})")).unwrap_or_default())]
    Http {
        status: Option<u16>,
        message: String,
    },

    #[error("GitHub API rate limit exceeded: {message}")]
    RateLimited {
        reset_unix: Option<u64>,
        message: String,
    },

    #[error("update request timed out: {0}")]
    Timeout(String),

    #[error("invalid remote update metadata: {0}")]
    InvalidResponse(String),

    #[error("checksum mismatch for {asset}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        asset: String,
        expected: String,
        actual: String,
    },

    #[error("size mismatch for {asset}: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch {
        asset: String,
        expected: u64,
        actual: u64,
    },

    #[error("unsafe update archive rejected: {0}")]
    UnsafeArchive(String),

    #[error("invalid extracted update payload: {0}")]
    InvalidPayload(String),

    #[error("refusing to overwrite development build directory: {}", .0.display())]
    DevBuildProtected(PathBuf),

    #[error("Velopack error: {0}")]
    Velopack(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("updater configuration error: {0}")]
    Config(String),

    #[error("failed to apply update: {0}")]
    ApplyFailed(String),
}

impl UpdaterError {
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Http { status, .. } => matches!(status, None | Some(408 | 429 | 500..=599)),
            Self::RateLimited { .. } | Self::Timeout(_) | Self::Io(_) => true,
            Self::Velopack(msg) => {
                let lower = msg.to_ascii_lowercase();
                lower.contains("timeout")
                    || lower.contains("connection")
                    || lower.contains("network")
                    || lower.contains("502")
                    || lower.contains("503")
                    || lower.contains("504")
            }
            Self::InvalidResponse(_)
            | Self::ChecksumMismatch { .. }
            | Self::SizeMismatch { .. }
            | Self::UnsafeArchive(_)
            | Self::InvalidPayload(_)
            | Self::DevBuildProtected(_)
            | Self::Config(_)
            | Self::ApplyFailed(_) => false,
        }
    }

    pub fn rate_limit_reset_unix(&self) -> Option<u64> {
        match self {
            Self::RateLimited { reset_unix, .. } => *reset_unix,
            _ => None,
        }
    }
}
