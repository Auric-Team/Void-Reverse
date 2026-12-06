use crate::updater::types::UpdaterError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_REPO_OWNER: &str = "Auric-Team";
pub const DEFAULT_REPO_NAME: &str = "Void-Reverse";
pub const DEFAULT_CHANNEL: &str = "win";
pub const DEFAULT_CHECK_INTERVAL_SECS: u64 = 3_600;
pub const DEFAULT_API_BASE_URL: &str = "https://api.github.com";

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_TIMESTAMP_UTC: &str = env!("VOID_REVERSE_BUILD_TIMESTAMP");

fn default_true() -> bool {
    true
}

fn default_allow_prereleases() -> bool {
    APP_VERSION.starts_with("0.") || APP_VERSION.contains('-')
}

fn default_channel() -> String {
    DEFAULT_CHANNEL.to_string()
}

fn default_repo_owner() -> String {
    DEFAULT_REPO_OWNER.to_string()
}

fn default_repo_name() -> String {
    DEFAULT_REPO_NAME.to_string()
}

fn default_check_interval_secs() -> u64 {
    DEFAULT_CHECK_INTERVAL_SECS
}

/// Persistent updater preferences and last-installed release tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdaterConfig {
    #[serde(default = "default_true")]
    pub auto_check_on_startup: bool,
    #[serde(default = "default_true")]
    pub auto_download: bool,
    #[serde(default = "default_allow_prereleases")]
    pub allow_prereleases: bool,
    #[serde(default)]
    pub allow_downgrade: bool,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default = "default_repo_owner")]
    pub repo_owner: String,
    #[serde(default = "default_repo_name")]
    pub repo_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_version: Option<String>,
    #[serde(default)]
    pub last_checked_unix: u64,
    #[serde(default = "default_check_interval_secs")]
    pub check_interval_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_release_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_published_at: Option<String>,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            auto_check_on_startup: true,
            auto_download: true,
            allow_prereleases: default_allow_prereleases(),
            allow_downgrade: false,
            channel: default_channel(),
            repo_owner: default_repo_owner(),
            repo_name: default_repo_name(),
            api_base_url: None,
            github_token: None,
            skipped_version: None,
            last_checked_unix: 0,
            check_interval_secs: DEFAULT_CHECK_INTERVAL_SECS,
            installed_release_tag: None,
            installed_published_at: None,
        }
    }
}

impl UpdaterConfig {
    pub fn default_app_data_dir() -> PathBuf {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA")
            && !local_app.trim().is_empty()
        {
            return PathBuf::from(local_app).join("Void-Reverse");
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("Void-Reverse");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home).join(".void-reverse");
        }
        std::env::temp_dir().join("Void-Reverse")
    }

    pub fn default_config_path() -> PathBuf {
        Self::default_app_data_dir().join("updater.json")
    }

    pub fn default_staging_root() -> PathBuf {
        Self::default_app_data_dir().join("updates")
    }

    pub fn load_default() -> Self {
        let path = Self::default_config_path();
        Self::load_from(&path).unwrap_or_default()
    }

    pub fn load_from(path: &Path) -> Result<Self, UpdaterError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|e| {
            UpdaterError::Config(format!("failed to parse {}: {e}", path.display()))
        })
    }

    pub fn save_default(&self) -> Result<(), UpdaterError> {
        let path = Self::default_config_path();
        self.save_to(&path)
    }

    /// Persist config atomically using a temporary sibling file and rename.
    pub fn save_to(&self, path: &Path) -> Result<(), UpdaterError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let serialized = serde_json::to_string_pretty(self)
            .map_err(|e| UpdaterError::Config(format!("failed to serialize updater config: {e}")))?;

        let pid = std::process::id();
        let nonce = now_unix_nanos();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("updater.json");
        let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{nonce}.tmp"));

        fs::write(&tmp_path, serialized.as_bytes())?;
        if let Err(err) = fs::rename(&tmp_path, path) {
            // Best-effort cleanup of temp file if atomic rename failed.
            let _ = fs::remove_file(&tmp_path);
            return Err(UpdaterError::Io(err));
        }
        Ok(())
    }

    pub fn effective_api_base_url(&self) -> String {
        let raw = self
            .api_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var("VOID_REVERSE_UPDATE_API_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| DEFAULT_API_BASE_URL.to_string());
        raw.trim_end_matches('/').to_string()
    }

    pub fn effective_github_token(&self) -> Option<String> {
        self.github_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var("VOID_REVERSE_GITHUB_TOKEN")
                    .ok()
                    .or_else(|| std::env::var("GITHUB_TOKEN").ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    }

    pub fn is_auto_update_disabled_by_env() -> bool {
        std::env::var("VOID_REVERSE_DISABLE_AUTO_UPDATE")
            .ok()
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false)
    }

    pub fn should_auto_check(&self, now_unix: u64) -> bool {
        if !self.auto_check_on_startup || Self::is_auto_update_disabled_by_env() {
            return false;
        }
        if self.last_checked_unix == 0 {
            return true;
        }
        now_unix.saturating_sub(self.last_checked_unix) >= self.check_interval_secs
    }

    pub fn is_version_skipped(&self, version_or_tag: &str) -> bool {
        let Some(skipped) = self.skipped_version.as_deref() else {
            return false;
        };
        normalize_tag_key(skipped) == normalize_tag_key(version_or_tag)
    }

    pub fn record_checked_now(&mut self) -> u64 {
        let ts = now_unix_secs();
        self.last_checked_unix = ts;
        ts
    }
}

fn normalize_tag_key(s: &str) -> String {
    let trimmed = s.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_atomic_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("updater.json");
        let mut cfg = UpdaterConfig::default();
        cfg.allow_prereleases = false;
        cfg.skipped_version = Some("v0.2.0".to_string());
        cfg.installed_release_tag = Some("v0.1.0".to_string());
        cfg.installed_published_at = Some("2026-12-06T09:50:43Z".to_string());

        cfg.save_to(&path).unwrap();
        let loaded = UpdaterConfig::load_from(&path).unwrap();
        assert_eq!(loaded, cfg);
        assert!(loaded.is_version_skipped("0.2.0"));
        assert!(loaded.is_version_skipped("V0.2.0"));
        assert!(!loaded.is_version_skipped("0.2.1"));
    }

    #[test]
    fn partial_json_uses_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("updater.json");
        fs::write(&path, r#"{"auto_download": false}"#).unwrap();
        let loaded = UpdaterConfig::load_from(&path).unwrap();
        assert!(!loaded.auto_download);
        assert!(loaded.auto_check_on_startup);
        assert_eq!(loaded.repo_owner, DEFAULT_REPO_OWNER);
        assert_eq!(loaded.repo_name, DEFAULT_REPO_NAME);
        assert_eq!(loaded.channel, DEFAULT_CHANNEL);
    }
}
