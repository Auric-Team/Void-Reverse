use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::bundle::{
    APP_NAME, APP_VERSION, InstallRecord, PayloadManifest, extract_bundle, format_bytes,
};
use crate::win_ops::{self, InstallConfig};

#[derive(Debug, Clone)]
pub enum InstallEvent {
    Progress {
        percent: f32,
        headline: String,
    },
    Log {
        ok: bool,
        message: String,
    },
    Finished(InstallSummary),
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct InstallSummary {
    pub install_dir: PathBuf,
    pub files_installed: usize,
    pub total_bytes: u64,
    pub shortcuts: Vec<String>,
    pub integrations: Vec<String>,
}

/// Runs the complete installation sequence, streaming status updates to `emit`.
pub fn execute_install<F>(
    pkg_bytes: &[u8],
    cfg: &InstallConfig,
    mut emit: F,
) -> Result<InstallSummary>
where
    F: FnMut(InstallEvent),
{
    let dir = &cfg.install_dir;
    emit(InstallEvent::Progress {
        percent: 0.04,
        headline: format!("Preparing {}", dir.display()),
    });

    if let Err(reason) = win_ops::probe_dir_writable(dir) {
        anyhow::bail!("{reason}");
    }
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create directory {}", dir.display()))?;
    emit(InstallEvent::Log {
        ok: true,
        message: format!("Prepared target directory {}", dir.display()),
    });

    // Extract compressed payload with live SHA-256 verification (4% -> 76%)
    let mut last_file = String::new();
    let manifest: PayloadManifest = extract_bundle(pkg_bytes, dir, |rel, done, total| {
        let frac = (done as f64 / total.max(1) as f64) as f32;
        let pct = 0.06 + frac * 0.70;
        if rel != last_file {
            last_file = rel.to_string();
            emit(InstallEvent::Progress {
                percent: pct,
                headline: format!("Extracting {rel}..."),
            });
        } else {
            emit(InstallEvent::Progress {
                percent: pct,
                headline: format!(
                    "Extracting {rel} ({} / {})",
                    format_bytes(done),
                    format_bytes(total)
                ),
            });
        }
    })?;

    for f in &manifest.files {
        emit(InstallEvent::Log {
            ok: true,
            message: format!(
                "Verified {} ({}, sha256 {}...)",
                f.rel_path,
                format_bytes(f.uncompressed_size),
                &f.sha256[..12]
            ),
        });
    }

    // Write install_manifest.json so uninstall.exe knows exact files & integrations to clean up.
    let record = InstallRecord {
        version: APP_VERSION.to_string(),
        install_dir: dir.to_string_lossy().into_owned(),
        files: manifest.files.iter().map(|f| f.rel_path.clone()).collect(),
        create_desktop_shortcut: cfg.create_desktop_shortcut,
        create_start_menu: cfg.create_start_menu,
        associate_vrev: cfg.associate_vrev,
        add_context_menu: cfg.add_context_menu,
        add_to_path: cfg.add_to_path,
        register_uninstall: cfg.register_uninstall,
    };
    let rec_json = serde_json::to_string_pretty(&record)?;
    fs::write(dir.join("install_manifest.json"), rec_json)?;

    let exe_path = dir.join("void-reverse.exe");
    let uninst_path = dir.join("uninstall.exe");
    let ico_path = dir.join("app.ico");
    let mut shortcuts = Vec::new();
    let mut integrations = Vec::new();

    // Start Menu shortcuts (78%)
    if cfg.create_start_menu {
        emit(InstallEvent::Progress {
            percent: 0.78,
            headline: "Creating Start Menu shortcuts...".to_string(),
        });
        if let Some(sm_dir) = win_ops::start_menu_folder() {
            win_ops::create_shortcut(
                &sm_dir.join("Void-Reverse.lnk"),
                &exe_path,
                "",
                dir,
                &ico_path,
                "Void-Reverse — Binary Analysis & Decompiler Workstation",
            )?;
            win_ops::create_shortcut(
                &sm_dir.join("Uninstall Void-Reverse.lnk"),
                &uninst_path,
                "",
                dir,
                &ico_path,
                "Uninstall Void-Reverse",
            )?;
            shortcuts.push("Start Menu".to_string());
            emit(InstallEvent::Log {
                ok: true,
                message: format!("Created Start Menu shortcuts in {}", sm_dir.display()),
            });
        }
    }

    // Desktop shortcut (82%)
    if cfg.create_desktop_shortcut {
        emit(InstallEvent::Progress {
            percent: 0.82,
            headline: "Creating Desktop shortcut...".to_string(),
        });
        if let Some(desk) = win_ops::desktop_dir() {
            win_ops::create_shortcut(
                &desk.join("Void-Reverse.lnk"),
                &exe_path,
                "",
                dir,
                &ico_path,
                "Void-Reverse — Binary Analysis & Decompiler Workstation",
            )?;
            shortcuts.push("Desktop".to_string());
            emit(InstallEvent::Log {
                ok: true,
                message: format!("Created Desktop shortcut ({})", desk.join("Void-Reverse.lnk").display()),
            });
        }
    }

    // Apps & Features registration (86%)
    if cfg.register_uninstall {
        emit(InstallEvent::Progress {
            percent: 0.86,
            headline: "Registering in Windows Apps & Features...".to_string(),
        });
        win_ops::register_uninstall_entry(dir, manifest.total_uncompressed)?;
        integrations.push("Apps & Features".to_string());
        emit(InstallEvent::Log {
            ok: true,
            message: format!("Registered {APP_NAME} v{APP_VERSION} in Windows Uninstall registry"),
        });
    }

    // File associations (90%)
    if cfg.associate_vrev {
        emit(InstallEvent::Progress {
            percent: 0.90,
            headline: "Associating .vrev and .voidproj project files...".to_string(),
        });
        win_ops::register_file_associations(dir)?;
        integrations.push(".vrev/.voidproj".to_string());
        emit(InstallEvent::Log {
            ok: true,
            message: "Associated .vrev and .voidproj files with Void-Reverse".to_string(),
        });
    }

    // Explorer context menu (94%)
    if cfg.add_context_menu {
        emit(InstallEvent::Progress {
            percent: 0.94,
            headline: "Registering Explorer 'Open with Void-Reverse' menu...".to_string(),
        });
        win_ops::register_context_menu(dir)?;
        integrations.push("Context Menu".to_string());
        emit(InstallEvent::Log {
            ok: true,
            message: "Added Explorer context menu for .exe, .dll, .so, .sys, .elf, .dylib, .bin".to_string(),
        });
    }

    // User PATH (97%)
    if cfg.add_to_path {
        emit(InstallEvent::Progress {
            percent: 0.97,
            headline: "Updating User PATH environment variable...".to_string(),
        });
        let added = win_ops::add_to_user_path(dir)?;
        integrations.push("PATH".to_string());
        emit(InstallEvent::Log {
            ok: true,
            message: if added {
                format!("Added {} to User PATH", dir.display())
            } else {
                format!("User PATH already contains {}", dir.display())
            },
        });
    }

    // Broadcast shell/env change (99%)
    if cfg.register_uninstall || cfg.associate_vrev || cfg.add_context_menu || cfg.add_to_path {
        emit(InstallEvent::Progress {
            percent: 0.99,
            headline: "Refreshing Windows Shell and Environment...".to_string(),
        });
        win_ops::notify_shell_and_env();
    }

    let summary = InstallSummary {
        install_dir: dir.clone(),
        files_installed: manifest.files.len(),
        total_bytes: manifest.total_uncompressed,
        shortcuts,
        integrations,
    };

    emit(InstallEvent::Progress {
        percent: 1.0,
        headline: "Installation complete.".to_string(),
    });
    emit(InstallEvent::Log {
        ok: true,
        message: format!(
            "Void-Reverse v{APP_VERSION} installed cleanly ({} files, {})",
            summary.files_installed,
            format_bytes(summary.total_bytes)
        ),
    });

    Ok(summary)
}
