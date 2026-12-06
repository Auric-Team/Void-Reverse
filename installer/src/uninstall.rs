#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::path::PathBuf;

use void_reverse_installer::bundle::{InstallRecord, validate_rel_path};
use void_reverse_installer::crash_guard::{install_crash_handlers, show_message_box};
use void_reverse_installer::win_ops;

const MB_OK: u32 = 0x0000_0000;
const MB_YESNO: u32 = 0x0000_0004;
const MB_RETRYCANCEL: u32 = 0x0000_0005;
const MB_ICONERROR: u32 = 0x0000_0010;
const MB_ICONQUESTION: u32 = 0x0000_0020;
const MB_ICONWARNING: u32 = 0x0000_0030;
const MB_ICONINFORMATION: u32 = 0x0000_0040;
const IDRETRY: i32 = 4;
const IDYES: i32 = 6;

fn remove_file_if_exists(path: &PathBuf) {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let silent = args.iter().any(|a| {
        a.eq_ignore_ascii_case("--silent")
            || a.eq_ignore_ascii_case("/s")
            || a.eq_ignore_ascii_case("-s")
    });
    let purge_data = args
        .iter()
        .any(|a| a.eq_ignore_ascii_case("--purge-data") || a.eq_ignore_ascii_case("--purge"));

    if silent {
        win_ops::attach_parent_console();
    }
    install_crash_handlers(silent);

    let self_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            if !silent {
                show_message_box(
                    "Void-Reverse Uninstaller",
                    &format!("Cannot locate uninstaller binary: {e}"),
                    MB_OK | MB_ICONERROR,
                );
            } else {
                eprintln!("[ERROR] Cannot locate uninstaller binary: {e}");
            }
            std::process::exit(1);
        }
    };

    let exe_dir = self_exe
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(win_ops::default_install_dir);

    let manifest_path = exe_dir.join("install_manifest.json");
    let record: Option<InstallRecord> = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    let install_dir = record
        .as_ref()
        .map(|r| PathBuf::from(&r.install_dir))
        .filter(|p| p.exists())
        .unwrap_or_else(|| exe_dir.clone());

    if !silent {
        let data_note = if purge_data {
            "\n\nUser configuration and logs in %LOCALAPPDATA%\\Void-Reverse will also be deleted."
        } else {
            ""
        };
        let prompt = format!(
            "Remove Void-Reverse and its Windows integrations?\n\n\
             Location:\n{}\n\n\
             This removes application files, shortcuts, file associations, context menu entries, PATH entry, and Apps & Features registration.{data_note}",
            install_dir.display()
        );
        let choice = show_message_box(
            "Uninstall Void-Reverse",
            &prompt,
            MB_YESNO | MB_ICONQUESTION,
        );
        if choice != IDYES {
            return;
        }
    }

    // Pre-flight running-process check BEFORE removing manifest, shortcuts, or registry keys
    // so a locked binary never leaves an orphaned installation.
    while let Err(lock_msg) = win_ops::probe_binary_unlocked(&install_dir) {
        if silent {
            eprintln!("[ERROR] {lock_msg}");
            std::process::exit(1);
        }
        let choice = show_message_box(
            "Void-Reverse Is Running",
            &format!("{lock_msg}\n\nClose Void-Reverse and click Retry, or Cancel to abort uninstall."),
            MB_RETRYCANCEL | MB_ICONWARNING,
        );
        if choice != IDRETRY {
            return;
        }
    }

    let mut warnings: Vec<String> = Vec::new();

    // 1. Remove installed files (except running uninstall.exe which is self-deleted below).
    let files_to_remove: Vec<String> = record
        .as_ref()
        .map(|r| r.files.clone())
        .unwrap_or_else(|| {
            vec![
                "void-reverse.exe".to_string(),
                "app.ico".to_string(),
                "README.md".to_string(),
            ]
        });

    for rel in files_to_remove {
        if rel.eq_ignore_ascii_case("uninstall.exe") {
            continue;
        }
        let clean_rel = match validate_rel_path(&rel) {
            Ok(p) => p,
            Err(e) => {
                warnings.push(format!("Skipped unsafe manifest entry '{rel}': {e}"));
                continue;
            }
        };
        let p = install_dir.join(clean_rel);
        if p.exists()
            && let Err(e) = fs::remove_file(&p)
        {
            warnings.push(format!("Could not remove {}: {e}", p.display()));
        }
    }

    // Abort registry cleanup if core binary is still present and locked.
    if install_dir.join("void-reverse.exe").exists() {
        let msg = format!(
            "Uninstall aborted because {} could not be deleted. Close running instances and retry.",
            install_dir.join("void-reverse.exe").display()
        );
        if silent {
            eprintln!("[ERROR] {msg}");
            std::process::exit(1);
        } else {
            show_message_box("Uninstall Aborted", &msg, MB_OK | MB_ICONERROR);
            std::process::exit(1);
        }
    }

    if manifest_path.exists() {
        let _ = fs::remove_file(&manifest_path);
    }

    // 2. Remove Desktop & Start Menu shortcuts (persisted exact path + KnownFolder + legacy fallback).
    let remove_desktop = record.as_ref().map_or(true, |r| r.create_desktop_shortcut);
    if remove_desktop {
        if let Some(saved) = record
            .as_ref()
            .and_then(|r| r.desktop_shortcut_path.as_deref())
            .filter(|s| !s.trim().is_empty())
        {
            remove_file_if_exists(&PathBuf::from(saved));
        }
        let known_desk = win_ops::desktop_dir();
        if let Some(desk) = &known_desk {
            remove_file_if_exists(&desk.join("Void-Reverse.lnk"));
        }
        if let Some(legacy) = win_ops::legacy_desktop_dir() {
            let is_same = known_desk.as_ref().is_some_and(|k| {
                win_ops::normalize_dir_key(&k.to_string_lossy())
                    == win_ops::normalize_dir_key(&legacy.to_string_lossy())
            });
            if !is_same {
                remove_file_if_exists(&legacy.join("Void-Reverse.lnk"));
            }
        }
    }

    let remove_start = record.as_ref().map_or(true, |r| r.create_start_menu);
    if remove_start {
        if let Some(saved) = record
            .as_ref()
            .and_then(|r| r.start_menu_folder_path.as_deref())
            .filter(|s| !s.trim().is_empty())
        {
            let p = PathBuf::from(saved);
            if p.exists() {
                let _ = fs::remove_dir_all(&p);
            }
        }
        if let Some(sm) = win_ops::start_menu_folder()
            && sm.exists()
        {
            let _ = fs::remove_dir_all(&sm);
        }
    }

    // 3. Remove registry integrations recorded at install time (or full clean if manifest missing).
    if record.as_ref().map_or(true, |r| r.associate_vrev) {
        win_ops::unregister_file_associations();
    }
    if record.as_ref().map_or(true, |r| r.add_context_menu) {
        win_ops::unregister_context_menu();
    }
    if record.as_ref().map_or(true, |r| r.add_to_path) {
        let _ = win_ops::remove_from_user_path(&install_dir);
    }
    if record.as_ref().map_or(true, |r| r.register_uninstall) {
        win_ops::unregister_uninstall_entry();
    }

    // Optional user-data purge (`--purge-data`)
    if purge_data
        && let Some(data_dir) = win_ops::local_app_data_dir()
        && data_dir.exists()
        && let Err(e) = fs::remove_dir_all(&data_dir)
    {
        warnings.push(format!("Could not remove {}: {e}", data_dir.display()));
    }

    win_ops::notify_shell_and_env();

    // 4. Schedule self-delete of uninstall.exe + empty install directory.
    win_ops::schedule_self_delete(&self_exe, &install_dir);

    if silent {
        if warnings.is_empty() {
            println!("[OK] Void-Reverse uninstalled from {}", install_dir.display());
        } else {
            for w in &warnings {
                eprintln!("[WARN] {w}");
            }
        }
    } else if warnings.is_empty() {
        show_message_box(
            "Uninstall Complete",
            &format!("Void-Reverse was removed from:\n{}", install_dir.display()),
            MB_OK | MB_ICONINFORMATION,
        );
    } else {
        show_message_box(
            "Uninstall Completed with Warnings",
            &format!(
                "Void-Reverse was removed, but some items could not be deleted:\n\n{}",
                warnings.join("\n")
            ),
            MB_OK | MB_ICONWARNING,
        );
    }
}
