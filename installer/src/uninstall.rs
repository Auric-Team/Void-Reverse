#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::path::PathBuf;

use void_reverse_installer::bundle::InstallRecord;
use void_reverse_installer::crash_guard::{install_crash_handlers, show_message_box};
use void_reverse_installer::win_ops;

const MB_OK: u32 = 0x0000_0000;
const MB_YESNO: u32 = 0x0000_0004;
const MB_ICONERROR: u32 = 0x0000_0010;
const MB_ICONQUESTION: u32 = 0x0000_0020;
const MB_ICONINFORMATION: u32 = 0x0000_0040;
const IDYES: i32 = 6;

fn main() {
    let silent = std::env::args().any(|a| a.eq_ignore_ascii_case("--silent") || a == "/S");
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
        let prompt = format!(
            "Are you sure you want to completely remove Void-Reverse and its integrations?\n\n\
             Installation directory:\n{}\n\n\
             This will remove application binaries, shortcuts, file associations, Explorer context menu entries, PATH entry, and Apps & Features registration.",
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
        let p = install_dir.join(&rel);
        if p.exists()
            && let Err(e) = fs::remove_file(&p)
        {
            warnings.push(format!("Could not remove {}: {e}", p.display()));
        }
    }
    if manifest_path.exists() {
        let _ = fs::remove_file(&manifest_path);
    }

    // 2. Remove Desktop & Start Menu shortcuts.
    let remove_desktop = record.as_ref().map_or(true, |r| r.create_desktop_shortcut);
    if remove_desktop && let Some(desk) = win_ops::desktop_dir() {
        let lnk = desk.join("Void-Reverse.lnk");
        if lnk.exists() {
            let _ = fs::remove_file(&lnk);
        }
    }

    let remove_start = record.as_ref().map_or(true, |r| r.create_start_menu);
    if remove_start && let Some(sm) = win_ops::start_menu_folder() {
        if sm.exists() {
            let _ = fs::remove_dir_all(&sm);
        }
    }

    // 3. Remove registry integrations only if installed (or fallback full clean when manifest missing).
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
            &format!(
                "Void-Reverse has been successfully removed from:\n{}",
                install_dir.display()
            ),
            MB_OK | MB_ICONINFORMATION,
        );
    } else {
        show_message_box(
            "Uninstall Completed with Warnings",
            &format!(
                "Void-Reverse was uninstalled, but some files could not be removed (close running instances if needed):\n\n{}",
                warnings.join("\n")
            ),
            MB_OK | MB_ICONERROR,
        );
    }
}
