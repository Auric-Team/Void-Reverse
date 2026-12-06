use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use crate::bundle::{APP_NAME, APP_PUBLISHER, APP_URL, APP_VERSION, next_unique_suffix};

pub const CONTEXT_MENU_EXTS: &[&str] = &[".exe", ".dll", ".so", ".sys", ".elf", ".dylib", ".bin"];

/// Extra headroom required beyond raw payload size for manifest, temp staging, and shortcuts.
pub const DISK_HEADROOM_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ExistingInstall {
    pub install_dir: String,
    pub version: String,
}

#[derive(Debug, Clone)]
pub struct InstallConfig {
    pub install_dir: PathBuf,
    pub create_start_menu: bool,
    pub create_desktop_shortcut: bool,
    pub associate_vrev: bool,
    pub add_context_menu: bool,
    pub add_to_path: bool,
    pub register_uninstall: bool,
}

impl Default for InstallConfig {
    fn default() -> Self {
        Self {
            install_dir: default_install_dir(),
            create_start_menu: true,
            create_desktop_shortcut: true,
            associate_vrev: true,
            add_context_menu: true,
            add_to_path: true,
            register_uninstall: true,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

pub fn default_install_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local).join("Programs").join("Void-Reverse");
    }
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.trim().is_empty()
    {
        return PathBuf::from(profile).join("Void-Reverse");
    }
    PathBuf::from(r"C:\Void-Reverse")
}

pub fn local_app_data_dir() -> Option<PathBuf> {
    std::env::var("LOCALAPPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|p| PathBuf::from(p).join("Void-Reverse"))
}

/// Legacy `%USERPROFILE%\Desktop` fallback path (used by uninstaller to remove old pre-fix `.lnk` files).
pub fn legacy_desktop_dir() -> Option<PathBuf> {
    std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|p| PathBuf::from(p).join("Desktop"))
}

#[cfg(target_os = "windows")]
fn known_folder_path(folder_id: &Guid) -> Option<PathBuf> {
    #[link(name = "shell32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            dw_flags: u32,
            h_token: *mut c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }

    let mut raw: *mut u16 = std::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, std::ptr::null_mut(), &mut raw) };
    if hr < 0 || raw.is_null() {
        return None;
    }
    let result = unsafe {
        let mut len = 0usize;
        while *raw.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(raw, len);
        let s = String::from_utf16_lossy(slice);
        CoTaskMemFree(raw as *mut c_void);
        s
    };
    let trimmed = result.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

/// Resolves the active Windows Desktop folder (handles OneDrive / redirected desktops via
/// `SHGetKnownFolderPath(FOLDERID_Desktop)`).
pub fn desktop_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        // FOLDERID_Desktop = {B4BFCC3A-DB2C-424C-B029-7FE99A87C641}
        const FOLDERID_DESKTOP: Guid = Guid {
            data1: 0xB4BF_CC3A,
            data2: 0xDB2C,
            data3: 0x424C,
            data4: [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41],
        };
        if let Some(p) = known_folder_path(&FOLDERID_DESKTOP) {
            return Some(p);
        }
    }
    legacy_desktop_dir()
}

/// Resolves the user's Start Menu Programs subfolder for Void-Reverse via
/// `SHGetKnownFolderPath(FOLDERID_Programs)`.
pub fn start_menu_folder() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        // FOLDERID_Programs = {A77F5D77-2E2B-44C3-A6A2-ABA601054A51}
        const FOLDERID_PROGRAMS: Guid = Guid {
            data1: 0xA77F_5D77,
            data2: 0x2E2B,
            data3: 0x44C3,
            data4: [0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51],
        };
        if let Some(p) = known_folder_path(&FOLDERID_PROGRAMS) {
            return Some(p.join("Void-Reverse"));
        }
    }
    std::env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|p| {
            PathBuf::from(p)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Void-Reverse")
        })
}

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn normalize_dir_key(p: &str) -> String {
    p.trim()
        .trim_matches('"')
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

/// Checks if a target directory (or its nearest existing ancestor) is writable without elevation.
/// Uses a unique PID + nanosecond + atomic counter suffix so stale probe files cannot false-trigger.
pub fn probe_dir_writable(target: &Path) -> Result<(), String> {
    let s = target.to_string_lossy();
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("Install directory cannot be empty.".to_string());
    }
    let mut probe = target.to_path_buf();
    while !probe.exists() {
        if let Some(parent) = probe.parent() {
            if parent == probe || parent.as_os_str().is_empty() {
                return Err(format!("Drive or root path does not exist: {}", probe.display()));
            }
            probe = parent.to_path_buf();
        } else {
            return Err("Invalid installation path.".to_string());
        }
    }
    if !probe.is_dir() {
        return Err(format!("Path is a file, not a directory: {}", probe.display()));
    }
    let test_file = probe.join(format!(".vrev_write_probe_{}", next_unique_suffix()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&test_file)
    {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&test_file);
            Ok(())
        }
        Err(e) => Err(format!(
            "No write permission in {} — choose a user folder or run Setup as Administrator ({}).",
            probe.display(),
            e.kind()
        )),
    }
}

/// Checks whether `void-reverse.exe` inside `install_dir` is unlocked and safe to replace/remove.
#[cfg(target_os = "windows")]
pub fn probe_binary_unlocked(install_dir: &Path) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;

    let exe = install_dir.join("void-reverse.exe");
    if !exe.exists() {
        return Ok(());
    }
    match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&exe)
    {
        Ok(f) => {
            drop(f);
            Ok(())
        }
        Err(e) => {
            let code = e.raw_os_error().unwrap_or(0);
            if code == 32 || code == 33 {
                // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
                Err(format!(
                    "Void-Reverse is currently running ({}). Close it and try again.",
                    exe.display()
                ))
            } else if code == 5 {
                // ERROR_ACCESS_DENIED (may also occur when mapped image is running or read-only/UAC)
                Err(format!(
                    "Cannot modify {} (access denied — close any running instance or run as Administrator).",
                    exe.display()
                ))
            } else {
                Err(format!("Cannot access {}: {e}", exe.display()))
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn probe_binary_unlocked(_install_dir: &Path) -> Result<(), String> {
    Ok(())
}

/// Formats a Unix timestamp (UTC) as `YYYYMMDD` for the Windows Uninstall `InstallDate` value.
pub fn format_yyyymmdd_from_unix(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!("{year:04}{month:02}{day:02}")
}

#[cfg(target_os = "windows")]
pub fn attach_parent_console() {
    #[link(name = "kernel32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(target_os = "windows"))]
pub fn attach_parent_console() {}

#[cfg(target_os = "windows")]
pub fn available_disk_space(target: &Path) -> Option<(u64, u64)> {
    #[link(name = "kernel32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }

    let mut probe = target.to_path_buf();
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent == probe || parent.as_os_str().is_empty() {
            break;
        }
        probe = parent.to_path_buf();
    }
    let wide = to_wide(&probe.to_string_lossy());
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut total_free) };
    if ok != 0 { Some((avail, total)) } else { None }
}

#[cfg(not(target_os = "windows"))]
pub fn available_disk_space(_target: &Path) -> Option<(u64, u64)> {
    None
}

/// Applies the embedded resource icon (ID 1) onto all top-level windows owned by this process.
#[cfg(target_os = "windows")]
pub fn apply_window_icon_from_resource() {
    #[link(name = "kernel32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
        fn GetCurrentProcessId() -> u32;
    }
    #[link(name = "user32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn LoadImageW(
            h_inst: *mut c_void,
            name: *const u16,
            u_type: u32,
            cx: i32,
            cy: i32,
            fu_load: u32,
        ) -> *mut c_void;
        fn EnumWindows(
            lp_enum_func: unsafe extern "system" fn(*mut c_void, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
        fn SendMessageW(hwnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> isize;
    }

    struct Ctx {
        pid: u32,
        icon_big: *mut c_void,
        icon_small: *mut c_void,
    }

    unsafe extern "system" fn enum_cb(hwnd: *mut c_void, lparam: isize) -> i32 {
        const WM_SETICON: u32 = 0x0080;
        const ICON_SMALL: usize = 0;
        const ICON_BIG: usize = 1;
        let ctx = unsafe { &*(lparam as *const Ctx) };
        let mut wpid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut wpid);
            if wpid == ctx.pid {
                if !ctx.icon_big.is_null() {
                    SendMessageW(hwnd, WM_SETICON, ICON_BIG, ctx.icon_big as isize);
                }
                if !ctx.icon_small.is_null() {
                    SendMessageW(hwnd, WM_SETICON, ICON_SMALL, ctx.icon_small as isize);
                }
            }
        }
        1
    }

    const IMAGE_ICON: u32 = 1;
    const LR_DEFAULTSIZE: u32 = 0x0000_0040;
    const LR_SHARED: u32 = 0x0000_8000;

    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        if hinst.is_null() {
            return;
        }
        let icon_big = LoadImageW(
            hinst,
            1usize as *const u16,
            IMAGE_ICON,
            48,
            48,
            LR_DEFAULTSIZE | LR_SHARED,
        );
        let icon_small = LoadImageW(
            hinst,
            1usize as *const u16,
            IMAGE_ICON,
            16,
            16,
            LR_SHARED,
        );
        if icon_big.is_null() && icon_small.is_null() {
            return;
        }
        let ctx = Ctx {
            pid: GetCurrentProcessId(),
            icon_big,
            icon_small,
        };
        let _ = EnumWindows(enum_cb, (&ctx as *const Ctx) as isize);
    }
}

#[cfg(not(target_os = "windows"))]
pub fn apply_window_icon_from_resource() {}

// ============================================================================
// Windows Registry helpers (100% raw-dylib advapi32)
// ============================================================================

#[cfg(target_os = "windows")]
mod reg {
    use super::*;

    pub const HKEY_CURRENT_USER: *mut c_void = 0x8000_0001usize as *mut c_void;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_WRITE: u32 = 0x0002_0006;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;

    #[link(name = "advapi32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn RegCreateKeyExW(
            h_key: *mut c_void,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const c_void,
            phk_result: *mut *mut c_void,
            lpdw_disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            h_key: *mut c_void,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut *mut c_void,
        ) -> i32;
        fn RegSetValueExW(
            h_key: *mut c_void,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: *mut c_void,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegDeleteTreeW(h_key: *mut c_void, lp_sub_key: *const u16) -> i32;
        fn RegCloseKey(h_key: *mut c_void) -> i32;
    }

    pub fn set_sz(subkey: &str, name: Option<&str>, value: &str, expand: bool) -> Result<()> {
        let w_sub = to_wide(subkey);
        let mut hkey: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                w_sub.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            bail!("RegCreateKeyExW({subkey}) failed with Win32 code {rc}");
        }
        let w_name = name.map(to_wide);
        let name_ptr = w_name.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        let w_val = to_wide(value);
        let ty = if expand { REG_EXPAND_SZ } else { REG_SZ };
        let rc2 = unsafe {
            RegSetValueExW(
                hkey,
                name_ptr,
                0,
                ty,
                w_val.as_ptr() as *const u8,
                (w_val.len() * 2) as u32,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if rc2 != 0 {
            bail!(
                "RegSetValueExW({subkey}\\{:?}) failed with Win32 code {rc2}",
                name
            );
        }
        Ok(())
    }

    pub fn set_dword(subkey: &str, name: &str, value: u32) -> Result<()> {
        let w_sub = to_wide(subkey);
        let mut hkey: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                w_sub.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            bail!("RegCreateKeyExW({subkey}) failed with Win32 code {rc}");
        }
        let w_name = to_wide(name);
        let bytes = value.to_le_bytes();
        let rc2 = unsafe {
            RegSetValueExW(hkey, w_name.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4)
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if rc2 != 0 {
            bail!("RegSetValueExW({subkey}\\{name}) failed with Win32 code {rc2}");
        }
        Ok(())
    }

    pub fn query_sz(subkey: &str, name: Option<&str>) -> Option<String> {
        let w_sub = to_wide(subkey);
        let mut hkey: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(HKEY_CURRENT_USER, w_sub.as_ptr(), 0, KEY_READ, &mut hkey)
        };
        if rc != 0 {
            return None;
        }
        let w_name = name.map(to_wide);
        let name_ptr = w_name.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        let mut ty = 0u32;
        let mut cb = 0u32;
        let rc1 = unsafe {
            RegQueryValueExW(
                hkey,
                name_ptr,
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut(),
                &mut cb,
            )
        };
        if rc1 != 0 || cb < 2 || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
            unsafe {
                RegCloseKey(hkey);
            }
            return None;
        }
        let mut buf = vec![0u16; (cb as usize).div_ceil(2)];
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                name_ptr,
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut cb,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if rc2 != 0 {
            return None;
        }
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Some(String::from_utf16_lossy(&buf))
    }

    pub fn delete_tree(subkey: &str) {
        let w_sub = to_wide(subkey);
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w_sub.as_ptr());
        }
    }
}

const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Void-Reverse";

/// Returns the previously registered Void-Reverse installation only when
/// `<InstallLocation>\void-reverse.exe` actually exists on disk.
#[cfg(target_os = "windows")]
pub fn detect_existing_install() -> Option<ExistingInstall> {
    let dir = reg::query_sz(UNINSTALL_KEY, Some("InstallLocation"))?;
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe_path = Path::new(trimmed).join("void-reverse.exe");
    if !exe_path.is_file() {
        return None;
    }
    let ver = reg::query_sz(UNINSTALL_KEY, Some("DisplayVersion"))
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    Some(ExistingInstall {
        install_dir: trimmed.to_string(),
        version: ver,
    })
}

#[cfg(not(target_os = "windows"))]
pub fn detect_existing_install() -> Option<ExistingInstall> {
    None
}

#[cfg(target_os = "windows")]
pub fn register_uninstall_entry(install_dir: &Path, total_bytes: u64) -> Result<()> {
    let dir_s = install_dir.to_string_lossy();
    let exe = install_dir.join("void-reverse.exe");
    let uninst = install_dir.join("uninstall.exe");
    let exe_s = exe.to_string_lossy();
    let uninst_s = uninst.to_string_lossy();
    let kb = (total_bytes / 1024).max(1) as u32;
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let install_date = format_yyyymmdd_from_unix(unix_secs);

    reg::set_sz(UNINSTALL_KEY, Some("DisplayName"), APP_NAME, false)?;
    reg::set_sz(UNINSTALL_KEY, Some("DisplayVersion"), APP_VERSION, false)?;
    reg::set_sz(UNINSTALL_KEY, Some("Publisher"), APP_PUBLISHER, false)?;
    reg::set_sz(UNINSTALL_KEY, Some("URLInfoAbout"), APP_URL, false)?;
    reg::set_sz(UNINSTALL_KEY, Some("InstallDate"), &install_date, false)?;
    reg::set_sz(UNINSTALL_KEY, Some("InstallLocation"), &dir_s, false)?;
    reg::set_sz(UNINSTALL_KEY, Some("DisplayIcon"), &format!("{exe_s},0"), false)?;
    reg::set_sz(
        UNINSTALL_KEY,
        Some("UninstallString"),
        &format!("\"{uninst_s}\""),
        false,
    )?;
    reg::set_sz(
        UNINSTALL_KEY,
        Some("QuietUninstallString"),
        &format!("\"{uninst_s}\" --silent"),
        false,
    )?;
    reg::set_dword(UNINSTALL_KEY, "EstimatedSize", kb)?;
    reg::set_dword(UNINSTALL_KEY, "NoModify", 1)?;
    reg::set_dword(UNINSTALL_KEY, "NoRepair", 1)?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn register_uninstall_entry(_install_dir: &Path, _total_bytes: u64) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn unregister_uninstall_entry() {
    reg::delete_tree(UNINSTALL_KEY);
}

#[cfg(not(target_os = "windows"))]
pub fn unregister_uninstall_entry() {}

#[cfg(target_os = "windows")]
pub fn register_file_associations(install_dir: &Path) -> Result<()> {
    let exe_s = install_dir.join("void-reverse.exe").to_string_lossy().into_owned();
    let ico_s = install_dir.join("app.ico").to_string_lossy().into_owned();

    reg::set_sz(r"Software\Classes\.vrev", None, "VoidReverse.Project", false)?;
    reg::set_sz(r"Software\Classes\.voidproj", None, "VoidReverse.Project", false)?;
    reg::set_sz(
        r"Software\Classes\VoidReverse.Project",
        None,
        "Void-Reverse Analysis Project",
        false,
    )?;
    reg::set_sz(
        r"Software\Classes\VoidReverse.Project\DefaultIcon",
        None,
        &format!("{ico_s},0"),
        false,
    )?;
    reg::set_sz(
        r"Software\Classes\VoidReverse.Project\shell\open\command",
        None,
        &format!("\"{exe_s}\" \"%1\""),
        false,
    )?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn register_file_associations(_install_dir: &Path) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn unregister_file_associations() {
    reg::delete_tree(r"Software\Classes\.vrev");
    reg::delete_tree(r"Software\Classes\.voidproj");
    reg::delete_tree(r"Software\Classes\VoidReverse.Project");
}

#[cfg(not(target_os = "windows"))]
pub fn unregister_file_associations() {}

#[cfg(target_os = "windows")]
pub fn register_context_menu(install_dir: &Path) -> Result<()> {
    let exe_s = install_dir.join("void-reverse.exe").to_string_lossy().into_owned();
    for ext in CONTEXT_MENU_EXTS {
        let base = format!(r"Software\Classes\SystemFileAssociations\{ext}\shell\VoidReverse");
        reg::set_sz(&base, None, "Open with Void-Reverse", false)?;
        reg::set_sz(&base, Some("Icon"), &format!("{exe_s},0"), false)?;
        reg::set_sz(
            &format!(r"{base}\command"),
            None,
            &format!("\"{exe_s}\" \"%1\""),
            false,
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn register_context_menu(_install_dir: &Path) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn unregister_context_menu() {
    for ext in CONTEXT_MENU_EXTS {
        let base = format!(r"Software\Classes\SystemFileAssociations\{ext}\shell\VoidReverse");
        reg::delete_tree(&base);
    }
}

#[cfg(not(target_os = "windows"))]
pub fn unregister_context_menu() {}

#[cfg(target_os = "windows")]
pub fn add_to_user_path(install_dir: &Path) -> Result<bool> {
    let dir_s = install_dir.to_string_lossy().into_owned();
    let needle = normalize_dir_key(&dir_s);
    let current = reg::query_sz("Environment", Some("Path")).unwrap_or_default();
    let mut parts: Vec<String> = current
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if parts.iter().any(|p| normalize_dir_key(p) == needle) {
        return Ok(false);
    }
    parts.push(dir_s);
    let joined = parts.join(";");
    reg::set_sz("Environment", Some("Path"), &joined, true)?;
    Ok(true)
}

#[cfg(not(target_os = "windows"))]
pub fn add_to_user_path(_install_dir: &Path) -> Result<bool> {
    Ok(false)
}

#[cfg(target_os = "windows")]
pub fn remove_from_user_path(install_dir: &Path) -> Result<bool> {
    let needle = normalize_dir_key(&install_dir.to_string_lossy());
    let Some(current) = reg::query_sz("Environment", Some("Path")) else {
        return Ok(false);
    };
    let orig: Vec<String> = current
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let filtered: Vec<String> = orig
        .iter()
        .filter(|p| normalize_dir_key(p) != needle)
        .cloned()
        .collect();
    if filtered.len() == orig.len() {
        return Ok(false);
    }
    reg::set_sz("Environment", Some("Path"), &filtered.join(";"), true)?;
    Ok(true)
}

#[cfg(not(target_os = "windows"))]
pub fn remove_from_user_path(_install_dir: &Path) -> Result<bool> {
    Ok(false)
}

#[cfg(target_os = "windows")]
pub fn notify_shell_and_env() {
    #[link(name = "user32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn SendMessageTimeoutW(
            hwnd: *mut c_void,
            msg: u32,
            w_param: usize,
            l_param: isize,
            fu_flags: u32,
            u_timeout: u32,
            lpdw_result: *mut usize,
        ) -> isize;
    }
    #[link(name = "shell32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const c_void,
            dw_item2: *const c_void,
        );
    }

    const HWND_BROADCAST: *mut c_void = 0xFFFFusize as *mut c_void;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
    const SHCNF_IDLIST: u32 = 0x0000;

    let env_w = to_wide("Environment");
    let mut res = 0usize;
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_w.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1500,
            &mut res,
        );
        SHChangeNotify(
            SHCNE_ASSOCCHANGED,
            SHCNF_IDLIST,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
}

#[cfg(not(target_os = "windows"))]
pub fn notify_shell_and_env() {}

// ============================================================================
// Native Windows COM .lnk Shortcut Creator (IShellLinkW + IPersistFile)
// ============================================================================

#[cfg(target_os = "windows")]
pub fn create_shortcut(
    lnk_path: &Path,
    target_exe: &Path,
    args: &str,
    work_dir: &Path,
    icon_path: &Path,
    description: &str,
) -> Result<()> {
    if let Some(parent) = lnk_path.parent() {
        fs::create_dir_all(parent)?;
    }

    const CLSID_SHELL_LINK: Guid = Guid {
        data1: 0x0002_1401,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_ISHELL_LINK_W: Guid = Guid {
        data1: 0x0002_14F9,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_IPERSIST_FILE: Guid = Guid {
        data1: 0x0000_010B,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    #[link(name = "ole32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;

    type FnQueryInterface =
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32;
    type FnRelease = unsafe extern "system" fn(*mut c_void) -> u32;
    type FnSetStr = unsafe extern "system" fn(*mut c_void, *const u16) -> i32;
    type FnSetIcon = unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32;
    type FnSave = unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32;

    unsafe {
        let hr_init = CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED);
        let did_init = hr_init >= 0;

        let mut shell_link: *mut c_void = std::ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_SHELL_LINK,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISHELL_LINK_W,
            &mut shell_link,
        );
        if hr < 0 || shell_link.is_null() {
            if did_init {
                CoUninitialize();
            }
            bail!(
                "CoCreateInstance(IShellLinkW) failed with HRESULT 0x{:08X}",
                hr as u32
            );
        }

        let vtbl = *(shell_link as *const *const *const c_void);
        let qi: FnQueryInterface = std::mem::transmute(*vtbl.add(0));
        let release_sl: FnRelease = std::mem::transmute(*vtbl.add(2));
        let set_desc: FnSetStr = std::mem::transmute(*vtbl.add(7));
        let set_wdir: FnSetStr = std::mem::transmute(*vtbl.add(9));
        let set_args: FnSetStr = std::mem::transmute(*vtbl.add(11));
        let set_icon: FnSetIcon = std::mem::transmute(*vtbl.add(17));
        let set_path: FnSetStr = std::mem::transmute(*vtbl.add(20));

        let w_target = to_wide(&target_exe.to_string_lossy());
        let w_args = to_wide(args);
        let w_wdir = to_wide(&work_dir.to_string_lossy());
        let w_icon = to_wide(&icon_path.to_string_lossy());
        let w_desc = to_wide(description);
        let w_lnk = to_wide(&lnk_path.to_string_lossy());

        let cleanup_sl = |sl: *mut c_void| {
            release_sl(sl);
            if did_init {
                CoUninitialize();
            }
        };

        let check_hr = |label: &str, code: i32| -> Result<()> {
            if code < 0 {
                bail!("IShellLinkW::{label} failed with HRESULT 0x{:08X}", code as u32);
            }
            Ok(())
        };

        let setters_res = (|| -> Result<()> {
            check_hr("SetPath", set_path(shell_link, w_target.as_ptr()))?;
            if !args.is_empty() {
                check_hr("SetArguments", set_args(shell_link, w_args.as_ptr()))?;
            }
            check_hr("SetWorkingDirectory", set_wdir(shell_link, w_wdir.as_ptr()))?;
            check_hr("SetIconLocation", set_icon(shell_link, w_icon.as_ptr(), 0))?;
            check_hr("SetDescription", set_desc(shell_link, w_desc.as_ptr()))?;
            Ok(())
        })();

        if let Err(err) = setters_res {
            cleanup_sl(shell_link);
            return Err(err);
        }

        let mut persist_file: *mut c_void = std::ptr::null_mut();
        let hr_qi = qi(shell_link, &IID_IPERSIST_FILE, &mut persist_file);
        if hr_qi < 0 || persist_file.is_null() {
            cleanup_sl(shell_link);
            bail!(
                "QueryInterface(IPersistFile) failed with HRESULT 0x{:08X}",
                hr_qi as u32
            );
        }

        let pf_vtbl = *(persist_file as *const *const *const c_void);
        let release_pf: FnRelease = std::mem::transmute(*pf_vtbl.add(2));
        let save_pf: FnSave = std::mem::transmute(*pf_vtbl.add(6));

        let hr_save = save_pf(persist_file, w_lnk.as_ptr(), 1);
        release_pf(persist_file);
        cleanup_sl(shell_link);

        if hr_save < 0 {
            bail!(
                "IPersistFile::Save({}) failed with HRESULT 0x{:08X}",
                lnk_path.display(),
                hr_save as u32
            );
        }
    }

    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn create_shortcut(
    _lnk_path: &Path,
    _target_exe: &Path,
    _args: &str,
    _work_dir: &Path,
    _icon_path: &Path,
    _description: &str,
) -> Result<()> {
    Ok(())
}

/// Schedules a detached silent cleanup removing the running `uninstall.exe` and its parent
/// directory if empty. Passes paths strictly via environment variables (`VREV_EXE`, `VREV_DIR`)
/// to avoid `cmd.exe` metacharacter injection/breakage (`&`, `%`, `^`, `!`, parentheses).
#[cfg(target_os = "windows")]
pub fn schedule_self_delete(self_exe: &Path, install_dir: &Path) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;

    let script = r#"/C "for /L %i in (1,1,12) do (ping 127.0.0.1 -n 2 >NUL & del /F /Q "%VREV_EXE%" >NUL 2>&1 & if not exist "%VREV_EXE%" (rmdir "%VREV_DIR%" >NUL 2>&1 & exit /b 0))""#;
    let _ = std::process::Command::new("cmd.exe")
        .current_dir(std::env::temp_dir())
        .env("VREV_EXE", self_exe)
        .env("VREV_DIR", install_dir)
        .raw_arg(script)
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn();
}

#[cfg(not(target_os = "windows"))]
pub fn schedule_self_delete(_self_exe: &Path, _install_dir: &Path) {}

pub fn launch_installed_app(install_dir: &Path) -> Result<()> {
    let exe = install_dir.join("void-reverse.exe");
    std::process::Command::new(&exe)
        .current_dir(install_dir)
        .spawn()
        .with_context(|| format!("failed to launch {}", exe.display()))?;
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn open_folder_in_explorer(dir: &Path) -> Result<()> {
    std::process::Command::new("explorer.exe")
        .arg(dir)
        .spawn()
        .with_context(|| format!("failed to open {}", dir.display()))?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn open_folder_in_explorer(_dir: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yyyymmdd_date_formatting_is_exact() {
        assert_eq!(format_yyyymmdd_from_unix(0), "19700101");
        assert_eq!(format_yyyymmdd_from_unix(1_709_164_800), "20240229");
        assert_eq!(format_yyyymmdd_from_unix(1_796_515_200), "20261206");
    }

    #[test]
    fn known_folder_desktop_and_start_menu_resolve() {
        let d = desktop_dir().expect("desktop_dir should resolve");
        assert!(!d.as_os_str().is_empty());
        let sm = start_menu_folder().expect("start_menu_folder should resolve");
        assert!(sm.ends_with("Void-Reverse"));
    }

    #[test]
    fn write_probe_cleans_up_and_handles_missing_leaf() {
        let base = std::env::temp_dir().join(format!("vrev_probe_{}", next_unique_suffix()));
        fs::create_dir_all(&base).unwrap();
        let nested = base.join("nested").join("Void-Reverse");
        assert!(probe_dir_writable(&nested).is_ok());
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn probe_binary_unlocked_detects_exclusive_lock() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = std::env::temp_dir().join(format!("vrev_lock_{}", next_unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        assert!(probe_binary_unlocked(&dir).is_ok());

        let exe = dir.join("void-reverse.exe");
        fs::write(&exe, b"MZ").unwrap();
        assert!(probe_binary_unlocked(&dir).is_ok());

        let guard = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&exe)
            .unwrap();
        let err = probe_binary_unlocked(&dir).unwrap_err();
        assert!(err.contains("running"), "unexpected error: {err}");
        drop(guard);

        assert!(probe_binary_unlocked(&dir).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}
