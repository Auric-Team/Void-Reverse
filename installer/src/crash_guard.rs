use std::backtrace::Backtrace;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::panic::PanicHookInfo;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static FATAL_DIALOG_SHOWN: AtomicBool = AtomicBool::new(false);

pub fn crash_log_path() -> PathBuf {
    if let Ok(local_app) = std::env::var("LOCALAPPDATA")
        && !local_app.trim().is_empty()
    {
        let dir = PathBuf::from(local_app).join("Void-Reverse");
        if fs::create_dir_all(&dir).is_ok() {
            return dir.join("installer-crash.log");
        }
    }
    std::env::temp_dir().join("void-reverse-installer-crash.log")
}

pub fn write_crash_log(title: &str, cause: &str, details: &str) -> Option<String> {
    let path = crash_log_path();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok()?;
    let _ = writeln!(
        file,
        "====================================================================\n\
         [Void-Reverse Installer Crash Report | unix_ts={ts}]\n\
         Title: {title}\n\
         Cause: {cause}\n\
         --- Details ---\n\
         {details}\n"
    );
    let _ = file.flush();
    Some(path.to_string_lossy().into_owned())
}

pub fn install_crash_handlers(silent: bool) {
    ensure_thread_stack_guarantee();
    if !silent {
        install_seh_filter();
    }
    std::panic::set_hook(Box::new(move |info: &PanicHookInfo<'_>| {
        let cause = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unexpected panic".to_string()
        };
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let bt = Backtrace::force_capture().to_string();
        let details = format!("Location: {location}\n\n{bt}");
        let log_path = write_crash_log("Installer Panic", &cause, &details);
        let log_line = log_path
            .as_deref()
            .unwrap_or("%LOCALAPPDATA%\\Void-Reverse\\installer-crash.log");

        if silent {
            eprintln!("[FATAL] {cause} ({location})\nLog: {log_line}");
            return;
        }
        if !FATAL_DIALOG_SHOWN.swap(true, Ordering::SeqCst) {
            let body = format!(
                "Void-Reverse Setup encountered an unexpected error.\n\n\
                 CAUSE:\n{cause}\n\n\
                 LOCATION: {location}\n\n\
                 Log saved to:\n{log_line}"
            );
            show_message_box("Void-Reverse Setup — Error", &body, 0x0000_0010);
        }
    }));
}

#[cfg(target_os = "windows")]
pub fn show_message_box(title: &str, body: &str, flags: u32) -> i32 {
    #[link(name = "user32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }
    const MB_SETFOREGROUND: u32 = 0x0001_0000;
    const MB_TOPMOST: u32 = 0x0004_0000;
    let mut w_text: Vec<u16> = body.encode_utf16().collect();
    w_text.push(0);
    let mut w_cap: Vec<u16> = title.encode_utf16().collect();
    w_cap.push(0);
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            w_text.as_ptr(),
            w_cap.as_ptr(),
            flags | MB_SETFOREGROUND | MB_TOPMOST,
        )
    }
}

#[cfg(not(target_os = "windows"))]
pub fn show_message_box(title: &str, body: &str, _flags: u32) -> i32 {
    eprintln!("=== {title} ===\n{body}");
    1
}

#[cfg(target_os = "windows")]
fn ensure_thread_stack_guarantee() {
    #[link(name = "kernel32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn SetThreadStackGuarantee(stack_size_in_bytes: *mut u32) -> i32;
    }
    let mut size: u32 = 64 * 1024;
    unsafe {
        let _ = SetThreadStackGuarantee(&mut size);
    }
}

#[cfg(not(target_os = "windows"))]
fn ensure_thread_stack_guarantee() {}

#[cfg(target_os = "windows")]
fn install_seh_filter() {
    #[repr(C)]
    struct ExceptionRecord {
        exception_code: u32,
        exception_flags: u32,
        exception_record: *const ExceptionRecord,
        exception_address: *const core::ffi::c_void,
        number_parameters: u32,
        exception_information: [usize; 15],
    }

    #[repr(C)]
    struct ExceptionPointers {
        exception_record: *const ExceptionRecord,
        context_record: *const core::ffi::c_void,
    }

    type UnhandledFilter = Option<unsafe extern "system" fn(*const ExceptionPointers) -> i32>;

    #[link(name = "kernel32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn SetUnhandledExceptionFilter(filter: UnhandledFilter) -> UnhandledFilter;
    }

    unsafe extern "system" fn seh_filter(ptrs: *const ExceptionPointers) -> i32 {
        if FATAL_DIALOG_SHOWN.swap(true, Ordering::SeqCst) {
            return 1;
        }
        let (code, addr) = if !ptrs.is_null() {
            let rec_ptr = unsafe { (*ptrs).exception_record };
            if !rec_ptr.is_null() {
                let rec = unsafe { &*rec_ptr };
                (rec.exception_code, rec.exception_address as usize)
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };
        let cause = format!("Windows SEH Exception 0x{code:08X} at 0x{addr:016X}");
        let log_path = write_crash_log("Installer SEH Exception", &cause, &cause);
        let body = format!(
            "Void-Reverse Setup encountered a fatal native exception.\n\n\
             CAUSE: {cause}\n\n\
             Log: {}",
            log_path.as_deref().unwrap_or("installer-crash.log")
        );
        show_message_box("Void-Reverse Setup — Fatal Error", &body, 0x0000_0010);
        1
    }

    unsafe {
        let _ = SetUnhandledExceptionFilter(Some(seh_filter));
    }
}

#[cfg(not(target_os = "windows"))]
fn install_seh_filter() {}
