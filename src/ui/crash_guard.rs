use std::backtrace::Backtrace;
use std::cell::{Cell, RefCell};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::panic::{AssertUnwindSafe, PanicHookInfo};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct CaughtPanicInfo {
    pub cause: String,
    pub location: String,
    pub backtrace: String,
    pub log_path: Option<String>,
}

thread_local! {
    static CATCHING_UNWIND: Cell<bool> = const { Cell::new(false) };
    static LAST_CAUGHT_PANIC: RefCell<Option<CaughtPanicInfo>> = const { RefCell::new(None) };
}

static FATAL_DIALOG_SHOWN: AtomicBool = AtomicBool::new(false);

pub fn crash_log_path() -> PathBuf {
    if let Ok(local_app) = std::env::var("LOCALAPPDATA")
        && !local_app.trim().is_empty()
    {
        let dir = PathBuf::from(local_app).join("Void-Reverse");
        if fs::create_dir_all(&dir).is_ok() {
            return dir.join("crash.log");
        }
    }
    std::env::temp_dir().join("void-reverse-crash.log")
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
         [Void-Reverse Crash/Error Report | unix_ts={ts}]\n\
         Title: {title}\n\
         Cause: {cause}\n\
         --- Details / Backtrace ---\n\
         {details}\n"
    );
    let _ = file.flush();
    Some(path.to_string_lossy().into_owned())
}

/// Runs `f` inside `catch_unwind`, capturing rich panic location + backtrace without
/// popping a duplicate fatal OS MessageBox so the UI can display an in-app diagnostic modal.
pub fn run_guarded<T, F>(task_name: &str, f: F) -> Result<T, CaughtPanicInfo>
where
    F: FnOnce() -> T,
{
    ensure_thread_stack_guarantee();
    CATCHING_UNWIND.with(|c| c.set(true));
    LAST_CAUGHT_PANIC.with(|slot| *slot.borrow_mut() = None);

    let res = std::panic::catch_unwind(AssertUnwindSafe(f));

    CATCHING_UNWIND.with(|c| c.set(false));

    match res {
        Ok(val) => Ok(val),
        Err(payload) => {
            if let Some(info) = LAST_CAUGHT_PANIC.with(|slot| slot.borrow_mut().take()) {
                return Err(info);
            }
            let cause = payload_to_string(&*payload);
            let bt = Backtrace::force_capture().to_string();
            let details = format!("Task: {task_name}\nLocation: unknown\n\n{bt}");
            let log_path = write_crash_log(&format!("Worker panic in {task_name}"), &cause, &details);
            Err(CaughtPanicInfo {
                cause,
                location: "unknown".to_string(),
                backtrace: details,
                log_path,
            })
        }
    }
}

/// Spawns a background worker thread with a 16 MB stack and SEH stack guarantee.
pub fn spawn_guarded_thread<F>(name: &str, f: F) -> std::io::Result<std::thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    std::thread::Builder::new()
        .name(name.to_string())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            ensure_thread_stack_guarantee();
            f();
        })
}

/// Installs global panic hook + Windows SEH UnhandledExceptionFilter + 64 KiB stack guarantee.
pub fn install_crash_handlers() {
    ensure_thread_stack_guarantee();
    install_seh_filter();

    std::panic::set_hook(Box::new(|info: &PanicHookInfo<'_>| {
        let cause = extract_panic_message(info);
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown location".to_string());
        let thread_name = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_string();
        let bt_full = Backtrace::force_capture().to_string();
        let details = format!(
            "Thread: {thread_name}\nLocation: {location}\n\nBacktrace:\n{bt_full}"
        );
        let log_path = write_crash_log("Rust Panic", &cause, &details);

        let catching = CATCHING_UNWIND.with(|c| c.get());
        if catching {
            LAST_CAUGHT_PANIC.with(|slot| {
                *slot.borrow_mut() = Some(CaughtPanicInfo {
                    cause,
                    location,
                    backtrace: details,
                    log_path,
                });
            });
            return;
        }

        // Fatal uncaught panic -> display directly on the user's screen
        if !FATAL_DIALOG_SHOWN.swap(true, Ordering::SeqCst) {
            let short_bt = summarize_backtrace(&bt_full, 14);
            let log_line = log_path
                .as_deref()
                .unwrap_or("%LOCALAPPDATA%\\Void-Reverse\\crash.log");
            let body = format!(
                "Void-Reverse encountered an unexpected crash and must close.\n\n\
                 CAUSE:\n{cause}\n\n\
                 LOCATION: {location}\n\
                 THREAD:   {thread_name}\n\n\
                 TOP STACK FRAMES:\n{short_bt}\n\n\
                 Full crash log saved to:\n{log_line}"
            );
            show_native_crash_box("Void-Reverse — Crash Diagnostic Report", &body);
        }
    }));
}

fn extract_panic_message(info: &PanicHookInfo<'_>) -> String {
    if let Some(s) = info.payload().downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.clone()
    } else {
        "panic occurred (non-string payload)".to_string()
    }
}

fn payload_to_string(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "worker panic (non-string payload)".to_string()
    }
}

fn summarize_backtrace(bt: &str, max_lines: usize) -> String {
    let mut kept = Vec::new();
    for line in bt.lines() {
        let tr = line.trim();
        if tr.is_empty()
            || tr.contains("std::backtrace")
            || tr.contains("crash_guard::")
            || tr.contains("core::panicking")
            || tr.contains("std::panicking")
        {
            continue;
        }
        kept.push(line);
        if kept.len() >= max_lines {
            break;
        }
    }
    if kept.is_empty() {
        bt.lines().take(max_lines).collect::<Vec<_>>().join("\n")
    } else {
        kept.join("\n")
    }
}

#[cfg(target_os = "windows")]
pub fn ensure_thread_stack_guarantee() {
    #[link(name = "kernel32.dll", kind = "raw-dylib")]
    unsafe extern "system" {
        fn SetThreadStackGuarantee(stack_size_in_bytes: *mut u32) -> i32;
    }
    let mut size: u32 = 64 * 1024;
    unsafe {
        let _ = SetThreadStackGuarantee(&mut size);
    }
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_thread_stack_guarantee() {}

#[cfg(target_os = "windows")]
pub fn show_native_crash_box(title: &str, body: &str) {
    #[link(name = "user32.dll", kind = "raw-dylib")]
    unsafe extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }
    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;
    const MB_SETFOREGROUND: u32 = 0x0001_0000;
    const MB_TOPMOST: u32 = 0x0004_0000;

    let mut w_text: Vec<u16> = body.encode_utf16().collect();
    w_text.push(0);
    let mut w_cap: Vec<u16> = title.encode_utf16().collect();
    w_cap.push(0);
    unsafe {
        let _ = MessageBoxW(
            std::ptr::null_mut(),
            w_text.as_ptr(),
            w_cap.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND | MB_TOPMOST,
        );
    }
}

#[cfg(not(target_os = "windows"))]
pub fn show_native_crash_box(title: &str, body: &str) {
    eprintln!("=== {title} ===\n{body}");
}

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

    #[link(name = "kernel32.dll", kind = "raw-dylib")]
    unsafe extern "system" {
        fn SetUnhandledExceptionFilter(filter: UnhandledFilter) -> UnhandledFilter;
    }

    const EXCEPTION_EXECUTE_HANDLER: i32 = 1;

    unsafe extern "system" fn seh_filter(ptrs: *const ExceptionPointers) -> i32 {
        if FATAL_DIALOG_SHOWN.swap(true, Ordering::SeqCst) {
            return EXCEPTION_EXECUTE_HANDLER;
        }

        let (code, addr, extra) = if !ptrs.is_null() {
            let rec_ptr = unsafe { (*ptrs).exception_record };
            if !rec_ptr.is_null() {
                let rec = unsafe { &*rec_ptr };
                let detail = if rec.exception_code == 0xC000_0005 && rec.number_parameters >= 2 {
                    let op = match rec.exception_information[0] {
                        0 => "READ",
                        1 => "WRITE",
                        8 => "EXECUTE (DEP)",
                        _ => "ACCESS",
                    };
                    format!("Operation: {op} @ memory address 0x{:016X}", rec.exception_information[1])
                } else {
                    String::new()
                };
                (rec.exception_code, rec.exception_address as usize, detail)
            } else {
                (0, 0, String::new())
            }
        } else {
            (0, 0, String::new())
        };

        let exc_name = match code {
            0xC000_0005 => "EXCEPTION_ACCESS_VIOLATION (Invalid memory access)",
            0xC000_00FD => "EXCEPTION_STACK_OVERFLOW (Thread stack exhausted)",
            0xC000_0094 => "EXCEPTION_INT_DIVIDE_BY_ZERO (Integer divide by zero)",
            0xC000_001D => "EXCEPTION_ILLEGAL_INSTRUCTION (Illegal CPU instruction)",
            0xC000_0006 => "EXCEPTION_IN_PAGE_ERROR (I/O page fault)",
            0xC000_008C => "EXCEPTION_ARRAY_BOUNDS_EXCEEDED",
            0xC000_0096 => "EXCEPTION_PRIV_INSTRUCTION",
            0xC000_0409 => "STATUS_STACK_BUFFER_OVERRUN (Fast-fail security check)",
            0xC000_0374 => "STATUS_HEAP_CORRUPTION (Native heap corruption)",
            0x887A_0005 => "DXGI_ERROR_DEVICE_REMOVED (GPU/DirectX device reset)",
            0x887A_0006 => "DXGI_ERROR_DEVICE_HUNG (GPU/DirectX driver hung)",
            _ => "UNHANDLED_WINDOWS_SEH_EXCEPTION",
        };

        let cause = format!("{exc_name} (code 0x{code:08X})");
        let details = format!(
            "Exception Code: 0x{code:08X} ({exc_name})\n\
             Faulting RIP/IP: 0x{addr:016X}\n\
             {extra}"
        );
        let log_path = write_crash_log("Windows Native SEH Exception", &cause, &details);
        let log_line = log_path
            .as_deref()
            .unwrap_or("%LOCALAPPDATA%\\Void-Reverse\\crash.log");

        let body = format!(
            "Void-Reverse encountered a fatal native exception and must close.\n\n\
             CAUSE:\n{cause}\n\n\
             FAULTING ADDRESS: 0x{addr:016X}\n\
             {extra}\n\n\
             Crash log saved to:\n{log_line}"
        );
        show_native_crash_box("Void-Reverse — Fatal Exception Diagnostic", &body);
        EXCEPTION_EXECUTE_HANDLER
    }

    unsafe {
        let _ = SetUnhandledExceptionFilter(Some(seh_filter));
    }
}

#[cfg(not(target_os = "windows"))]
fn install_seh_filter() {}

/// Applies embedded Win32 ICON resource ID 1 (`assets/app.ico`) to all top-level windows
/// owned by the current UI thread via `WM_SETICON` (`ICON_SMALL` and `ICON_BIG`), so
/// Windows 10/11 Taskbar, Alt-Tab, and window previews show the official spiral icon.
/// Uses `raw-dylib` exclusively so MinGW `libkernel32.a` is never pulled ahead of synch DLLs.
#[cfg(target_os = "windows")]
pub fn apply_window_icon() {
    type Hwnd = *mut core::ffi::c_void;
    type Hinstance = *mut core::ffi::c_void;
    type Handle = *mut core::ffi::c_void;
    type EnumProc = unsafe extern "system" fn(Hwnd, isize) -> i32;

    #[link(name = "kernel32.dll", kind = "raw-dylib")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> Hinstance;
        fn GetCurrentThreadId() -> u32;
    }

    #[link(name = "user32.dll", kind = "raw-dylib")]
    unsafe extern "system" {
        fn LoadImageW(
            hinst: Hinstance,
            name: *const u16,
            img_type: u32,
            cx: i32,
            cy: i32,
            fu_load: u32,
        ) -> Handle;
        fn EnumThreadWindows(dw_thread_id: u32, lpfn: EnumProc, lparam: isize) -> i32;
        fn SendMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    }

    const IMAGE_ICON: u32 = 1;
    const LR_DEFAULTCOLOR: u32 = 0x0000;
    const LR_SHARED: u32 = 0x8000;
    const WM_SETICON: u32 = 0x0080;
    const ICON_SMALL: usize = 0;
    const ICON_BIG: usize = 1;

    struct Icons {
        small: Handle,
        big: Handle,
    }

    unsafe extern "system" fn set_icon_cb(hwnd: Hwnd, lparam: isize) -> i32 {
        let icons = unsafe { &*(lparam as *const Icons) };
        unsafe {
            if !icons.small.is_null() {
                SendMessageW(hwnd, WM_SETICON, ICON_SMALL, icons.small as isize);
            }
            if !icons.big.is_null() {
                SendMessageW(hwnd, WM_SETICON, ICON_BIG, icons.big as isize);
            }
        }
        1
    }

    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        if hinst.is_null() {
            return;
        }
        let res_id = 1usize as *const u16;
        let small = LoadImageW(hinst, res_id, IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR | LR_SHARED);
        let big = LoadImageW(hinst, res_id, IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR | LR_SHARED);
        if small.is_null() && big.is_null() {
            return;
        }
        let icons = Icons { small, big };
        let tid = GetCurrentThreadId();
        let _ = EnumThreadWindows(tid, set_icon_cb, &icons as *const Icons as isize);
    }
}

#[cfg(not(target_os = "windows"))]
pub fn apply_window_icon() {}
