use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, TrySendError};
use gpui::Context;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ui::state::{ActiveMenu, ActiveModal, BottomTab, SidebarTab, UndoAction, ViewMode};
use crate::ui::theme::{self, ThemeId};
use crate::ui::workspace::{VoidWorkspace, modal_placeholder_for};
use void_reverse::core::project::{load_project, save_project};
use void_reverse::core::types::{BytePatch, ProjectAnnotations};
use void_reverse::updater::{APP_VERSION, UpdaterConfig, now_unix_secs};

pub const BRIDGE_DISABLE_ENV: &str = "VOID_REVERSE_DISABLE_MCP_BRIDGE";
pub const BRIDGE_FILENAME: &str = "mcp_bridge.json";
const MAX_LINE_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONCURRENT_CLIENTS: usize = 8;
const MAX_QUEUED_COMMANDS: usize = 64;
const MAX_PATCH_BYTES: usize = 65_536;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
const DISPATCH_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_OPEN_WAIT_MS: u64 = 30_000;
const MIN_OPEN_WAIT_MS: u64 = 100;
const MAX_OPEN_WAIT_MS: u64 = 120_000;
const OPEN_POLL_INTERVAL: Duration = Duration::from_millis(50);

// JSON-RPC 2.0 & bridge-specific error codes
pub const ERR_PARSE: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_INTERNAL: i32 = -32603;
pub const ERR_BUSY: i32 = -32000;
pub const ERR_UNAUTHORIZED: i32 = -32001;
pub const ERR_TIMEOUT: i32 = -32002;
pub const ERR_NO_BINARY: i32 = -32003;
pub const ERR_INTERACTIVE_REJECTED: i32 = -32004;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeDescriptor {
    pub pid: u32,
    pub port: u16,
    pub token: String,
    pub version: String,
    pub started_unix: u64,
}

#[derive(Debug)]
pub struct BridgeError {
    pub code: i32,
    pub message: String,
}

impl BridgeError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub type BridgeReply = Result<Value, BridgeError>;

pub struct BridgeCommand {
    pub method: String,
    pub params: Value,
    pub reply_tx: Sender<BridgeReply>,
}

#[derive(Deserialize)]
struct WireRequest {
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Value,
    auth: Option<String>,
    method: Option<String>,
    #[serde(default)]
    params: Value,
}

struct McpBridgeInner {
    descriptor: BridgeDescriptor,
    descriptor_path: PathBuf,
    shutdown: AtomicBool,
    cleaned: AtomicBool,
    accept_thread: Mutex<Option<thread::JoinHandle<()>>>,
}

impl McpBridgeInner {
    fn shutdown(&self) {
        let was_shutdown = self.shutdown.swap(true, Ordering::SeqCst);
        if !was_shutdown {
            // Wake the blocking `TcpListener::accept` immediately with zero idle polling.
            let addr = SocketAddr::from(([127, 0, 0, 1], self.descriptor.port));
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(150));
        }
        if !self.cleaned.swap(true, Ordering::SeqCst) {
            remove_descriptor_if_owned(
                &self.descriptor_path,
                self.descriptor.pid,
                &self.descriptor.token,
            );
        }
        if let Ok(mut guard) = self.accept_thread.lock()
            && let Some(jh) = guard.take()
            && jh.thread().id() != thread::current().id()
        {
            let _ = jh.join();
        }
    }
}

impl Drop for McpBridgeInner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Clone)]
pub struct McpBridgeHandle {
    inner: Arc<McpBridgeInner>,
}

impl McpBridgeHandle {
    pub fn start_default() -> io::Result<(Self, Receiver<BridgeCommand>)> {
        Self::start_at(default_descriptor_path())
    }

    pub fn start_at(descriptor_path: PathBuf) -> io::Result<(Self, Receiver<BridgeCommand>)> {
        prune_stale_descriptor(&descriptor_path);

        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        let token = generate_auth_token_hex()?;
        let descriptor = BridgeDescriptor {
            pid: std::process::id(),
            port,
            token,
            version: APP_VERSION.to_string(),
            started_unix: now_unix_secs(),
        };

        write_descriptor_atomic(&descriptor_path, &descriptor)?;

        let (cmd_tx, cmd_rx) = crossbeam_channel::bounded::<BridgeCommand>(MAX_QUEUED_COMMANDS);
        let inner = Arc::new(McpBridgeInner {
            descriptor: descriptor.clone(),
            descriptor_path,
            shutdown: AtomicBool::new(false),
            cleaned: AtomicBool::new(false),
            accept_thread: Mutex::new(None),
        });

        let inner_weak = Arc::downgrade(&inner);
        let active_clients = Arc::new(AtomicUsize::new(0));
        let token_bytes = Arc::new(descriptor.token.into_bytes());
        let meta = Arc::new(descriptor_meta(&inner.descriptor));

        let spawn_res = thread::Builder::new()
            .name("void-mcp-bridge".to_string())
            .spawn(move || {
                accept_loop(listener, inner_weak, cmd_tx, token_bytes, meta, active_clients);
            });

        match spawn_res {
            Ok(jh) => {
                if let Ok(mut guard) = inner.accept_thread.lock() {
                    *guard = Some(jh);
                }
                Ok((Self { inner }, cmd_rx))
            }
            Err(e) => {
                inner.shutdown();
                Err(e)
            }
        }
    }

    #[cfg(test)]
    pub fn descriptor(&self) -> &BridgeDescriptor {
        &self.inner.descriptor
    }

    pub fn shutdown(&self) {
        self.inner.shutdown();
    }
}

#[derive(Clone)]
struct BridgeMeta {
    pid: u32,
    port: u16,
    version: String,
    started_unix: u64,
}

fn descriptor_meta(d: &BridgeDescriptor) -> BridgeMeta {
    BridgeMeta {
        pid: d.pid,
        port: d.port,
        version: d.version.clone(),
        started_unix: d.started_unix,
    }
}

pub fn default_descriptor_path() -> PathBuf {
    UpdaterConfig::default_app_data_dir().join(BRIDGE_FILENAME)
}

pub fn is_bridge_disabled_by_env() -> bool {
    let Ok(val) = std::env::var(BRIDGE_DISABLE_ENV) else {
        return false;
    };
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn generate_auth_token_hex() -> io::Result<String> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| io::Error::other(format!("CSPRNG failure: {e}")))?;
    Ok(encode_hex_lower(&raw))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Constant-time comparison against `expected` without early exit on byte mismatches.
pub fn ct_eq(provided: &[u8], expected: &[u8]) -> bool {
    let mut diff = provided.len() ^ expected.len();
    for (i, &eb) in expected.iter().enumerate() {
        let pb = provided.get(i).copied().unwrap_or(0);
        diff |= (pb ^ eb) as usize;
    }
    diff == 0
}

#[cfg(windows)]
pub fn is_process_alive(pid: u32) -> bool {
    use std::ffi::c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: u32 = 5;

    // Omit `.dll` suffix with `raw-dylib` so MinGW GNU never emits `kernel32.dll.dll`
    // or pulls `libkernel32.a` ahead of `api-ms-win-core-synch-l1-2-0.dll`.
    #[link(name = "kernel32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn GetExitCodeProcess(process: *mut c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    if pid == 0 {
        return false;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        let _ = CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

#[cfg(unix)]
pub fn is_process_alive(pid: u32) -> bool {
    const EPERM: i32 = 1;

    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let rc = unsafe { kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(EPERM)
}

#[cfg(not(any(windows, unix)))]
pub fn is_process_alive(pid: u32) -> bool {
    pid != 0
}

pub fn prune_stale_descriptor(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let should_remove = match serde_json::from_str::<BridgeDescriptor>(&raw) {
        Ok(desc) => desc.pid != std::process::id() && !is_process_alive(desc.pid),
        Err(_) => true,
    };
    if should_remove {
        fs::remove_file(path).is_ok()
    } else {
        false
    }
}

fn sibling_temp_path(target: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let base = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| BRIDGE_FILENAME.to_string());
    target.with_file_name(format!(".{base}.{pid}.{seq}.tmp"))
}

fn commit_temp_file(tmp: &Path, target: &Path) -> io::Result<()> {
    match fs::rename(tmp, target) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if target.exists() {
                let backup = sibling_temp_path(target);
                if fs::rename(target, &backup).is_ok() {
                    match fs::rename(tmp, target) {
                        Ok(()) => {
                            let _ = fs::remove_file(&backup);
                            return Ok(());
                        }
                        Err(e) => {
                            let _ = fs::rename(&backup, target);
                            return Err(e);
                        }
                    }
                }
            }
            Err(first_err)
        }
    }
}

pub fn write_descriptor_atomic(path: &Path, descriptor: &BridgeDescriptor) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let payload = serde_json::to_vec_pretty(descriptor)
        .map_err(|e| io::Error::other(format!("serialize bridge descriptor: {e}")))?;
    let tmp = sibling_temp_path(path);

    let write_res: io::Result<()> = (|| {
        let mut f = File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(&payload)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = commit_temp_file(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

pub fn remove_descriptor_if_owned(path: &Path, own_pid: u32, own_token: &str) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(desc) = serde_json::from_str::<BridgeDescriptor>(&raw) else {
        return false;
    };
    if desc.pid == own_pid && ct_eq(desc.token.as_bytes(), own_token.as_bytes()) {
        fs::remove_file(path).is_ok()
    } else {
        false
    }
}

struct ActiveClientGuard(Arc<AtomicUsize>);

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn accept_loop(
    listener: TcpListener,
    inner_weak: std::sync::Weak<McpBridgeInner>,
    cmd_tx: Sender<BridgeCommand>,
    token_bytes: Arc<Vec<u8>>,
    meta: Arc<BridgeMeta>,
    active_clients: Arc<AtomicUsize>,
) {
    loop {
        let Ok((mut stream, _peer)) = listener.accept() else {
            break;
        };
        let should_stop = inner_weak
            .upgrade()
            .is_none_or(|i| i.shutdown.load(Ordering::SeqCst));
        if should_stop {
            break;
        }

        let prev = active_clients.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CLIENTS {
            active_clients.fetch_sub(1, Ordering::AcqRel);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = write_error(
                &mut stream,
                Value::Null,
                ERR_BUSY,
                "Too many concurrent MCP GUI bridge connections",
            );
            continue;
        }

        let guard = ActiveClientGuard(Arc::clone(&active_clients));
        let tx = cmd_tx.clone();
        let tok = Arc::clone(&token_bytes);
        let m = Arc::clone(&meta);
        let w = inner_weak.clone();

        if thread::Builder::new()
            .name("void-mcp-client".to_string())
            .spawn(move || {
                let _guard = guard;
                handle_client(stream, w, tx, tok, m);
            })
            .is_err()
        {
            // `_guard` drops automatically here on spawn failure? No, moved into closure above
            // on success; on Err, closure is dropped immediately releasing the counter.
        }
    }
}

enum LineRead {
    Line(String),
    Eof,
    TooLarge,
}

fn read_bounded_line(reader: &mut impl BufRead, max_bytes: usize) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(LineRead::Eof);
    }
    if buf.len() > max_bytes {
        return Ok(LineRead::TooLarge);
    }
    while buf.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        buf.pop();
    }
    let s = String::from_utf8(buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}")))?;
    Ok(LineRead::Line(s))
}

fn write_json_line(stream: &mut TcpStream, value: &Value) -> io::Result<()> {
    let mut line = serde_json::to_vec(value)
        .map_err(|e| io::Error::other(format!("serialize reply: {e}")))?;
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.flush()
}

fn write_result(stream: &mut TcpStream, id: Value, result: Value) -> io::Result<()> {
    write_json_line(
        stream,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        }),
    )
}

fn write_error(stream: &mut TcpStream, id: Value, code: i32, message: &str) -> io::Result<()> {
    write_json_line(
        stream,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
            }
        }),
    )
}

fn dispatch_once(
    cmd_tx: &Sender<BridgeCommand>,
    method: String,
    params: Value,
    timeout: Duration,
) -> BridgeReply {
    let (reply_tx, reply_rx) = crossbeam_channel::bounded(1);
    let cmd = BridgeCommand {
        method,
        params,
        reply_tx,
    };
    match cmd_tx.try_send(cmd) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            return Err(BridgeError::new(
                ERR_BUSY,
                "GUI bridge command queue is full",
            ));
        }
        Err(TrySendError::Disconnected(_)) => {
            return Err(BridgeError::new(
                ERR_INTERNAL,
                "GUI workspace is shutting down",
            ));
        }
    }
    match reply_rx.recv_timeout(timeout) {
        Ok(reply) => reply,
        Err(crossbeam_channel::RecvTimeoutError::Timeout) => Err(BridgeError::new(
            ERR_TIMEOUT,
            "GUI thread did not respond within timeout",
        )),
        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => Err(BridgeError::new(
            ERR_INTERNAL,
            "GUI workspace dropped command without replying",
        )),
    }
}

fn handle_client(
    stream: TcpStream,
    inner_weak: std::sync::Weak<McpBridgeInner>,
    cmd_tx: Sender<BridgeCommand>,
    expected_token: Arc<Vec<u8>>,
    meta: Arc<BridgeMeta>,
) {
    let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);

    loop {
        if inner_weak
            .upgrade()
            .is_none_or(|i| i.shutdown.load(Ordering::SeqCst))
        {
            break;
        }

        let line = match read_bounded_line(&mut reader, MAX_LINE_BYTES) {
            Ok(LineRead::Line(l)) => l,
            Ok(LineRead::Eof) => break,
            Ok(LineRead::TooLarge) => {
                let _ = write_error(
                    &mut writer,
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Request line exceeds 32 MiB limit",
                );
                break;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                ) =>
            {
                break;
            }
            Err(e) => {
                let _ = write_error(
                    &mut writer,
                    Value::Null,
                    ERR_PARSE,
                    &format!("Malformed UTF-8 request stream: {e}"),
                );
                break;
            }
        };

        if line.trim().is_empty() {
            continue;
        }

        let req: WireRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_error(
                    &mut writer,
                    Value::Null,
                    ERR_PARSE,
                    &format!("Invalid JSON: {e}"),
                );
                continue;
            }
        };

        let id = req.id;

        if req.jsonrpc.as_deref() != Some("2.0") {
            if write_error(
                &mut writer,
                id,
                ERR_INVALID_REQUEST,
                "Missing or invalid jsonrpc field (expected \"2.0\")",
            )
            .is_err()
            {
                break;
            }
            continue;
        }

        let auth_ok = req
            .auth
            .as_deref()
            .is_some_and(|tok| ct_eq(tok.as_bytes(), &expected_token));
        if !auth_ok {
            let _ = write_error(
                &mut writer,
                id,
                ERR_UNAUTHORIZED,
                "Unauthorized: missing or invalid auth token",
            );
            break;
        }

        let Some(method) = req.method.filter(|m| !m.trim().is_empty()) else {
            if write_error(
                &mut writer,
                id,
                ERR_INVALID_REQUEST,
                "Missing or empty method field",
            )
            .is_err()
            {
                break;
            }
            continue;
        };

        let params = if req.params.is_null() {
            json!({})
        } else if req.params.is_object() {
            req.params
        } else {
            if write_error(
                &mut writer,
                id,
                ERR_INVALID_PARAMS,
                "params must be a JSON object",
            )
            .is_err()
            {
                break;
            }
            continue;
        };

        let reply = if method == "open_binary" {
            let wait = params
                .get("wait")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let timeout_ms = params
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_OPEN_WAIT_MS)
                .clamp(MIN_OPEN_WAIT_MS, MAX_OPEN_WAIT_MS);
            match dispatch_once(&cmd_tx, method, params, DISPATCH_TIMEOUT) {
                Ok(init_val) if wait => {
                    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
                    let mut final_state = Value::Null;
                    let mut timed_out = false;
                    loop {
                        if inner_weak
                            .upgrade()
                            .is_none_or(|i| i.shutdown.load(Ordering::SeqCst))
                        {
                            break;
                        }
                        match dispatch_once(
                            &cmd_tx,
                            "get_state".to_string(),
                            json!({ "include_console_tail": 0 }),
                            DISPATCH_TIMEOUT,
                        ) {
                            Ok(st) => {
                                let analyzing = st
                                    .get("is_analyzing")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false);
                                final_state = st;
                                if !analyzing {
                                    break;
                                }
                            }
                            Err(e) => {
                                timed_out = e.code == ERR_TIMEOUT;
                                break;
                            }
                        }
                        if Instant::now() >= deadline {
                            timed_out = true;
                            break;
                        }
                        thread::sleep(OPEN_POLL_INTERVAL);
                    }
                    Ok(json!({
                        "started": init_val.get("started").and_then(Value::as_bool).unwrap_or(true),
                        "path": init_val.get("path").cloned().unwrap_or(Value::Null),
                        "waited": true,
                        "timed_out": timed_out,
                        "state": final_state,
                    }))
                }
                other => other,
            }
        } else if method == "status" {
            match dispatch_once(&cmd_tx, method, params, DISPATCH_TIMEOUT) {
                Ok(mut v) => {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("connected".to_string(), json!(true));
                        obj.insert("pid".to_string(), json!(meta.pid));
                        obj.insert("port".to_string(), json!(meta.port));
                        obj.insert("version".to_string(), json!(meta.version));
                        obj.insert("started_unix".to_string(), json!(meta.started_unix));
                    }
                    Ok(v)
                }
                Err(e) => Err(e),
            }
        } else {
            dispatch_once(&cmd_tx, method, params, DISPATCH_TIMEOUT)
        };

        let write_res = match reply {
            Ok(result) => write_result(&mut writer, id, result),
            Err(err) => write_error(&mut writer, id, err.code, &err.message),
        };
        if write_res.is_err() {
            break;
        }
    }
}

pub fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("bytes_hex must not be empty".to_string());
    }

    let has_delims = trimmed
        .chars()
        .any(|c| c.is_ascii_whitespace() || c == ',' || c == ';');
    let mut out = Vec::new();
    if has_delims {
        for raw_tok in trimmed.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';') {
            if raw_tok.is_empty() {
                continue;
            }
            let tok = raw_tok
                .strip_prefix("0x")
                .or_else(|| raw_tok.strip_prefix("0X"))
                .unwrap_or(raw_tok);
            if tok.is_empty() || tok.len() > 2 || !tok.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("invalid hex byte token: '{raw_tok}'"));
            }
            let b = u8::from_str_radix(tok, 16)
                .map_err(|_| format!("invalid hex byte token: '{raw_tok}'"))?;
            out.push(b);
        }
    } else {
        let hex = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if hex.is_empty() || !hex.len().is_multiple_of(2) {
            return Err("compact hex string must have non-zero even length".to_string());
        }
        if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("bytes_hex contains non-hexadecimal characters".to_string());
        }
        out.reserve(hex.len() / 2);
        let bytes = hex.as_bytes();
        for pair in bytes.chunks_exact(2) {
            let s = std::str::from_utf8(pair).map_err(|_| "invalid hex".to_string())?;
            let b = u8::from_str_radix(s, 16).map_err(|_| "invalid hex".to_string())?;
            out.push(b);
        }
    }

    if out.is_empty() {
        return Err("bytes_hex produced zero bytes".to_string());
    }
    Ok(out)
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Err("bytes_base64 must not be empty".to_string());
    }
    if !clean.len().is_multiple_of(4) {
        return Err("bytes_base64 length must be a multiple of 4".to_string());
    }

    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let last_chunk = clean.len() / 4 - 1;
    for (ci, chunk) in clean.chunks_exact(4).enumerate() {
        let a = val(chunk[0]).ok_or_else(|| "invalid base64 character".to_string())?;
        let b = val(chunk[1]).ok_or_else(|| "invalid base64 character".to_string())?;
        let pad_c = chunk[2] == b'=';
        let pad_d = chunk[3] == b'=';
        if (pad_c || pad_d) && ci != last_chunk {
            return Err("unexpected '=' padding before final base64 quantum".to_string());
        }
        if pad_c && !pad_d {
            return Err("invalid base64 padding".to_string());
        }
        out.push((a << 2) | (b >> 4));
        if !pad_c {
            let c = val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            out.push((b << 4) | (c >> 2));
            if !pad_d {
                let d = val(chunk[3]).ok_or_else(|| "invalid base64 character".to_string())?;
                out.push((c << 6) | d);
            }
        }
    }
    if out.is_empty() {
        return Err("bytes_base64 decoded to zero bytes".to_string());
    }
    Ok(out)
}

fn parse_view_mode(s: &str) -> Option<ViewMode> {
    match s.trim().to_ascii_lowercase().as_str() {
        "overview" => Some(ViewMode::Overview),
        "split" => Some(ViewMode::Split),
        "disasm" | "disassembly" => Some(ViewMode::Disasm),
        "decompile" | "decompiler" | "pseudoc" => Some(ViewMode::Decompile),
        "graph" | "cfg" => Some(ViewMode::Graph),
        "callgraph" | "calls" => Some(ViewMode::CallGraph),
        "hex" => Some(ViewMode::Hex),
        "types" | "structs" => Some(ViewMode::Types),
        _ => None,
    }
}

fn view_mode_key(v: ViewMode) -> &'static str {
    match v {
        ViewMode::Overview => "overview",
        ViewMode::Split => "split",
        ViewMode::Disasm => "disasm",
        ViewMode::Decompile => "decompile",
        ViewMode::Graph => "graph",
        ViewMode::CallGraph => "callgraph",
        ViewMode::Hex => "hex",
        ViewMode::Types => "types",
    }
}

fn parse_sidebar_tab(s: &str) -> Option<SidebarTab> {
    match s.trim().to_ascii_lowercase().as_str() {
        "funcs" | "functions" => Some(SidebarTab::Functions),
        "exp" | "exports" => Some(SidebarTab::Exports),
        "imp" | "imports" => Some(SidebarTab::Imports),
        "str" | "strings" => Some(SidebarTab::Strings),
        "sec" | "sections" => Some(SidebarTab::Sections),
        "types" | "structs" => Some(SidebarTab::Types),
        "names" | "symbols" => Some(SidebarTab::Names),
        _ => None,
    }
}

fn sidebar_tab_key(t: SidebarTab) -> &'static str {
    match t {
        SidebarTab::Functions => "functions",
        SidebarTab::Exports => "exports",
        SidebarTab::Imports => "imports",
        SidebarTab::Strings => "strings",
        SidebarTab::Sections => "sections",
        SidebarTab::Types => "types",
        SidebarTab::Names => "names",
    }
}

fn parse_bottom_tab(s: &str) -> Option<BottomTab> {
    match s.trim().to_ascii_lowercase().as_str() {
        "aob" | "aobsearch" | "search" => Some(BottomTab::AobSearch),
        "xrefs" | "xref" => Some(BottomTab::Xrefs),
        "bookmarks" | "bookmark" => Some(BottomTab::Bookmarks),
        "patches" | "patch" => Some(BottomTab::Patches),
        "log" | "logs" => Some(BottomTab::Log),
        "console" | "cmd" => Some(BottomTab::Console),
        _ => None,
    }
}

fn bottom_tab_key(t: BottomTab) -> &'static str {
    match t {
        BottomTab::AobSearch => "search",
        BottomTab::Xrefs => "xrefs",
        BottomTab::Bookmarks => "bookmarks",
        BottomTab::Patches => "patches",
        BottomTab::Log => "log",
        BottomTab::Console => "console",
    }
}

fn modal_key(m: &ActiveModal) -> &'static str {
    match m {
        ActiveModal::None => "none",
        ActiveModal::GoTo => "goto",
        ActiveModal::Xrefs(_) => "xrefs",
        ActiveModal::Rename(_) => "rename",
        ActiveModal::Comment(_) => "comment",
        ActiveModal::Retype(_) => "retype",
        ActiveModal::AddStruct => "addstruct",
        ActiveModal::AobScan => "aob",
        ActiveModal::TextSearch => "text",
        ActiveModal::CommandPalette => "palette",
        ActiveModal::PatchBytes(_) => "patch",
        ActiveModal::SigMaker(_) => "sigmaker",
        ActiveModal::Update => "update",
        ActiveModal::ErrorReport { .. } => "error",
    }
}

fn format_hex_va(va: u64) -> String {
    format!("0x{va:X}")
}

fn resolve_address_value(ws: &VoidWorkspace, val: &Value) -> Result<u64, BridgeError> {
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    let Some(s) = val.as_str() else {
        return Err(BridgeError::new(
            ERR_INVALID_PARAMS,
            "address must be an unsigned integer or string (hex, decimal, off:0x..., or symbol)",
        ));
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::new(ERR_INVALID_PARAMS, "address is empty"));
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16)
            .map_err(|_| BridgeError::new(ERR_INVALID_PARAMS, format!("invalid hex VA: '{s}'")));
    }
    if let Some(hex) = trimmed
        .strip_suffix('h')
        .or_else(|| trimmed.strip_suffix('H'))
        && !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return u64::from_str_radix(hex, 16)
            .map_err(|_| BridgeError::new(ERR_INVALID_PARAMS, format!("invalid hex VA: '{s}'")));
    }
    if let Some(rest) = trimmed
        .strip_prefix("off:")
        .or_else(|| trimmed.strip_prefix("file:"))
    {
        let r = rest.trim();
        let off = if let Some(h) = r.strip_prefix("0x").or_else(|| r.strip_prefix("0X")) {
            usize::from_str_radix(h, 16)
        } else {
            r.parse::<usize>()
        }
        .map_err(|_| {
            BridgeError::new(ERR_INVALID_PARAMS, format!("invalid file offset: '{s}'"))
        })?;
        let analysis = ws
            .state
            .analysis
            .as_ref()
            .ok_or_else(|| BridgeError::new(ERR_NO_BINARY, "No binary loaded"))?;
        return analysis.image.offset_to_va(off).ok_or_else(|| {
            BridgeError::new(
                ERR_INVALID_PARAMS,
                format!("file offset 0x{off:X} does not map to a virtual address"),
            )
        });
    }
    if trimmed.chars().all(|c| c.is_ascii_digit())
        && let Ok(dec) = trimmed.parse::<u64>()
    {
        return Ok(dec);
    }
    ws.resolve_goto_query(trimmed).ok_or_else(|| {
        BridgeError::new(
            ERR_INVALID_PARAMS,
            format!("unable to resolve address or symbol: '{s}'"),
        )
    })
}

fn annotation_counts(ann: &ProjectAnnotations) -> Value {
    let var_rename_count: usize = ann.var_renames.values().map(|m| m.len()).sum();
    let var_type_count: usize = ann.var_types.values().map(|m| m.len()).sum();
    let user_types = ann.types_db.entries.iter().filter(|e| !e.is_builtin).count();
    json!({
        "renames": ann.renames.len(),
        "comments": ann.comments.len(),
        "anterior_comments": ann.anterior_comments.len(),
        "func_prototypes": ann.func_prototypes.len(),
        "var_renames": var_rename_count,
        "var_types": var_type_count,
        "bookmarks": ann.bookmarks.len(),
        "bookmark_notes": ann.bookmark_notes.len(),
        "patches": ann.patches.len(),
        "types_total": ann.types_db.entries.len(),
        "types_user": user_types,
    })
}

fn snapshot_state(ws: &VoidWorkspace, include_console_tail: usize) -> Value {
    let s = &ws.state;
    let tail_count = include_console_tail.min(200);
    let console_tail: Vec<Value> = if tail_count == 0 {
        Vec::new()
    } else {
        let start = s.console_lines.len().saturating_sub(tail_count);
        s.console_lines[start..]
            .iter()
            .map(|l| {
                json!({
                    "is_cmd": l.is_cmd,
                    "is_err": l.is_err,
                    "text": l.text,
                })
            })
            .collect()
    };

    let selected_func_name = s
        .selected_func_va
        .and_then(|va| s.resolve_name_at_va(va));

    let (
        binary_loaded,
        binary_path,
        file_name,
        format,
        arch,
        image_base,
        entry_point,
        function_count,
        string_count,
        section_count,
    ) = if let Some(a) = &s.analysis {
        (
            true,
            Some(a.image.path.clone()),
            Some(a.image.file_name.clone()),
            Some(a.image.format.display_name().to_string()),
            Some(a.image.arch.display_name().to_string()),
            Some(a.image.image_base),
            Some(a.image.entry_point),
            a.functions.len(),
            a.strings.len(),
            a.image.sections.len(),
        )
    } else {
        (false, None, None, None, None, None, None, 0, 0, 0)
    };

    json!({
        "pid": std::process::id(),
        "version": APP_VERSION,
        "binary_loaded": binary_loaded,
        "is_analyzing": s.is_analyzing,
        "progress": s.progress.as_ref().map(|p| json!({
            "stage": format!("{:?}", p.stage),
            "percent": p.percent,
            "message": p.message,
            "functions_found": p.functions_found,
            "strings_found": p.strings_found,
            "xrefs_found": p.xrefs_found,
        })),
        "binary_path": binary_path,
        "file_name": file_name,
        "format": format,
        "arch": arch,
        "image_base": image_base,
        "image_base_hex": image_base.map(format_hex_va),
        "entry_point": entry_point,
        "entry_point_hex": entry_point.map(format_hex_va),
        "function_count": function_count,
        "string_count": string_count,
        "section_count": section_count,
        "view_mode": view_mode_key(s.view_mode),
        "sidebar_tab": sidebar_tab_key(s.sidebar_tab),
        "sidebar_filter": s.sidebar_filter.value,
        "bottom_tab": bottom_tab_key(s.bottom_tab),
        "show_sidebar": s.show_sidebar,
        "show_inspector": s.show_inspector,
        "show_bottom": s.show_bottom,
        "show_nav_band": s.show_nav_band,
        "theme": s.theme.cli_name(),
        "current_va": s.current_va,
        "current_va_hex": format_hex_va(s.current_va),
        "selected_func_va": s.selected_func_va,
        "selected_func_va_hex": s.selected_func_va.map(format_hex_va),
        "selected_func_name": selected_func_name,
        "modal": modal_key(&s.modal),
        "project_path": s.project_path,
        "dirty_project": s.dirty_project,
        "annotations": annotation_counts(&s.annotations),
        "status_banner": s.status_banner.as_ref().map(|(msg, is_err)| json!({
            "message": msg,
            "is_error": is_err,
        })),
        "console_tail": console_tail,
    })
}

pub fn dispatch_workspace_command(
    ws: &mut VoidWorkspace,
    method: &str,
    params: &Value,
    cx: &mut Context<VoidWorkspace>,
) -> BridgeReply {
    match method {
        "status" => {
            let (binary_loaded, binary_path, file_name) = match &ws.state.analysis {
                Some(a) => (
                    true,
                    Some(a.image.path.clone()),
                    Some(a.image.file_name.clone()),
                ),
                None => (false, None, None),
            };
            Ok(json!({
                "binary_loaded": binary_loaded,
                "is_analyzing": ws.state.is_analyzing,
                "binary_path": binary_path,
                "file_name": file_name,
                "view_mode": view_mode_key(ws.state.view_mode),
                "current_va": ws.state.current_va,
                "current_va_hex": format_hex_va(ws.state.current_va),
            }))
        }

        "get_state" => {
            let tail = params
                .get("include_console_tail")
                .and_then(Value::as_u64)
                .unwrap_or(16) as usize;
            Ok(snapshot_state(ws, tail))
        }

        "open_binary" => {
            let Some(path) = params
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(BridgeError::new(
                    ERR_INVALID_PARAMS,
                    "open_binary requires a non-empty 'path' string",
                ));
            };
            if ws.state.is_analyzing {
                return Err(BridgeError::new(
                    ERR_BUSY,
                    "Another binary analysis is currently in progress",
                ));
            }
            if !Path::new(path).exists() {
                return Err(BridgeError::new(
                    ERR_INVALID_PARAMS,
                    format!("Binary path does not exist: {path}"),
                ));
            }
            ws.start_loading_binary(path.to_string(), cx);
            Ok(json!({
                "started": true,
                "path": path,
                "is_analyzing": ws.state.is_analyzing,
            }))
        }

        "jump_to_va" => {
            let addr_val = params
                .get("address")
                .or_else(|| params.get("va"))
                .ok_or_else(|| {
                    BridgeError::new(ERR_INVALID_PARAMS, "jump_to_va requires 'address'")
                })?;
            if ws.state.analysis.is_none() {
                return Err(BridgeError::new(ERR_NO_BINARY, "No binary loaded"));
            }
            let va = resolve_address_value(ws, addr_val)?;
            let push_history = params
                .get("push_history")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            ws.jump_to_va(va, push_history, cx);
            Ok(json!({
                "va": va,
                "va_hex": format_hex_va(va),
                "selected_func_va": ws.state.selected_func_va,
                "selected_func_va_hex": ws.state.selected_func_va.map(format_hex_va),
                "view_mode": view_mode_key(ws.state.view_mode),
            }))
        }

        "set_view" => {
            if let Some(v_val) = params.get("view").filter(|v| !v.is_null()) {
                let Some(v_str) = v_val.as_str() else {
                    return Err(BridgeError::new(
                        ERR_INVALID_PARAMS,
                        "'view' must be a string",
                    ));
                };
                let mode = parse_view_mode(v_str).ok_or_else(|| {
                    BridgeError::new(
                        ERR_INVALID_PARAMS,
                        format!(
                            "unknown view '{v_str}' (expected: overview, split, disasm, decompile, graph, callgraph, hex, types)"
                        ),
                    )
                })?;
                ws.state.view_mode = mode;
            }
            if let Some(b) = params.get("show_sidebar").and_then(Value::as_bool) {
                ws.state.show_sidebar = b;
            }
            if let Some(b) = params.get("show_inspector").and_then(Value::as_bool) {
                ws.state.show_inspector = b;
            }
            if let Some(b) = params.get("show_bottom").and_then(Value::as_bool) {
                ws.state.show_bottom = b;
            }
            if let Some(th_val) = params.get("theme").filter(|v| !v.is_null()) {
                let Some(th_str) = th_val.as_str() else {
                    return Err(BridgeError::new(
                        ERR_INVALID_PARAMS,
                        "'theme' must be a string",
                    ));
                };
                let tid = ThemeId::from_cli(th_str).ok_or_else(|| {
                    BridgeError::new(
                        ERR_INVALID_PARAMS,
                        format!("unknown theme '{th_str}' (expected: carbon, ida, binja)"),
                    )
                })?;
                ws.set_theme(tid, cx);
            } else {
                cx.notify();
            }
            Ok(json!({
                "view_mode": view_mode_key(ws.state.view_mode),
                "show_sidebar": ws.state.show_sidebar,
                "show_inspector": ws.state.show_inspector,
                "show_bottom": ws.state.show_bottom,
                "theme": ws.state.theme.cli_name(),
            }))
        }

        "set_sidebar_tab" => {
            let tab_str = params
                .get("tab")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    BridgeError::new(ERR_INVALID_PARAMS, "set_sidebar_tab requires 'tab' string")
                })?;
            let tab = parse_sidebar_tab(tab_str).ok_or_else(|| {
                BridgeError::new(
                    ERR_INVALID_PARAMS,
                    format!(
                        "unknown sidebar tab '{tab_str}' (expected: functions, exports, imports, strings, sections, types, names)"
                    ),
                )
            })?;
            ws.state.sidebar_tab = tab;
            ws.state.show_sidebar = true;
            if let Some(filter) = params.get("filter").and_then(Value::as_str) {
                ws.state.sidebar_filter.set_value(filter.to_string());
                ws.state.recompute_sidebar_filter();
            }
            cx.notify();
            Ok(json!({
                "sidebar_tab": sidebar_tab_key(ws.state.sidebar_tab),
                "show_sidebar": ws.state.show_sidebar,
                "filter": ws.state.sidebar_filter.value,
            }))
        }

        "set_drawer_tab" => {
            let tab_str = params
                .get("tab")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    BridgeError::new(ERR_INVALID_PARAMS, "set_drawer_tab requires 'tab' string")
                })?;
            let tab = parse_bottom_tab(tab_str).ok_or_else(|| {
                BridgeError::new(
                    ERR_INVALID_PARAMS,
                    format!(
                        "unknown drawer tab '{tab_str}' (expected: search, xrefs, bookmarks, patches, log, console)"
                    ),
                )
            })?;
            let open = params
                .get("open")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            ws.state.bottom_tab = tab;
            ws.state.show_bottom = open;
            cx.notify();
            Ok(json!({
                "bottom_tab": bottom_tab_key(ws.state.bottom_tab),
                "show_bottom": ws.state.show_bottom,
            }))
        }

        "select_function" => {
            let addr_val = params
                .get("address")
                .or_else(|| params.get("va"))
                .ok_or_else(|| {
                    BridgeError::new(ERR_INVALID_PARAMS, "select_function requires 'address'")
                })?;
            let Some(analysis) = ws.state.analysis.clone() else {
                return Err(BridgeError::new(ERR_NO_BINARY, "No binary loaded"));
            };
            let va = resolve_address_value(ws, addr_val)?;
            let func = analysis.function_at(va).cloned().ok_or_else(|| {
                BridgeError::new(
                    ERR_INVALID_PARAMS,
                    format!("No function contains address 0x{va:X}"),
                )
            })?;
            if let Some(v_str) = params.get("switch_view").and_then(Value::as_str) {
                let mode = parse_view_mode(v_str).ok_or_else(|| {
                    BridgeError::new(ERR_INVALID_PARAMS, format!("unknown view '{v_str}'"))
                })?;
                ws.state.view_mode = mode;
            }
            ws.jump_to_va(func.va, true, cx);
            let name = ws.state.display_func_name(&func).to_string();
            Ok(json!({
                "func_va": func.va,
                "func_va_hex": format_hex_va(func.va),
                "name": name,
                "size": func.size,
                "view_mode": view_mode_key(ws.state.view_mode),
            }))
        }

        "show_modal" => {
            let modal_str = params
                .get("modal")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    BridgeError::new(ERR_INVALID_PARAMS, "show_modal requires 'modal' string")
                })?;
            let explicit_va = match params.get("va").or_else(|| params.get("address")) {
                Some(v) if !v.is_null() => Some(resolve_address_value(ws, v)?),
                _ => None,
            };
            let func_default = ws.state.selected_func_va.unwrap_or(ws.state.current_va);
            let cur_default = ws.state.current_va;

            let resolved = match modal_str.trim().to_ascii_lowercase().as_str() {
                "none" | "close" => ActiveModal::None,
                "palette" | "command" => ActiveModal::CommandPalette,
                "goto" => ActiveModal::GoTo,
                "aob" => ActiveModal::AobScan,
                "text" => ActiveModal::TextSearch,
                "xrefs" | "xref" => ActiveModal::Xrefs(explicit_va.unwrap_or(cur_default)),
                "rename" => ActiveModal::Rename(explicit_va.unwrap_or(func_default)),
                "comment" => ActiveModal::Comment(explicit_va.unwrap_or(cur_default)),
                "retype" | "proto" => ActiveModal::Retype(explicit_va.unwrap_or(func_default)),
                "patch" => ActiveModal::PatchBytes(explicit_va.unwrap_or(cur_default)),
                "sigmaker" | "sig" => {
                    let target = explicit_va.unwrap_or(cur_default);
                    ws.compute_sigmaker(target);
                    ActiveModal::SigMaker(target)
                }
                "addstruct" | "struct" => ActiveModal::AddStruct,
                "update" | "updates" => ActiveModal::Update,
                other => {
                    return Err(BridgeError::new(
                        ERR_INVALID_PARAMS,
                        format!(
                            "unknown modal '{other}' (expected: none, palette, goto, aob, text, xrefs, rename, comment, retype, patch, sigmaker, addstruct, update)"
                        ),
                    ));
                }
            };

            ws.state.active_menu = ActiveMenu::None;
            let prefill = match &resolved {
                ActiveModal::Rename(va) => ws
                    .state
                    .annotations
                    .renames
                    .get(va)
                    .cloned()
                    .or_else(|| ws.state.resolve_name_at_va(*va))
                    .unwrap_or_default(),
                ActiveModal::Comment(va) => ws
                    .state
                    .annotations
                    .comments
                    .get(va)
                    .cloned()
                    .unwrap_or_default(),
                ActiveModal::Retype(va) => ws.state.function_prototype(*va),
                ActiveModal::AddStruct => {
                    "struct CustomCtx { uint32_t magic; uint32_t flags; void* data; };".to_string()
                }
                ActiveModal::AobScan => ws.state.aob_input.value.clone(),
                _ => String::new(),
            };
            ws.state.modal_input.placeholder = modal_placeholder_for(
                &resolved,
                ws.state.analysis.as_ref().map(|a| &a.image.arch),
            );
            ws.state.modal_input.set_value(prefill);
            ws.state.modal_selected_idx = 0;
            let target_va = match &resolved {
                ActiveModal::Xrefs(va)
                | ActiveModal::Rename(va)
                | ActiveModal::Comment(va)
                | ActiveModal::Retype(va)
                | ActiveModal::PatchBytes(va)
                | ActiveModal::SigMaker(va) => Some(*va),
                _ => None,
            };
            let key = modal_key(&resolved);
            ws.state.modal = resolved;
            cx.notify();
            Ok(json!({
                "modal": key,
                "va": target_va,
                "va_hex": target_va.map(format_hex_va),
            }))
        }

        "execute_console" => {
            let cmd_raw = params
                .get("command")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    BridgeError::new(
                        ERR_INVALID_PARAMS,
                        "execute_console requires a non-empty 'command' string",
                    )
                })?;
            let verb = cmd_raw
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(verb.as_str(), "saveas" | "export_h") {
                return Err(BridgeError::new(
                    ERR_INTERACTIVE_REJECTED,
                    format!(
                        "Console command '{verb}' opens a blocking native file dialog and is rejected over MCP IPC; use 'save_project' or 'export_c_header' with an explicit path."
                    ),
                ));
            }
            let before_len = ws.state.console_lines.len();
            ws.execute_console_command(cmd_raw, cx);
            let cleared = verb == "clear";
            let output_lines: Vec<Value> = if cleared {
                Vec::new()
            } else {
                // Skip the echoed `> command` line if history wasn't trimmed below `before_len`.
                let start = if ws.state.console_lines.len() > before_len {
                    (before_len + 1).min(ws.state.console_lines.len())
                } else {
                    ws.state.console_lines.len().saturating_sub(16)
                };
                ws.state.console_lines[start..]
                    .iter()
                    .map(|l| {
                        json!({
                            "is_err": l.is_err,
                            "text": l.text,
                        })
                    })
                    .collect()
            };
            Ok(json!({
                "command": cmd_raw,
                "cleared": cleared,
                "output_lines": output_lines,
            }))
        }

        "export_annotations" => {
            let ann_json = serde_json::to_value(&ws.state.annotations).map_err(|e| {
                BridgeError::new(
                    ERR_INTERNAL,
                    format!("failed to serialize annotations: {e}"),
                )
            })?;
            let binary_path = ws
                .state
                .analysis
                .as_ref()
                .map(|a| a.image.path.clone())
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| ws.state.annotations.binary_path.clone());
            Ok(json!({
                "binary_path": binary_path,
                "project_path": ws.state.project_path,
                "dirty_project": ws.state.dirty_project,
                "counts": annotation_counts(&ws.state.annotations),
                "annotations": ann_json,
            }))
        }

        "import_annotations" => {
            let ann_val = params.get("annotations").ok_or_else(|| {
                BridgeError::new(
                    ERR_INVALID_PARAMS,
                    "import_annotations requires 'annotations' object",
                )
            })?;
            let mut incoming: ProjectAnnotations =
                serde_json::from_value(ann_val.clone()).map_err(|e| {
                    BridgeError::new(
                        ERR_INVALID_PARAMS,
                        format!("invalid ProjectAnnotations payload: {e}"),
                    )
                })?;
            let mode = params
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("merge")
                .trim()
                .to_ascii_lowercase();
            if mode != "merge" && mode != "replace" {
                return Err(BridgeError::new(
                    ERR_INVALID_PARAMS,
                    format!("invalid mode '{mode}' (expected 'merge' or 'replace')"),
                ));
            }

            let prev_patches = ws.state.annotations.patches.clone();
            if mode == "replace" {
                if incoming.binary_path.is_empty() {
                    incoming.binary_path = ws
                        .state
                        .analysis
                        .as_ref()
                        .map(|a| a.image.path.clone())
                        .unwrap_or_else(|| ws.state.annotations.binary_path.clone());
                }
                ws.state.annotations = incoming;
                ws.state.undo_stack.clear();
                ws.state.redo_stack.clear();
            } else {
                let dst = &mut ws.state.annotations;
                if dst.binary_path.is_empty() && !incoming.binary_path.is_empty() {
                    dst.binary_path = incoming.binary_path;
                }
                for (va, name) in incoming.renames {
                    dst.renames.insert(va, name);
                }
                for (va, comment) in incoming.comments {
                    dst.comments.insert(va, comment);
                }
                for (va, ant) in incoming.anterior_comments {
                    dst.anterior_comments.insert(va, ant);
                }
                for va in incoming.bookmarks {
                    if !dst.bookmarks.contains(&va) {
                        dst.bookmarks.push(va);
                    }
                }
                for (va, note) in incoming.bookmark_notes {
                    dst.bookmark_notes.insert(va, note);
                }
                for (va, proto) in incoming.func_prototypes {
                    dst.func_prototypes.insert(va, proto);
                }
                for (fva, map) in incoming.var_renames {
                    let entry = dst.var_renames.entry(fva).or_default();
                    for (k, v) in map {
                        entry.insert(k, v);
                    }
                }
                for (fva, map) in incoming.var_types {
                    let entry = dst.var_types.entry(fva).or_default();
                    for (k, v) in map {
                        entry.insert(k, v);
                    }
                }
                for patch in incoming.patches {
                    if !dst.patches.contains(&patch) {
                        dst.patches.push(patch);
                    }
                }
                for entry in incoming.types_db.entries {
                    if !entry.is_builtin || dst.types_db.get(&entry.name).is_none() {
                        dst.types_db.upsert(entry);
                    }
                }
            }

            ws.state.annotations.types_db.rebuild_index();
            ws.state.custom_prototypes = ws.state.annotations.func_prototypes.clone();
            ws.state.decompile_cache.clear();
            ws.state.sync_local_types_from_db();
            ws.state.recompute_sidebar_filter();

            let patches_changed = prev_patches != ws.state.annotations.patches;
            if patches_changed && ws.state.analysis.is_some() {
                ws.reapply_live_patches_for_va(ws.state.current_va);
            } else if let Some(fva) = ws.state.selected_func_va {
                ws.state.build_disasm_rows_for_func(fva);
                ws.ensure_decompiled(fva);
            }

            ws.state.dirty_project = true;
            ws.set_status(
                format!("Synced annotations from MCP ({mode})"),
                false,
                cx,
            );
            Ok(json!({
                "mode": mode,
                "patches_reapplied": patches_changed && ws.state.analysis.is_some(),
                "counts": annotation_counts(&ws.state.annotations),
            }))
        }

        "apply_patch" => {
            let addr_val = params
                .get("va")
                .or_else(|| params.get("address"))
                .ok_or_else(|| {
                    BridgeError::new(ERR_INVALID_PARAMS, "apply_patch requires 'va' (or 'address')")
                })?;
            if ws.state.analysis.is_none() {
                return Err(BridgeError::new(ERR_NO_BINARY, "No binary loaded"));
            }
            let va = resolve_address_value(ws, addr_val)?;

            let hex_opt = params.get("bytes_hex").and_then(Value::as_str);
            let b64_opt = params.get("bytes_base64").and_then(Value::as_str);
            let patched = match (hex_opt, b64_opt) {
                (Some(_), Some(_)) => {
                    return Err(BridgeError::new(
                        ERR_INVALID_PARAMS,
                        "Specify either 'bytes_hex' or 'bytes_base64', not both",
                    ));
                }
                (Some(h), None) => decode_hex_bytes(h)
                    .map_err(|e| BridgeError::new(ERR_INVALID_PARAMS, e))?,
                (None, Some(b)) => decode_base64(b)
                    .map_err(|e| BridgeError::new(ERR_INVALID_PARAMS, e))?,
                (None, None) => {
                    return Err(BridgeError::new(
                        ERR_INVALID_PARAMS,
                        "apply_patch requires 'bytes_hex' or 'bytes_base64'",
                    ));
                }
            };
            if patched.len() > MAX_PATCH_BYTES {
                return Err(BridgeError::new(
                    ERR_INVALID_PARAMS,
                    format!(
                        "patch length {} exceeds maximum of {MAX_PATCH_BYTES} bytes",
                        patched.len()
                    ),
                ));
            }
            let note = params
                .get("note")
                .and_then(Value::as_str)
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty());

            let orig = {
                let analysis = ws
                    .state
                    .analysis
                    .as_ref()
                    .ok_or_else(|| BridgeError::new(ERR_NO_BINARY, "No binary loaded"))?;
                analysis
                    .image
                    .read_bytes(va, patched.len())
                    .ok_or_else(|| {
                        BridgeError::new(
                            ERR_INVALID_PARAMS,
                            format!(
                                "Cannot patch {} byte(s) @ 0x{va:X}: address unmapped or out of bounds",
                                patched.len()
                            ),
                        )
                    })?
                    .to_vec()
            };

            let original_hex = encode_hex_lower(&orig);
            let patched_hex = encode_hex_lower(&patched);
            let patch_len = patched.len();
            let patch = BytePatch {
                va,
                original: orig,
                patched,
                note,
            };
            ws.state.annotations.push_patch(patch.clone());
            ws.state.undo_stack.push(UndoAction::PatchAdded { patch });
            ws.state.redo_stack.clear();
            ws.state.dirty_project = true;
            ws.reapply_live_patches_for_va(va);
            ws.set_status(
                format!("Patched {patch_len} byte(s) @ {}", theme::format_va(va, true)),
                false,
                cx,
            );
            Ok(json!({
                "va": va,
                "va_hex": format_hex_va(va),
                "length": patch_len,
                "original_hex": original_hex,
                "patched_hex": patched_hex,
                "patch_count": ws.state.annotations.patches.len(),
            }))
        }

        "save_project" => {
            let Some(analysis) = &ws.state.analysis else {
                return Err(BridgeError::new(ERR_NO_BINARY, "No binary loaded"));
            };
            let explicit_path = params
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            let target = explicit_path
                .or_else(|| ws.state.project_path.as_ref().map(PathBuf::from))
                .ok_or_else(|| {
                    BridgeError::new(
                        ERR_INVALID_PARAMS,
                        "No project path set; provide an explicit 'path' parameter",
                    )
                })?;
            if ws.state.annotations.binary_path.is_empty() {
                ws.state.annotations.binary_path = analysis.image.path.clone();
            }
            save_project(&target, &ws.state.annotations)
                .map_err(|e| BridgeError::new(ERR_INTERNAL, format!("save_project failed: {e}")))?;
            let saved_str = target.to_string_lossy().into_owned();
            ws.state.project_path = Some(saved_str.clone());
            ws.state.dirty_project = false;
            ws.set_status(format!("Saved {saved_str}"), false, cx);
            Ok(json!({
                "saved": true,
                "path": saved_str,
                "counts": annotation_counts(&ws.state.annotations),
            }))
        }

        "load_project" => {
            let path_str = params
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    BridgeError::new(
                        ERR_INVALID_PARAMS,
                        "load_project requires a non-empty 'path' string",
                    )
                })?;
            let path = Path::new(path_str);
            let proj = load_project(path)
                .map_err(|e| BridgeError::new(ERR_INTERNAL, format!("load_project failed: {e}")))?;

            if ws.state.analysis.is_none()
                && !proj.binary_path.is_empty()
                && Path::new(&proj.binary_path).exists()
            {
                let bin_path = proj.binary_path.clone();
                let counts = annotation_counts(&proj);
                ws.state.pending_project_to_load = Some((path_str.to_string(), proj));
                ws.start_loading_binary(bin_path.clone(), cx);
                return Ok(json!({
                    "loaded": true,
                    "path": path_str,
                    "loading_binary": true,
                    "binary_path": bin_path,
                    "mismatch_warning": Value::Null,
                    "counts": counts,
                }));
            }

            let mismatch_warn = ws.state.analysis.as_ref().and_then(|a| {
                if !proj.binary_path.is_empty()
                    && !proj.binary_path.eq_ignore_ascii_case(&a.image.path)
                {
                    let p_name = Path::new(&proj.binary_path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&proj.binary_path);
                    Some(format!(
                        "Project targets {p_name}, current binary is {}",
                        a.image.file_name
                    ))
                } else {
                    None
                }
            });

            let had_patches = !ws.state.annotations.patches.is_empty();
            ws.state.undo_stack.clear();
            ws.state.redo_stack.clear();
            ws.state.custom_prototypes = proj.func_prototypes.clone();
            ws.state.annotations = proj;
            ws.state.annotations.types_db.rebuild_index();
            ws.state.project_path = Some(path_str.to_string());
            ws.state.dirty_project = false;
            ws.state.decompile_cache.clear();
            ws.state.sync_local_types_from_db();
            ws.state.recompute_sidebar_filter();

            if (had_patches || !ws.state.annotations.patches.is_empty())
                && ws.state.analysis.is_some()
            {
                ws.reapply_live_patches_for_va(ws.state.current_va);
            } else if let Some(fva) = ws.state.selected_func_va {
                ws.state.build_disasm_rows_for_func(fva);
                ws.ensure_decompiled(fva);
            }

            let bin_path = ws.state.annotations.binary_path.clone();
            let counts = annotation_counts(&ws.state.annotations);
            if let Some(ref warn) = mismatch_warn {
                ws.set_status(format!("Loaded {path_str} ({warn})"), true, cx);
            } else {
                ws.set_status(format!("Loaded {path_str}"), false, cx);
            }
            Ok(json!({
                "loaded": true,
                "path": path_str,
                "loading_binary": false,
                "binary_path": bin_path,
                "mismatch_warning": mismatch_warn,
                "counts": counts,
            }))
        }

        unknown => Err(BridgeError::new(
            ERR_METHOD_NOT_FOUND,
            format!("Unknown GUI bridge method: '{unknown}'"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send_raw_line(port: u16, line: &str) -> Value {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect bridge");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(line.as_bytes()).unwrap();
        if !line.ends_with('\n') {
            stream.write_all(b"\n").unwrap();
        }
        stream.flush().unwrap();
        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        reader.read_line(&mut resp).unwrap();
        serde_json::from_str(&resp).expect("valid JSON reply")
    }

    #[test]
    fn ct_eq_checks_exact_and_different_lengths() {
        assert!(ct_eq(b"abcdef0123456789", b"abcdef0123456789"));
        assert!(!ct_eq(b"abcdef0123456780", b"abcdef0123456789"));
        assert!(!ct_eq(b"abcdef", b"abcdef0123456789"));
        assert!(!ct_eq(b"abcdef012345678900", b"abcdef0123456789"));
        assert!(!ct_eq(b"", b"a"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn hex_and_base64_decoders_validate_inputs() {
        assert_eq!(decode_hex_bytes("90 90 c3").unwrap(), vec![0x90, 0x90, 0xC3]);
        assert_eq!(decode_hex_bytes("0x48, 0x89; 0xE5").unwrap(), vec![0x48, 0x89, 0xE5]);
        assert_eq!(decode_hex_bytes("9090C3").unwrap(), vec![0x90, 0x90, 0xC3]);
        assert_eq!(decode_hex_bytes("0xDEADBEEF").unwrap(), vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(decode_hex_bytes("").is_err());
        assert!(decode_hex_bytes("909").is_err());
        assert!(decode_hex_bytes("ZZ").is_err());
        assert!(decode_hex_bytes("123 45").is_err());

        assert_eq!(decode_base64("kJDD").unwrap(), vec![0x90, 0x90, 0xC3]);
        assert_eq!(decode_base64("S G V s b G 8 =").unwrap(), b"Hello".to_vec());
        assert_eq!(decode_base64("QUI=").unwrap(), b"AB".to_vec());
        assert_eq!(decode_base64("QQ==").unwrap(), b"A".to_vec());
        assert!(decode_base64("").is_err());
        assert!(decode_base64("abc").is_err());
        assert!(decode_base64("Q=Q=").is_err());
        assert!(decode_base64("!!!!").is_err());
    }

    #[test]
    fn process_liveness_reports_self_alive_and_zero_dead() {
        assert!(is_process_alive(std::process::id()));
        assert!(!is_process_alive(0));
    }

    #[test]
    fn descriptor_atomic_write_and_conditional_cleanup_respects_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp_bridge.json");

        let d1 = BridgeDescriptor {
            pid: std::process::id(),
            port: 40001,
            token: "a".repeat(64),
            version: "0.3.0".to_string(),
            started_unix: 100,
        };
        let d2 = BridgeDescriptor {
            pid: std::process::id(),
            port: 40002,
            token: "b".repeat(64),
            version: "0.3.0".to_string(),
            started_unix: 200,
        };

        write_descriptor_atomic(&path, &d1).unwrap();
        write_descriptor_atomic(&path, &d2).unwrap();

        // Owner 1 must NOT delete Owner 2's descriptor
        assert!(!remove_descriptor_if_owned(&path, d1.pid, &d1.token));
        assert!(path.exists());

        // Different PID with same token must NOT delete
        assert!(!remove_descriptor_if_owned(&path, d2.pid.wrapping_add(1), &d2.token));
        assert!(path.exists());

        // True owner deletes cleanly
        assert!(remove_descriptor_if_owned(&path, d2.pid, &d2.token));
        assert!(!path.exists());
    }

    #[test]
    fn stale_dead_pid_and_corrupt_descriptors_are_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp_bridge.json");

        // Corrupt JSON is pruned
        fs::write(&path, "{not-valid-json").unwrap();
        assert!(prune_stale_descriptor(&path));
        assert!(!path.exists());

        // Dead PID (0 is never alive) is pruned
        let dead = BridgeDescriptor {
            pid: 0,
            port: 45555,
            token: "0".repeat(64),
            version: "0.3.0".to_string(),
            started_unix: 1,
        };
        write_descriptor_atomic(&path, &dead).unwrap();
        assert!(prune_stale_descriptor(&path));
        assert!(!path.exists());

        // Own live PID is preserved
        let alive = BridgeDescriptor {
            pid: std::process::id(),
            port: 45556,
            token: "f".repeat(64),
            version: "0.3.0".to_string(),
            started_unix: 2,
        };
        write_descriptor_atomic(&path, &alive).unwrap();
        assert!(!prune_stale_descriptor(&path));
        assert!(path.exists());
    }

    #[test]
    fn tcp_bridge_enforces_token_framing_and_cleans_up_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let desc_path = dir.path().join("mcp_bridge.json");

        let (handle, cmd_rx) = McpBridgeHandle::start_at(desc_path.clone()).expect("start bridge");
        assert!(desc_path.exists());

        let disk_desc: BridgeDescriptor =
            serde_json::from_str(&fs::read_to_string(&desc_path).unwrap()).unwrap();
        assert_eq!(disk_desc.pid, std::process::id());
        assert_eq!(disk_desc.token.len(), 64);
        assert!(disk_desc.token.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(disk_desc.port, handle.descriptor().port);

        // Mock GPUI dispatch consumer
        let worker = thread::spawn(move || {
            while let Ok(cmd) = cmd_rx.recv() {
                let res = match cmd.method.as_str() {
                    "status" => Ok(json!({ "binary_loaded": false, "is_analyzing": false })),
                    "echo" => Ok(cmd.params),
                    other => Err(BridgeError::new(
                        ERR_METHOD_NOT_FOUND,
                        format!("unknown: {other}"),
                    )),
                };
                let _ = cmd.reply_tx.send(res);
            }
        });

        let port = disk_desc.port;
        let tok = disk_desc.token.clone();

        // 1. Missing auth token -> -32001
        let r = send_raw_line(
            port,
            r#"{"jsonrpc":"2.0","id":1,"method":"status","params":{}}"#,
        );
        assert_eq!(r["error"]["code"], ERR_UNAUTHORIZED);

        // 2. Wrong auth token -> -32001
        let bad_tok = "0".repeat(64);
        let r = send_raw_line(
            port,
            &format!(r#"{{"jsonrpc":"2.0","id":2,"auth":"{bad_tok}","method":"status"}}"#),
        );
        assert_eq!(r["error"]["code"], ERR_UNAUTHORIZED);

        // 3. Invalid JSON -> -32700
        let r = send_raw_line(port, "{bad json");
        assert_eq!(r["error"]["code"], ERR_PARSE);

        // 4. Wrong jsonrpc version -> -32600
        let r = send_raw_line(
            port,
            &format!(r#"{{"jsonrpc":"1.0","id":3,"auth":"{tok}","method":"status"}}"#),
        );
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST);

        // 5. Valid multi-request persistent connection (status enriches pid/port/version + echo)
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());

        writeln!(
            stream,
            r#"{{"jsonrpc":"2.0","id":10,"auth":"{tok}","method":"status"}}"#
        )
        .unwrap();
        writeln!(
            stream,
            r#"{{"jsonrpc":"2.0","id":"req-11","auth":"{tok}","method":"echo","params":{{"va":"0x140001000"}}}}"#
        )
        .unwrap();
        stream.flush().unwrap();

        let mut line1 = String::new();
        reader.read_line(&mut line1).unwrap();
        let v1: Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(v1["id"], 10);
        assert_eq!(v1["result"]["connected"], true);
        assert_eq!(v1["result"]["pid"], std::process::id());
        assert_eq!(v1["result"]["port"], port);

        let mut line2 = String::new();
        reader.read_line(&mut line2).unwrap();
        let v2: Value = serde_json::from_str(&line2).unwrap();
        assert_eq!(v2["id"], "req-11");
        assert_eq!(v2["result"]["va"], "0x140001000");

        drop(reader);
        drop(stream);

        // 6. Shutdown deletes descriptor & disconnects cmd channel cleanly
        handle.shutdown();
        assert!(!desc_path.exists());
        worker.join().unwrap();
    }
}
