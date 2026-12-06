#![allow(dead_code)]

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
}

impl RecordedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

#[derive(Debug, Clone)]
pub enum MockResponse {
    Full {
        status: u16,
        reason: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Truncated {
        declared_length: usize,
        partial_body: Vec<u8>,
    },
    Stall {
        duration: Duration,
    },
}

impl MockResponse {
    pub fn ok_json(body: impl Into<String>) -> Self {
        Self::Full {
            status: 200,
            reason: "OK".to_string(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.into().into_bytes(),
        }
    }

    pub fn ok_text(body: impl Into<String>) -> Self {
        Self::Full {
            status: 200,
            reason: "OK".to_string(),
            headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
            body: body.into().into_bytes(),
        }
    }

    pub fn ok_bytes(body: Vec<u8>) -> Self {
        Self::Full {
            status: 200,
            reason: "OK".to_string(),
            headers: vec![("Content-Type".into(), "application/octet-stream".into())],
            body,
        }
    }

    pub fn status(
        status: u16,
        reason: &str,
        headers: Vec<(&str, &str)>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self::Full {
            status,
            reason: reason.to_string(),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.into(),
        }
    }

    pub fn redirect(location: impl Into<String>) -> Self {
        Self::Full {
            status: 302,
            reason: "Found".to_string(),
            headers: vec![("Location".into(), location.into())],
            body: Vec::new(),
        }
    }
}

type RouteHandler = Arc<dyn Fn(&RecordedRequest, usize) -> MockResponse + Send + Sync>;

pub struct MockHttpServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: Option<JoinHandle<()>>,
}

impl MockHttpServer {
    pub fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest, usize) -> MockResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTP listener");
        let addr = listener.local_addr().expect("mock listener local_addr");
        listener
            .set_nonblocking(false)
            .expect("set_nonblocking false");

        let shutdown = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::<RecordedRequest>::new()));
        let counter = Arc::new(AtomicUsize::new(0));
        let handler: RouteHandler = Arc::new(handler);

        let shutdown_bg = Arc::clone(&shutdown);
        let requests_bg = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if shutdown_bg.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else {
                    continue;
                };
                if shutdown_bg.load(Ordering::SeqCst) {
                    break;
                }
                let handler = Arc::clone(&handler);
                let requests = Arc::clone(&requests_bg);
                let counter = Arc::clone(&counter);
                thread::spawn(move || {
                    handle_connection(stream, &handler, &requests, &counter);
                });
            }
        });

        Self {
            addr,
            shutdown,
            requests,
            handle: Some(handle),
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn count_requests_matching<P: Fn(&RecordedRequest) -> bool>(&self, pred: P) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| pred(r))
            .count()
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    handler: &RouteHandler,
    requests: &Arc<Mutex<Vec<RecordedRequest>>>,
    counter: &Arc<AtomicUsize>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();

    let mut headers = HashMap::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    if content_length > 0 && content_length <= 1024 * 1024 {
        let mut discard = vec![0u8; content_length];
        let _ = reader.read_exact(&mut discard);
    }

    let req = RecordedRequest {
        method,
        path,
        headers,
    };
    let seq = counter.fetch_add(1, Ordering::SeqCst);
    requests.lock().unwrap().push(req.clone());

    let resp = handler(&req, seq);
    match resp {
        MockResponse::Full {
            status,
            reason,
            headers: resp_headers,
            body,
        } => {
            let mut raw = format!("HTTP/1.1 {status} {reason}\r\n");
            let mut has_cl = false;
            for (k, v) in resp_headers {
                if k.eq_ignore_ascii_case("content-length") {
                    has_cl = true;
                }
                raw.push_str(&format!("{k}: {v}\r\n"));
            }
            if !has_cl {
                raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            raw.push_str("Connection: close\r\n\r\n");
            let _ = stream.write_all(raw.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
        MockResponse::Truncated {
            declared_length,
            partial_body,
        } => {
            let raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {declared_length}\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(raw.as_bytes());
            let _ = stream.write_all(&partial_body);
            let _ = stream.flush();
        }
        MockResponse::Stall { duration } => {
            thread::sleep(duration);
        }
    }
}

/// Build structurally valid minimal PE bytes (`MZ` + `e_lfanew` + `PE\0\0` + marker).
pub fn minimal_pe_bytes(marker: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x80 + marker.len()];
    buf[0] = b'M';
    buf[1] = b'Z';
    buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    buf[0x40..0x44].copy_from_slice(b"PE\0\0");
    buf[0x80..0x80 + marker.len()].copy_from_slice(marker);
    buf
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn sha1_and_sha256_hex(bytes: &[u8]) -> (String, String) {
    let tmp = tempfile::NamedTempFile::new().expect("create temp file for hashing");
    fs::write(tmp.path(), bytes).expect("write bytes for hashing");
    let (sha1, sha256) =
        velopack::misc::calculate_sha1_sha256(tmp.path()).expect("calculate sha1/sha256");
    (sha1.to_ascii_uppercase(), sha256.to_ascii_lowercase())
}

pub fn build_nuspec_xml(
    id: &str,
    version: &str,
    main_exe: &str,
    channel: &str,
    notes: &str,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2010/07/nuspec.xsd">
  <metadata>
    <id>{id}</id>
    <title>Void-Reverse</title>
    <description>Void-Reverse RE Workstation</description>
    <authors>Auric-Team</authors>
    <version>{version}</version>
    <channel>{channel}</channel>
    <mainExe>{main_exe}</mainExe>
    <os>win</os>
    <rid>win-x64</rid>
    <machineArchitecture>x64</machineArchitecture>
    <releaseNotes>{notes}</releaseNotes>
  </metadata>
</package>
"#
    )
}

pub fn build_nupkg_bytes(
    id: &str,
    version: &str,
    main_exe: &str,
    channel: &str,
    exe_bytes: &[u8],
    notes: &str,
) -> Vec<u8> {
    let nuspec = build_nuspec_xml(id, version, main_exe, channel, notes);
    let nuspec_name = format!("{id}.nuspec");
    let lib_exe = format!("lib/net45/{main_exe}");
    build_zip_bytes(&[
        (&nuspec_name, nuspec.as_bytes()),
        (&lib_exe, exe_bytes),
        ("lib/net45/README.txt", b"Void-Reverse package payload"),
    ])
}

pub fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for (name, data) in entries {
            writer
                .start_file(*name, SimpleFileOptions::default())
                .expect("start zip entry");
            writer.write_all(data).expect("write zip entry");
        }
        writer.finish().expect("finish zip");
    }
    cursor.into_inner()
}

pub fn build_zip_with_symlink(
    entries: &[(&str, &[u8])],
    symlink_name: &str,
    symlink_target: &str,
) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for (name, data) in entries {
            writer
                .start_file(*name, SimpleFileOptions::default())
                .expect("start zip entry");
            writer.write_all(data).expect("write zip entry");
        }
        writer
            .add_symlink(symlink_name, symlink_target, SimpleFileOptions::default())
            .expect("add symlink entry");
        writer.finish().expect("finish zip");
    }
    cursor.into_inner()
}

/// Compiles a tiny native Windows PE executable once per test process:
/// - `--sleep-ms <N>` (+ optional `--lock-file <path>`): holds open file handle, sleeps, exits 0.
/// - Otherwise: logs all command-line arguments (one per line) to `<exe_dir>/invoked_args.log`
///   and exits 0.
pub fn mock_native_exe_path() -> &'static Path {
    static EXE_PATH: OnceLock<PathBuf> = OnceLock::new();
    EXE_PATH.get_or_init(|| {
        let base = std::env::temp_dir().join(format!(
            "void_reverse_test_mock_exe_{}",
            std::process::id()
        ));
        fs::create_dir_all(&base).expect("create mock exe temp dir");
        let src = base.join("mock_tool.rs");
        let exe = base.join("mock_tool.exe");

        let code = r#"
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut sleep_ms: Option<u64> = None;
    let mut lock_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--sleep-ms" && i + 1 < args.len() {
            sleep_ms = args[i + 1].parse().ok();
            i += 2;
        } else if args[i] == "--lock-file" && i + 1 < args.len() {
            lock_file = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            i += 1;
        }
    }

    if let Some(ms) = sleep_ms {
        let _held = lock_file.as_ref().and_then(|p| OpenOptions::new().read(true).open(p).ok());
        thread::sleep(Duration::from_millis(ms));
        return;
    }

    if let Ok(self_exe) = env::current_exe() {
        if let Some(dir) = self_exe.parent() {
            let log_path = dir.join("invoked_args.log");
            let tmp_path = dir.join(format!("invoked_args.{}.tmp", std::process::id()));
            if let Ok(mut f) = OpenOptions::new().create(true).write(true).truncate(true).open(&tmp_path) {
                for arg in &args {
                    let _ = writeln!(f, "{arg}");
                }
                let _ = f.sync_all();
            }
            let _ = fs::rename(&tmp_path, &log_path);
        }
    }
}
"#;
        fs::write(&src, code).expect("write mock_tool.rs");
        let status = Command::new("rustc")
            .arg(&src)
            .arg("-O")
            .arg("-o")
            .arg(&exe)
            .status()
            .expect("invoke rustc to compile mock_tool.exe");
        assert!(status.success(), "rustc failed compiling mock_tool.exe");
        assert!(exe.is_file(), "mock_tool.exe not produced");
        exe
    })
}

/// Poll until `path` exists and is non-empty, or panic after timeout.
pub fn wait_for_file_text(path: &Path, timeout: Duration) -> String {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(text) = fs::read_to_string(path)
            && !text.is_empty()
        {
            return text;
        }
        if std::time::Instant::now() >= deadline {
            panic!("timed out waiting for file '{}'", path.display());
        }
        thread::sleep(Duration::from_millis(25));
    }
}

/// Create a synthetic Velopack installation root (`Update.exe`, `current/sq.version`,
/// `current/void-reverse.exe`, `packages/`, optional `.portable`) and return its locator config.
pub fn create_synthetic_velopack_root(
    root: &Path,
    installed_version: &str,
    channel: &str,
    portable: bool,
) -> velopack::locator::VelopackLocatorConfig {
    let current_dir = root.join("current");
    let packages_dir = root.join("packages");
    fs::create_dir_all(&current_dir).expect("create current dir");
    fs::create_dir_all(&packages_dir).expect("create packages dir");

    let update_exe = root.join("Update.exe");
    fs::copy(mock_native_exe_path(), &update_exe).expect("copy mock Update.exe");

    let app_exe = current_dir.join("void-reverse.exe");
    fs::write(&app_exe, minimal_pe_bytes(b"VOID-V1")).expect("write current app exe");

    let manifest_path = current_dir.join("sq.version");
    let nuspec = build_nuspec_xml(
        "VoidReverse",
        installed_version,
        "void-reverse.exe",
        channel,
        "Initial test version",
    );
    fs::write(&manifest_path, nuspec).expect("write sq.version");

    if portable {
        File::create(root.join(".portable")).expect("create .portable marker");
    }

    velopack::locator::VelopackLocatorConfig {
        RootAppDir: root.to_path_buf(),
        UpdateExePath: update_exe,
        PackagesDir: packages_dir,
        ManifestPath: manifest_path,
        CurrentBinaryDir: current_dir,
        IsPortable: portable,
    }
}
