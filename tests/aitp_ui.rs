//! `aitp ui` as a real process in a throwaway home: the request contract,
//! the one-time launch code, inspect-only reads, repair mode, the edit
//! baseline, the credential rules, the network actions and the redaction
//! sentinels. The platform opener is a script first on `PATH` that only
//! records the launch file's path (no browser is ever opened).
#![cfg(unix)]

use base64::Engine;
use ring::{aead, hkdf};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;
use common::{listener_on, loopback_listener};

const BINARY: &str = env!("CARGO_BIN_EXE_aitp");

// Distinct sentinels: none may appear in any response (except the session
// exchange, which returns the session), in the diagnostics, or in the
// program's output.
const STORED_KEY: &str = "SENTINEL-STORED-KEY-7f3a91";
const OTHER_KEY: &str = "SENTINEL-OTHER-KEY-55c2e0";
const PROXY_PASSWORD: &str = "SENTINELPROXYPW4411";
/// A page nonce (32 bytes, base64url).
const NONCE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// The exchange body for `code` and an issued `challenge`.
fn proof_body(code: &str, challenge: &str) -> Value {
    let normalized: String = code
        .chars()
        .filter(|c| *c != '-')
        .collect::<String>()
        .to_uppercase();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, normalized.as_bytes());
    let tag = ring::hmac::sign(
        &key,
        format!("aitp-ui-code\n{challenge}\n{NONCE}").as_bytes(),
    );
    json!({
        "nonce": NONCE,
        "challenge": challenge,
        "proof": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref()),
    })
}

struct Sandbox {
    _temporary: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    bin: PathBuf,
}

/// Variables of a developer shell that must not reach the program.
fn foreign_variable(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("AITP_")
        || [
            "CLAUDE_CONFIG_DIR",
            "ANTHROPIC_BASE_URL",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CODEX_HOME",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
        ]
        .contains(&upper.as_str())
}

impl Sandbox {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temporary.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let home = root.join("home");
        let bin = root.join("bin");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::copy(BINARY, bin.join("aitp")).unwrap();
        // The opener records the path it was given, nothing else.
        for opener in ["xdg-open", "open"] {
            let path = bin.join(opener);
            std::fs::write(
                &path,
                "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$UI_OPENED_LOG\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self {
            _temporary: temporary,
            root,
            home,
            bin,
        }
    }

    /// Replaces the opener scripts.
    fn set_opener(&self, script: &str) {
        for opener in ["xdg-open", "open"] {
            let path = self.bin.join(opener);
            let temporary = self.bin.join(format!(".{opener}.new"));
            std::fs::write(&temporary, script).unwrap();
            std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::rename(&temporary, &path).unwrap();
        }
    }

    fn aitp_dir(&self) -> PathBuf {
        self.home.join(".aitp")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(self.bin.join("aitp"));
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(foreign_variable) {
                command.env_remove(&name);
            }
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![self.bin.clone()];
        paths.extend(std::env::split_paths(&path));
        command
            .args(args)
            .current_dir(&self.root)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("AITP_SKIP_START", "1")
            .env("AITP_UPSTREAM_PROXY", "direct")
            // The page's back end serves the old layout (one service per
            // environment): a first init in a debug build keeps it instead
            // of creating the single service's registry.
            .env("AITP_TEST_OLD_LAYOUT", "1")
            .env("UI_OPENED_LOG", self.root.join("opened.log"))
            .env("PATH", std::env::join_paths(paths).unwrap())
            .stdin(Stdio::null());
        command
    }

    /// Exit code and all output.
    fn exit(&self, args: &[&str]) -> (Option<i32>, String) {
        let output = retry_busy(|| self.command(args).output());
        (
            output.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    }

    fn run(&self, args: &[&str]) -> String {
        let (code, text) = self.exit(args);
        assert_eq!(code, Some(0), "aitp {args:?}:\n{text}");
        text
    }

    fn init(&self, url: &str, key: &str) {
        self.run(&["init", "--base-url", url, "--api-key", key]);
    }

    fn store(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.aitp_dir().join("providers.json")).unwrap())
            .unwrap()
    }

    fn settings_token(&self) -> String {
        let settings: Value = serde_json::from_slice(
            &std::fs::read(self.home.join(".claude/settings.json")).unwrap(),
        )
        .unwrap();
        settings["env"]["CLAUDE_CODE_OAUTH_TOKEN"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// `aitp ui` (non-TTY, the launch file opened by the recording opener).
    fn ui(&self) -> Ui {
        self.ui_with(&[])
    }

    /// `aitp ui` with extra environment variables.
    fn ui_with(&self, env: &[(&str, String)]) -> Ui {
        let opened = self.root.join("opened.log");
        let _ = std::fs::remove_file(&opened);
        let mut child = retry_busy(|| {
            self.command(&["ui"])
                .envs(env.iter().map(|(name, value)| (name, value)))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        });
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let out = Arc::new(Mutex::new(String::new()));
        let err = Arc::new(Mutex::new(String::new()));
        for (stream, sink) in [
            (Box::new(stdout) as Box<dyn Read + Send>, Arc::clone(&out)),
            (Box::new(stderr) as Box<dyn Read + Send>, Arc::clone(&err)),
        ] {
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { return };
                    let mut sink = sink.lock().unwrap();
                    sink.push_str(&line);
                    sink.push('\n');
                }
            });
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let (port, file) = loop {
            let text = out.lock().unwrap().clone();
            let port = text
                .lines()
                .next()
                .and_then(|line| line.strip_prefix("http://127.0.0.1:"))
                .and_then(|rest| rest.trim_end_matches('/').parse::<u16>().ok());
            let file = std::fs::read_to_string(&opened)
                .ok()
                .and_then(|text| text.lines().last().map(PathBuf::from));
            if let (Some(port), Some(file)) = (port, file) {
                break (port, file);
            }
            assert!(
                Instant::now() < deadline,
                "aitp ui did not start:\n{text}\n{}",
                err.lock().unwrap()
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        let html = std::fs::read_to_string(&file).unwrap();
        let code = html
            .split("#k=")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        Ui {
            child,
            port,
            code,
            file,
            out,
            err,
            session: None,
            seal: None,
        }
    }
}

/// Another test thread may hold a just-written program open across a
/// fork for a moment (`ETXTBSY`): try again.
fn retry_busy<T>(mut run: impl FnMut() -> std::io::Result<T>) -> T {
    for _ in 0..100 {
        match run() {
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(20));
            }
            result => return result.unwrap(),
        }
    }
    run().unwrap()
}

struct Ui {
    child: Child,
    port: u16,
    code: String,
    file: PathBuf,
    out: Arc<Mutex<String>>,
    err: Arc<Mutex<String>>,
    session: Option<String>,
    /// The credential key material from the exchange (never sent again).
    seal: Option<String>,
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn raw(port: u16, request: &[u8]) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream.write_all(request).unwrap();
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    let end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no response head: {:?}", String::from_utf8_lossy(&bytes)));
    let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    Reply {
        status,
        head,
        body: bytes[end + 4..].to_vec(),
    }
}

impl Ui {
    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn get(&self, path: &str) -> Reply {
        let session = self
            .session
            .as_ref()
            .map(|session| format!("X-AITP-Session: {session}\r\n"))
            .unwrap_or_default();
        raw(
            self.port,
            format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\n{session}Connection: close\r\n\r\n",
                self.host()
            )
            .as_bytes(),
        )
    }

    fn post(&self, path: &str, body: &Value) -> Reply {
        let body = body.to_string();
        let session = self
            .session
            .as_ref()
            .map(|session| format!("X-AITP-Session: {session}\r\n"))
            .unwrap_or_default();
        raw(
            self.port,
            format!(
                "POST {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\nContent-Type: application/json\r\n{session}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                self.host(),
                self.origin(),
                body.len()
            )
            .as_bytes(),
        )
    }

    /// What the page sends: a hello for a one-time challenge, then the
    /// HMAC of that challenge keyed by the normalized code (never the code).
    fn exchange_body(&self, code: &str) -> Value {
        let hello = self.post("/api/hello", &json!({"nonce": NONCE}));
        assert_eq!(hello.status, 200, "{}", hello.text());
        let challenge = hello.json()["challenge"].as_str().unwrap().to_string();
        proof_body(code, &challenge)
    }

    fn login(&mut self) -> Reply {
        let body = self.exchange_body(&self.code.clone());
        let reply = self.post("/api/session", &body);
        assert_eq!(reply.status, 200, "{}", reply.text());
        self.session = Some(reply.json()["session"].as_str().unwrap().to_string());
        self.seal = Some(reply.json()["seal"].as_str().unwrap().to_string());
        assert_ne!(self.session, self.seal);
        reply
    }

    fn snapshot(&self) -> Value {
        let reply = self.get("/api/snapshot");
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.json()
    }

    fn baseline(&self) -> String {
        self.snapshot()["baseline"].as_str().unwrap().to_string()
    }

    /// What the page does: AES-256-GCM under HKDF(seal key), bound to the
    /// method, path and baseline.
    fn seal(&self, path: &str, baseline: &str, plain: &str) -> Value {
        self.seal_with(self.seal.as_ref().unwrap(), path, baseline, plain)
    }

    /// Field-scoped sealing used by Codex / Antigravity routes (`api_key` vs
    /// `proxy`) to prevent cross-field ciphertext substitution.
    fn seal_field(&self, path: &str, baseline: &str, field: &str, plain: &str) -> Value {
        self.seal_with(
            self.seal.as_ref().unwrap(),
            path,
            &format!("{baseline}\n{field}"),
            plain,
        )
    }

    fn seal_with(&self, key: &str, path: &str, baseline: &str, plain: &str) -> Value {
        let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key)
            .unwrap();
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(&secret);
        let okm = prk
            .expand(&[b"aitp-ui-cred-v1"], &aead::AES_256_GCM)
            .unwrap();
        let key = aead::LessSafeKey::new(aead::UnboundKey::from(okm));
        let nonce: [u8; 12] = rand::random();
        let mut buffer = plain.as_bytes().to_vec();
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(format!("POST\n{path}\n{baseline}").as_bytes()),
            &mut buffer,
        )
        .unwrap();
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        json!({"nonce": encode(&nonce), "ct": encode(&buffer)})
    }

    fn add_custom(&self, url: &str, key: &str, name: &str) -> Reply {
        self.add_custom_at(&self.baseline(), url, key, name)
    }

    fn add_custom_at(&self, baseline: &str, url: &str, key: &str, name: &str) -> Reply {
        let path = "/api/providers";
        self.post(
            path,
            &json!({
                "baseline": baseline,
                "template": "custom",
                "name": name,
                "base_url": url,
                "auth": "bearer",
                "credential": self.seal(path, baseline, key),
                "egress": {"mode": "inherit"},
            }),
        )
    }

    fn provider(&self, name: &str) -> Value {
        self.snapshot()["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["name"] == name)
            .unwrap_or_else(|| panic!("no provider {name}"))
            .clone()
    }

    fn output(&self) -> String {
        format!("{}{}", self.out.lock().unwrap(), self.err.lock().unwrap())
    }
}

/// A gateway that answers `/v1/models` and counts requests.
struct Gateway {
    url: String,
    count: Arc<Mutex<usize>>,
}

fn gateway() -> Gateway {
    let listener = loopback_listener();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let count = Arc::new(Mutex::new(0));
    let seen = Arc::clone(&count);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            *seen.lock().unwrap() += 1;
            let body = r#"{"data":[{"id":"model-a"},{"id":"model-b"}],"has_more":false}"#;
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    Gateway { url, count }
}

/// Modes and modification times of every file under `dirs`.
fn file_states(dirs: &[PathBuf]) -> Vec<(PathBuf, u32, i64, i64)> {
    let mut states = Vec::new();
    let mut pending: Vec<PathBuf> = dirs.to_vec();
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let meta = std::fs::symlink_metadata(&dir).unwrap();
        states.push((dir.clone(), meta.mode(), meta.mtime(), meta.mtime_nsec()));
        for entry in entries {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                pending.push(path);
            } else {
                states.push((path, meta.mode(), meta.mtime(), meta.mtime_nsec()));
            }
        }
    }
    states.sort();
    states
}

// ------------------------------------------------------------------ Tests

/// §2 request contract, row by row.
#[test]
fn request_contract_rows() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let mut ui = sandbox.ui();
    let port = ui.port;
    // Host: anything but `127.0.0.1:<port>` byte-exact is 421.
    for host in [
        format!("localhost:{port}"),
        format!("127.0.0.1.:{port}"),
        format!("[::1]:{port}"),
        "127.0.0.1".to_string(),
        format!("127.0.0.1:{}", port.wrapping_add(1)),
        format!("rebind.example:{port}"),
    ] {
        let reply = raw(
            port,
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Host: 127.0.0.1:{port}\r\n\r\n")
                .as_bytes(),
        );
        assert_eq!(reply.status, 421, "{host}");
    }
    let reply = raw(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(reply.status, 421);
    let reply = raw(port, b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(reply.status, 421);
    let reply = raw(
        port,
        format!("GET http://evil.example/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    );
    assert_eq!(reply.status, 421);
    // Static assets need no session; every response has the headers.
    for path in ["/", "/app.js", "/style.css", "/fonts/geist.woff2"] {
        let reply = ui.get(path);
        assert_eq!(reply.status, 200, "{path}");
        for header in [
            "Content-Security-Policy: default-src 'none'; script-src 'self'",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: same-origin",
            "Cache-Control: no-store",
            "Cross-Origin-Resource-Policy: same-origin",
            "X-Frame-Options: DENY",
        ] {
            assert!(reply.head.contains(header), "{path}: {}", reply.head);
        }
        assert!(!reply.head.to_ascii_lowercase().contains("access-control"));
    }
    // Private GETs need the session.
    assert_eq!(ui.get("/api/snapshot").status, 401);
    assert_eq!(ui.get("/api/diagnostics").status, 401);
    // POST: Origin, content type, length.
    let post = |origin: Option<&str>, content_type: Option<&str>, body: &str| {
        let mut request = format!("POST /api/session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
        if let Some(origin) = origin {
            request.push_str(&format!("Origin: {origin}\r\n"));
        }
        if let Some(content_type) = content_type {
            request.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        raw(port, request.as_bytes())
    };
    let origin = ui.origin();
    let code = json!({"code": "AAAA-AAAA-AAAA-AAAA"}).to_string();
    for bad in [
        None,
        Some("null"),
        Some("http://evil.example"),
        Some(&*format!("http://127.0.0.1:{}", port.wrapping_add(1))),
        Some(&*format!("http://localhost:{port}")),
    ] {
        assert_eq!(
            post(bad, Some("application/json"), &code).status,
            403,
            "{bad:?}"
        );
    }
    for bad in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
    ] {
        assert_eq!(post(Some(&origin), bad, &code).status, 415, "{bad:?}");
    }
    assert_eq!(
        post(Some(&origin), Some("application/json; charset=utf-8"), "{").status,
        400
    );
    let reply = raw(
        port,
        format!("POST /api/session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: 70000\r\n\r\n").as_bytes(),
    );
    assert_eq!(reply.status, 413);
    // Cross-origin preflight: no CORS headers, ever.
    let reply = raw(
        port,
        format!("OPTIONS /api/session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nAccess-Control-Request-Method: POST\r\n\r\n").as_bytes(),
    );
    assert_eq!(reply.status, 405);
    assert!(!reply.head.to_ascii_lowercase().contains("access-control"));
    // A POST without a session (other than the exchange) is 401; a
    // duplicated session header too, even with the right value.
    ui.login();
    let session = ui.session.clone().unwrap();
    let body = json!({"baseline": "x"}).to_string();
    let reply = raw(
        port,
        format!("POST /api/providers/p_000000000001/delete HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes(),
    );
    assert_eq!(reply.status, 401);
    let reply = raw(
        port,
        format!("GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-AITP-Session: {session}\r\nx-aitp-session: {session}\r\n\r\n").as_bytes(),
    );
    assert_eq!(reply.status, 401);
    // Failures never end the session or the process.
    assert_eq!(ui.get("/api/snapshot").status, 200);
}

/// §2 launch code: the file is private and removed on exchange; the code
/// works once; wrong codes are throttled without ending the process.
#[test]
fn launch_code_is_one_time_and_throttled() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let mut ui = sandbox.ui();
    let dir = ui.file.parent().unwrap().to_path_buf();
    assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(&ui.file).unwrap().mode() & 0o777, 0o600);
    // The launch file holds no script.
    let html = std::fs::read_to_string(&ui.file).unwrap();
    assert!(!html.contains("<script"));
    // Wrong codes: refused, then throttled (429), never an exit.
    let mut throttled = false;
    // A wrong code with a real challenge: refused (401).
    let reply = ui.post("/api/session", &ui.exchange_body("AAAA-AAAA-AAAA-AAAB"));
    assert_eq!(reply.status, 401, "{}", reply.text());
    // Wrong or unknown challenges: refused, then throttled (429).
    for _ in 0..40 {
        let reply = ui.post(
            "/api/session",
            &proof_body("AAAA-AAAA-AAAA-AAAB", "unknown"),
        );
        assert!(matches!(reply.status, 400 | 429), "{}", reply.status);
        throttled |= reply.status == 429;
    }
    assert!(throttled, "wrong codes are throttled");
    assert!(
        ui.child.try_wait().unwrap().is_none(),
        "the process keeps running"
    );
    // The bucket is empty: a right code still passes (only failures are
    // throttled), and of concurrent exchanges exactly one wins.
    let mut empty = false;
    for _ in 0..50 {
        if ui
            .post(
                "/api/session",
                &proof_body("AAAA-AAAA-AAAA-AAAB", "unknown"),
            )
            .status
            == 429
        {
            empty = true;
            break;
        }
    }
    assert!(empty, "the failure bucket is empty");
    let port = ui.port;
    let code = ui.code.clone();
    let origin = ui.origin();
    let bodies: Vec<Value> = (0..4).map(|_| ui.exchange_body(&code)).collect();
    let attempts: Vec<_> = bodies
        .into_iter()
        .map(|body| {
            let origin = origin.clone();
            std::thread::spawn(move || {
                let body = body.to_string();
                raw(port, format!("POST /api/session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).status
            })
        })
        .collect();
    let statuses: Vec<u16> = attempts.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        1,
        "{statuses:?}"
    );
    assert!(!dir.exists(), "the launch file is removed on exchange");
    let reply = ui.post("/api/session", &ui.exchange_body(&ui.code.clone()));
    assert!(matches!(reply.status, 401 | 429), "{}", reply.status);
    ui.session = None;
}

/// B1: the launch file stays until the exchange (a slow browser finds it);
/// B9: an opener that fails without a terminal: cleaned up, exit 2.
#[test]
fn the_launch_file_waits_for_the_browser_and_a_failed_opener_exits() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let copy = sandbox.root.join("late-copy.html");
    // Returns at once; reads the file 1.5 s later (three watcher ticks).
    sandbox.set_opener(&format!(
        "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$UI_OPENED_LOG\"\n( sleep 1.5; cat \"$1\" > '{}' ) &\n",
        copy.display()
    ));
    let mut ui = sandbox.ui();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !copy.exists()
        || std::fs::read_to_string(&copy)
            .unwrap_or_default()
            .is_empty()
    {
        assert!(Instant::now() < deadline, "the late reader got nothing");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(std::fs::read_to_string(&copy).unwrap().contains("#k="));
    assert!(ui.file.exists(), "kept until the exchange");
    ui.login();
    assert!(!ui.file.exists(), "removed on the exchange");
    drop(ui);
    sandbox.set_opener("#!/bin/sh\nexit 3\n");
    let (code, text) = sandbox.exit(&["ui"]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("无法自动打开浏览器"), "{text}");
    let leftovers: Vec<_> = std::fs::read_dir(sandbox.aitp_dir())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("ui-launch-")
        })
        .collect();
    assert!(leftovers.is_empty(), "the launch directory is removed");
}

/// `--no-open` without a terminal cannot show the code: exit 2.
#[test]
fn no_open_without_a_terminal_exits_2() {
    let sandbox = Sandbox::new();
    let (code, text) = sandbox.exit(&["ui", "--no-open"]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("在交互终端运行 aitp ui"), "{text}");
    let (code, text) = sandbox.exit(&["ui", "--port", "1"]);
    assert_eq!(code, Some(1), "{text}");
}

/// With a terminal, the two lines (and the code exactly once).
#[test]
fn a_terminal_gets_the_address_and_the_code() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty with valid out pointers and no name/termios/winsize.
    let status = unsafe {
        libc::openpty(
            &mut master,
            &mut slave as *mut i32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, 0);
    use std::os::fd::FromRawFd;
    // SAFETY: descriptors just returned by openpty, owned here.
    let (master, slave) = unsafe {
        (
            std::fs::File::from_raw_fd(master),
            std::fs::File::from_raw_fd(slave),
        )
    };
    let mut child = sandbox
        .command(&["ui", "--no-open"])
        .stdout(Stdio::from(slave))
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn under a terminal");
    let text = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&text);
    std::thread::spawn(move || {
        let mut master = master;
        let mut buffer = [0_u8; 1024];
        while let Ok(read) = master.read(&mut buffer) {
            if read == 0 {
                return;
            }
            sink.lock()
                .unwrap()
                .push_str(&String::from_utf8_lossy(&buffer[..read]));
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !text.lock().unwrap().contains("Ctrl-C") {
        assert!(Instant::now() < deadline, "{}", text.lock().unwrap());
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    let text = text.lock().unwrap().clone();
    let first = text.lines().next().unwrap();
    assert!(first.starts_with("访问 http://127.0.0.1:"), "{text}");
    let code = first.rsplit(' ').next().unwrap().trim();
    assert_eq!(code.len(), 19, "{text}");
    assert_eq!(text.matches(code).count(), 1, "{text}");
    assert!(text.contains("按 Ctrl-C 退出"), "{text}");
    // --no-open: no launch file.
    assert!(!sandbox.root.join("opened.log").exists());
}

/// §9: a GET never changes a file (mode, content, time), also when the
/// store's mode is wrong (no repair).
#[test]
fn reads_never_mutate() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let store = sandbox.aitp_dir().join("providers.json");
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(sandbox.aitp_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut ui = sandbox.ui();
    ui.login();
    let dirs = [sandbox.aitp_dir(), sandbox.home.join(".claude")];
    let before = file_states(&dirs);
    for path in [
        "/api/snapshot",
        "/api/diagnostics",
        "/",
        "/app.js",
        "/api/snapshot",
    ] {
        assert_eq!(ui.get(path).status, 200, "{path}");
    }
    assert_eq!(file_states(&dirs), before);
    assert_eq!(std::fs::metadata(&store).unwrap().mode() & 0o777, 0o644);
}

/// A change committed from the page removes group/other access from the
/// default program directory (0755 → 0700), as a CLI write does; reads,
/// a refused (stale baseline) write and a no-op leave it as it is.
#[test]
fn a_page_commit_narrows_the_program_directory() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let dir = sandbox.aitp_dir();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mode = || std::fs::metadata(&dir).unwrap().mode() & 0o777;
    let mut ui = sandbox.ui();
    ui.login();
    assert_eq!(ui.get("/api/snapshot").status, 200);
    // A well-formed baseline of another state (last character changed).
    let mut other = ui.baseline();
    let last = other.pop().unwrap();
    other.push(if last == '0' { '1' } else { '0' });
    let stale = ui.add_custom_at(&other, &gw.url, OTHER_KEY, "stale");
    assert_eq!(stale.status, 409, "{}", stale.text());
    let snapshot = ui.snapshot();
    let active = snapshot["profiles"][0]["id"].as_str().unwrap().to_string();
    let reply = ui.post(
        &format!("/api/profiles/{active}/use"),
        &json!({"baseline": snapshot["baseline"]}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(mode(), 0o755);
    let reply = ui.add_custom(&gw.url, OTHER_KEY, "page-add");
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(mode(), 0o700);
}

/// §11.4: a journal that appears after login puts the page in repair mode:
/// every write and network action is refused; nothing changes and nothing
/// is sent upstream.
#[test]
fn repair_mode_refuses_writes_and_network_actions() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    sandbox.run(&[
        "provider",
        "add",
        "--base-url",
        &gw.url,
        "--api-key",
        OTHER_KEY,
        "--name",
        "other",
    ]);
    let mut ui = sandbox.ui();
    ui.login();
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["mode"], "ok");
    let baseline = snapshot["baseline"].as_str().unwrap().to_string();
    let other = ui.provider("other");
    let other_id = other["id"].as_str().unwrap().to_string();
    let profile = snapshot["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|profile| profile["provider_id"] == other["id"])
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let journal = sandbox.aitp_dir().join("providers.journal.json");
    std::fs::write(&journal, b"{\"schema\":1}\n").unwrap();
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600)).unwrap();
    let settings_before = std::fs::read(sandbox.home.join(".claude/settings.json")).unwrap();
    let requests_before = *gw.count.lock().unwrap();
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["mode"], "repair");
    assert_eq!(snapshot["repair"]["code"], "journal_pending");
    assert!(
        snapshot["repair"]["command"]
            .as_str()
            .unwrap()
            .starts_with("aitp profile use ")
    );
    assert!(snapshot["providers"].as_array().unwrap().is_empty());
    let replies = [
        ui.add_custom_at(&baseline, &gw.url, "SENTINEL-NEW-KEY-123456", "new"),
        ui.post(
            &format!("/api/providers/{other_id}/edit"),
            &json!({"baseline": baseline, "name": "renamed", "credential": null}),
        ),
        ui.post(
            &format!("/api/providers/{other_id}/delete"),
            &json!({"baseline": baseline}),
        ),
        ui.post(
            &format!("/api/profiles/{profile}/use"),
            &json!({"baseline": baseline}),
        ),
        ui.post(
            &format!("/api/providers/{other_id}/test"),
            &json!({"baseline": baseline}),
        ),
        ui.post(
            &format!("/api/providers/{other_id}/models"),
            &json!({"baseline": baseline}),
        ),
    ];
    for reply in &replies {
        assert_eq!(reply.status, 409, "{}", reply.text());
        assert_eq!(reply.json()["error"], "repair", "{}", reply.text());
    }
    assert_eq!(std::fs::read(&journal).unwrap(), b"{\"schema\":1}\n");
    assert_eq!(
        std::fs::read(sandbox.home.join(".claude/settings.json")).unwrap(),
        settings_before
    );
    assert_eq!(*gw.count.lock().unwrap(), requests_before);
    assert_eq!(sandbox.store()["providers"].as_array().unwrap().len(), 2);
}

/// Gate 1d: `aitp ui` over another user's data (`HOME` pointing at their
/// home). Repair mode that names the owner and offers no command (never a
/// `chown` to the current user); every write and network action is a
/// definite refusal (409 `repair`, "未写入", never 500 "unknown"); the
/// data's bytes and entries are unchanged and nothing is sent upstream.
/// As root the data really belongs to another uid; otherwise the debug
/// build is told it runs as another uid (`AITP_TEST_EUID`).
#[test]
fn another_users_data_is_refused_with_the_owner_named() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    sandbox.run(&[
        "provider",
        "add",
        "--base-url",
        &gw.url,
        "--api-key",
        OTHER_KEY,
        "--name",
        "owner-provider-name",
    ]);
    // The ids and the baseline as the owner's page sees them.
    let (baseline, other_id, profile) = {
        let mut ui = sandbox.ui();
        ui.login();
        let snapshot = ui.snapshot();
        assert_eq!(snapshot["mode"], "ok", "{snapshot}");
        let other = ui.provider("owner-provider-name");
        let profile = snapshot["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|profile| profile["provider_id"] == other["id"])
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        (
            snapshot["baseline"].as_str().unwrap().to_string(),
            other["id"].as_str().unwrap().to_string(),
            profile,
        )
    };
    let dir = sandbox.aitp_dir();
    let entries = || {
        let mut names: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let bytes = if path.is_file() {
                    std::fs::read(&path).unwrap()
                } else {
                    Vec::new()
                };
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    bytes,
                )
            })
            .collect();
        names.sort();
        names
    };
    let own = unsafe { libc::geteuid() };
    // A debug build told to compare owners with another uid (`cargo test
    // --release` builds the program without that hook). As root, the data
    // really owned by another uid: changed after the page started, since
    // the launch file goes into the state directory; first only
    // providers.json, inside this user's own directory made too wide
    // (another account's file comes before that chmod hint), then the
    // directory and every file in it, so the write locks would fail.
    let mut scenarios = Vec::new();
    if cfg!(debug_assertions) {
        scenarios.push((
            "simulated",
            own,
            vec![("AITP_TEST_EUID", (own + 4242).to_string())],
        ));
    }
    if own == 0 {
        scenarios.push(("chown", 4242, Vec::new()));
    }
    if scenarios.is_empty() {
        eprintln!(
            "SKIP another_users_data_is_refused_with_the_owner_named: a release build without root (no test hook, no chown)"
        );
        return;
    }
    for (scenario, owner, env) in scenarios {
        let settings_before = std::fs::read(sandbox.home.join(".claude/settings.json")).unwrap();
        let requests_before = *gw.count.lock().unwrap();
        let mut ui = sandbox.ui_with(&env);
        ui.login();
        if scenario == "chown" {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
            std::os::unix::fs::chown(dir.join("providers.json"), Some(owner), None).unwrap();
            let snapshot = ui.snapshot();
            assert_eq!(snapshot["repair"]["code"], "foreign_owner", "{snapshot}");
            let message = snapshot["repair"]["message"].as_str().unwrap();
            assert!(message.contains("providers.json"), "{message}");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::os::unix::fs::chown(&dir, Some(owner), None).unwrap();
            for entry in std::fs::read_dir(&dir).unwrap() {
                std::os::unix::fs::lchown(entry.unwrap().path(), Some(owner), None).unwrap();
            }
        }
        let before = entries();
        let snapshot = ui.snapshot();
        assert_eq!(snapshot["mode"], "repair", "{snapshot}");
        let repair = &snapshot["repair"];
        assert_eq!(repair["code"], "foreign_owner", "{snapshot}");
        let message = repair["message"].as_str().unwrap();
        assert!(message.contains(&format!("uid {owner}")), "{message}");
        assert!(message.contains("请以该用户身份运行 aitp ui"), "{message}");
        assert!(
            repair["command"].is_null() && repair["manual"].is_null(),
            "{snapshot}"
        );
        assert!(snapshot["providers"].as_array().unwrap().is_empty());
        assert!(snapshot["baseline"].is_null(), "{snapshot}");
        for text in [snapshot.to_string(), ui.get("/api/diagnostics").text()] {
            for word in ["chown", "takeown", "icacls", "chmod"] {
                assert!(!text.contains(word), "{word}: {text}");
            }
            for secret in [
                "owner-provider-name",
                STORED_KEY,
                OTHER_KEY,
                gw.url.as_str(),
            ] {
                assert!(!text.contains(secret), "the owner's data is shown: {text}");
            }
        }
        let mapping = format!("/api/profiles/{profile}");
        let replies = [
            (
                "add",
                ui.add_custom_at(&baseline, &gw.url, "SENTINEL-NEW-KEY-123456", "new"),
            ),
            (
                "edit",
                ui.post(
                    &format!("/api/providers/{other_id}/edit"),
                    &json!({"baseline": baseline, "name": "renamed", "credential": null}),
                ),
            ),
            (
                "delete",
                ui.post(
                    &format!("/api/providers/{other_id}/delete"),
                    &json!({"baseline": baseline}),
                ),
            ),
            (
                "use",
                ui.post(
                    &format!("/api/profiles/{profile}/use"),
                    &json!({"baseline": baseline}),
                ),
            ),
            (
                "mapping",
                ui.post(
                    &mapping,
                    &json!({"baseline": baseline, "tiers": {"haiku": {"op": "set", "model": "x"}}}),
                ),
            ),
            (
                "use (absent baseline)",
                ui.post(
                    &format!("/api/profiles/{profile}/use"),
                    &json!({"baseline": "absent"}),
                ),
            ),
            (
                "test",
                ui.post(
                    &format!("/api/providers/{other_id}/test"),
                    &json!({"baseline": baseline}),
                ),
            ),
            (
                "models",
                ui.post(
                    &format!("/api/providers/{other_id}/models"),
                    &json!({"baseline": baseline}),
                ),
            ),
        ];
        for (what, reply) in &replies {
            assert_eq!(reply.status, 409, "{what}: {}", reply.text());
            let body = reply.json();
            assert_eq!(body["error"], "repair", "{what}: {body}");
            assert_eq!(body["repair"]["code"], "foreign_owner", "{what}: {body}");
            assert!(
                body["message"].as_str().unwrap().starts_with("未写入："),
                "{what}: {body}"
            );
            assert!(!reply.text().contains("chown"), "{what}: {body}");
        }
        let output = ui.output();
        assert!(!output.contains("chown"), "{output}");
        drop(ui);
        assert_eq!(entries(), before, "the owner's data changed");
        assert_eq!(
            std::fs::read(sandbox.home.join(".claude/settings.json")).unwrap(),
            settings_before
        );
        assert_eq!(*gw.count.lock().unwrap(), requests_before);
    }
}

/// `AITP_TEST_EUID` is read by debug builds only: a release build (as
/// `cargo test --release` builds it) shows the user's own data as usual.
#[test]
fn the_test_uid_hook_is_debug_only() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let own = unsafe { libc::geteuid() };
    let mut ui = sandbox.ui_with(&[("AITP_TEST_EUID", (own + 4242).to_string())]);
    ui.login();
    let snapshot = ui.snapshot();
    if cfg!(debug_assertions) {
        assert_eq!(snapshot["repair"]["code"], "foreign_owner", "{snapshot}");
    } else {
        assert_eq!(snapshot["mode"], "ok", "{snapshot}");
    }
}

/// A commit the store refuses before its journal (here: the store would
/// pass 1 MiB) is a definite refusal: 409 "未写入", the bytes unchanged.
#[test]
fn a_commit_refused_before_its_journal_is_not_written() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    // A valid store just under 1 MiB: copies of the provider with long
    // credentials (hand-written, as a restore would).
    let mut store = sandbox.store();
    let template = store["providers"][0].clone();
    let mut copies = Vec::new();
    for index in 0..1000u32 {
        let mut copy = template.clone();
        copy["id"] = json!(format!("p_{:012x}", 0xb000 + index));
        copy["name"] = json!(format!("bulk-{index}"));
        copy["credential"] = json!("K".repeat(4000));
        copy["source"] = json!({"kind": "manual"});
        copies.push(copy);
        store["providers"] = json!([vec![template.clone()], copies.clone()].concat());
        if serde_json::to_vec_pretty(&store).unwrap().len() > 1024 * 1024 - 3000 {
            break;
        }
    }
    let path = sandbox.aitp_dir().join("providers.json");
    let mut bytes = serde_json::to_vec_pretty(&store).unwrap();
    bytes.push(b'\n');
    assert!(bytes.len() < 1024 * 1024, "{}", bytes.len());
    std::fs::write(&path, &bytes).unwrap();
    let mut ui = sandbox.ui();
    ui.login();
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["mode"], "ok", "{snapshot}");
    let reply = ui.add_custom(&gw.url, &"N".repeat(4000), "one-more");
    assert_eq!(reply.status, 409, "{}", reply.text());
    assert_eq!(reply.json()["error"], "not_committed", "{}", reply.text());
    assert!(
        reply.json()["message"]
            .as_str()
            .unwrap()
            .starts_with("未写入："),
        "{}",
        reply.text()
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(!sandbox.aitp_dir().join("providers.journal.json").exists());
    assert_eq!(ui.snapshot()["mode"], "ok");
}

/// §4 writes: add (never activates), the baseline 409, the credential
/// keep rule, the one-click lock, delete as the CLI, use outcomes.
#[test]
fn writes_follow_the_baseline_and_the_credential_rules() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let mut ui = sandbox.ui();
    ui.login();
    let store_before = sandbox.store();
    // Add: saved, 1:1 profile, not selected, settings untouched.
    let settings_before = std::fs::read(sandbox.home.join(".claude/settings.json")).unwrap();
    let url_b = format!("{}/b", gw.url);
    let reply = ui.add_custom(&url_b, OTHER_KEY, "B");
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(reply.json()["disk"], "committed");
    assert_eq!(reply.json()["proxy"], "not_running");
    let store = sandbox.store();
    assert_eq!(store["active"], store_before["active"]);
    assert_eq!(store["profiles"].as_array().unwrap().len(), 2);
    assert_eq!(
        std::fs::read(sandbox.home.join(".claude/settings.json")).unwrap(),
        settings_before
    );
    // A plaintext credential is refused.
    let baseline = ui.baseline();
    let reply = ui.post("/api/providers", &json!({"baseline": baseline, "template": "custom", "base_url": url_b, "credential": "SENTINEL-PLAIN-KEY-0001", "egress": {"mode": "inherit"}}));
    assert_eq!(reply.status, 400);
    // Sealed under the session header (all a later listener on the port
    // would see): refused.
    let under_header = ui.seal_with(
        ui.session.as_ref().unwrap(),
        "/api/providers",
        &baseline,
        "SENTINEL-PLAIN-KEY-0003",
    );
    let reply = ui.post("/api/providers", &json!({"baseline": baseline, "template": "custom", "base_url": url_b, "credential": under_header, "egress": {"mode": "inherit"}}));
    assert_eq!(reply.json()["error"], "credential_sealed");
    // A credential sealed for another path or baseline does not open.
    let sealed = ui.seal("/api/providers", "absent", "SENTINEL-PLAIN-KEY-0002");
    let reply = ui.post("/api/providers", &json!({"baseline": baseline, "template": "custom", "base_url": url_b, "credential": sealed, "egress": {"mode": "inherit"}}));
    assert_eq!(reply.status, 400);
    assert_eq!(reply.json()["error"], "credential_sealed");
    // Stale baseline: 409, nothing changes.
    let b = ui.provider("B");
    let b_id = b["id"].as_str().unwrap().to_string();
    let stale = baseline.clone();
    sandbox.run(&[
        "provider",
        "add",
        "--base-url",
        &gw.url,
        "--api-key",
        "SENTINEL-CLI-KEY-000001",
        "--name",
        "C",
    ]);
    let revision = sandbox.store()["revision"].clone();
    let reply = ui.post(
        &format!("/api/providers/{b_id}/edit"),
        &json!({"baseline": stale, "name": "B2", "credential": null}),
    );
    assert_eq!(reply.status, 409);
    assert_eq!(reply.json()["error"], "baseline");
    assert_eq!(sandbox.store()["revision"], revision);
    // Keep the credential: same origin and auth (a path change) is fine.
    let baseline = ui.baseline();
    let edit = format!("/api/providers/{b_id}/edit");
    let reply = ui.post(
        &edit,
        &json!({"baseline": baseline, "base_url": format!("{}/b2", gw.url), "credential": null}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    let stored = |name: &str| -> Value {
        sandbox.store()["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(stored("B")["credential"], OTHER_KEY);
    // Another origin or another auth style needs a new credential.
    let baseline = ui.baseline();
    let reply = ui.post(
        &edit,
        &json!({"baseline": baseline, "base_url": "http://127.0.0.1:9/x", "credential": null}),
    );
    assert_eq!(
        reply.json()["error"],
        "credential_required",
        "{}",
        reply.text()
    );
    let reply = ui.post(
        &edit,
        &json!({"baseline": baseline, "auth": "x-api-key", "credential": null}),
    );
    assert_eq!(reply.json()["error"], "credential_required");
    let reply = ui.post(&edit, &json!({"baseline": baseline, "auth": "x-api-key", "credential": ui.seal(&edit, &baseline, "SENTINEL-NEW-XKEY-000001")}));
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(stored("B")["auth_style"], "x_api_key");
    // Egress: keep needs a saved proxy; replace sets it (redacted back).
    let baseline = ui.baseline();
    let reply = ui.post(&edit, &json!({"baseline": baseline, "credential": null, "egress": {"mode": "proxy", "keep": true}}));
    assert_eq!(reply.json()["error"], "egress_keep_invalid");
    let proxy = format!("http://user:{PROXY_PASSWORD}@127.0.0.1:7890");
    let reply = ui.post(&edit, &json!({"baseline": baseline, "credential": null, "egress": {"mode": "proxy", "proxy": ui.seal(&edit, &baseline, &proxy)}}));
    assert_eq!(reply.status, 200, "{}", reply.text());
    let shown = ui.provider("B");
    assert_eq!(shown["egress"]["mode"], "proxy");
    assert!(!shown.to_string().contains(PROXY_PASSWORD));
    // The one-click record (from init) keeps its address.
    let one_click = ui.snapshot()["providers"][0].clone();
    assert_eq!(one_click["source"], "one_click");
    let one_id = one_click["id"].as_str().unwrap();
    let baseline = ui.baseline();
    let reply = ui.post(
        &format!("/api/providers/{one_id}/edit"),
        &json!({"baseline": baseline, "base_url": format!("{}/other", gw.url), "credential": null}),
    );
    assert_eq!(reply.json()["error"], "one_click_locked");
    let reply = ui.post(
        &format!("/api/providers/{one_id}/edit"),
        &json!({"baseline": baseline, "name": "renamed one-click", "credential": null}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    // Delete: the active provider is refused; another goes with its profile.
    let baseline = ui.baseline();
    let reply = ui.post(
        &format!("/api/providers/{one_id}/delete"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(reply.status, 409);
    assert_eq!(reply.json()["error"], "provider_active");
    let reply = ui.post(
        &format!("/api/providers/{b_id}/delete"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    let store = sandbox.store();
    assert!(
        store["providers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["id"] != b_id.as_str())
    );
    assert!(
        store["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["tiers"]["default"]["provider"] != b_id.as_str())
    );
    // Use: already selected, then a switch (proxy not running).
    let snapshot = ui.snapshot();
    let active = snapshot["saved_active"].as_str().unwrap().to_string();
    let baseline = snapshot["baseline"].as_str().unwrap().to_string();
    let reply = ui.post(
        &format!("/api/profiles/{active}/use"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(reply.json()["disk"], "already_selected", "{}", reply.text());
    assert_eq!(reply.json()["proxy"], "not_running");
    let c = snapshot["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "C")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let reply = ui.post(
        &format!("/api/profiles/{c}/use"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(reply.json()["disk"], "committed", "{}", reply.text());
    assert_eq!(sandbox.store()["active"]["claude"], c.as_str());
    // The Claude settings still hold the local secret (never a key).
    assert!(sandbox.settings_token().starts_with("aitp-local-"));
}

/// §11.5: a never-enabled environment (Codex only) has the baseline
/// `absent`; two first adds at once: exactly one succeeds.
#[test]
fn absent_baseline_first_add_succeeds_once() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.run(&[
        "init-codex",
        "--base-url",
        &gw.url,
        "--api-key",
        "SENTINEL-CODEX-KEY-00001",
    ]);
    let mut ui = sandbox.ui();
    ui.login();
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["mode"], "ok", "{snapshot}");
    assert_eq!(snapshot["baseline"], "absent");
    assert_ne!(snapshot["settings"], "this_instance");
    let bodies: Vec<Value> = (0..2)
        .map(|n| {
            json!({
                "baseline": "absent",
                "template": "custom",
                "name": format!("first-{n}"),
                "base_url": gw.url,
                "auth": "bearer",
                "credential": ui.seal("/api/providers", "absent", &format!("SENTINEL-FIRST-KEY-{n}0000")),
                "egress": {"mode": "inherit"},
            })
        })
        .collect();
    let port = ui.port;
    let origin = ui.origin();
    let session = ui.session.clone().unwrap();
    let threads: Vec<_> = bodies
        .into_iter()
        .map(|body| {
            let origin = origin.clone();
            let session = session.clone();
            std::thread::spawn(move || {
                let body = body.to_string();
                raw(port, format!("POST /api/providers HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nX-AITP-Session: {session}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).status
            })
        })
        .collect();
    let mut statuses: Vec<u16> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    assert_eq!(sandbox.store()["providers"].as_array().unwrap().len(), 1);
    // Use is refused while Claude Code does not go through this instance.
    let snapshot = ui.snapshot();
    let profile = snapshot["profiles"][0]["id"].as_str().unwrap().to_string();
    let reply = ui.post(
        &format!("/api/profiles/{profile}/use"),
        &json!({"baseline": snapshot["baseline"]}),
    );
    assert_eq!(reply.status, 409);
    assert_eq!(reply.json()["error"], "not_connected");
}

/// §5: test and models against a gateway (the stored credential, never one
/// from the request); §6: no sentinel in any response, the diagnostics or
/// the program's output.
#[test]
fn network_actions_and_redaction_sentinels() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let mut ui = sandbox.ui();
    let code = ui.code.clone();
    let exchange = ui.login();
    let session = ui.session.clone().unwrap();
    let seal = ui.seal.clone().unwrap();
    let local_secret = sandbox.settings_token();
    let mut replies: Vec<Reply> = Vec::new();
    // A provider with a proxy password (an unreachable proxy).
    let baseline = ui.baseline();
    let path = "/api/providers";
    let reply = ui.post(path, &json!({
        "baseline": baseline, "template": "custom", "name": "proxied", "base_url": "http://gateway.invalid", "auth": "bearer",
        "credential": ui.seal(path, &baseline, OTHER_KEY),
        "egress": {"mode": "proxy", "proxy": ui.seal(path, &baseline, &format!("http://user:{PROXY_PASSWORD}@127.0.0.1:9"))},
    }));
    assert_eq!(reply.status, 200, "{}", reply.text());
    replies.push(reply);
    let first = ui.snapshot()["providers"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let proxied = ui.provider("proxied")["id"].as_str().unwrap().to_string();
    let baseline = ui.baseline();
    let before = *gw.count.lock().unwrap();
    let reply = ui.post(
        &format!("/api/providers/{first}/test"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(reply.json()["ok"], true, "{}", reply.text());
    assert_eq!(reply.json()["via"], "models");
    replies.push(reply);
    let reply = ui.post(
        &format!("/api/providers/{first}/models"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(
        reply.json()["models"],
        json!(["model-a", "model-b"]),
        "{}",
        reply.text()
    );
    replies.push(reply);
    assert_eq!(*gw.count.lock().unwrap(), before + 2);
    // A credential in the request is not accepted.
    let reply = ui.post(
        &format!("/api/providers/{first}/test"),
        &json!({"baseline": baseline, "credential": "x"}),
    );
    assert_eq!(reply.status, 400);
    replies.push(reply);
    let reply = ui.post(
        &format!("/api/providers/{proxied}/test"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(reply.json()["ok"], false, "{}", reply.text());
    assert_eq!(reply.json()["stage"], "proxy", "{}", reply.text());
    replies.push(reply);
    // Errors of every kind.
    replies.push(ui.post(
        &format!("/api/providers/{first}/test"),
        &json!({"baseline": "stale"}),
    ));
    replies.push(ui.post(
        &format!("/api/providers/{first}/delete"),
        &json!({"baseline": baseline}),
    ));
    replies.push(ui.post(
        "/api/providers/p_0123456789ab/edit",
        &json!({"baseline": baseline, "credential": null}),
    ));
    replies.push(ui.get("/api/snapshot"));
    let diagnostics = ui.get("/api/diagnostics");
    assert_eq!(diagnostics.status, 200);
    assert!(
        diagnostics.text().contains("阶段=proxy"),
        "{}",
        diagnostics.text()
    );
    replies.push(diagnostics);
    ui.session = None;
    replies.push(ui.get("/api/snapshot"));
    replies.push(ui.post("/api/session", &ui.exchange_body(&code)));
    let sentinels = [
        STORED_KEY,
        OTHER_KEY,
        PROXY_PASSWORD,
        local_secret.as_str(),
        code.as_str(),
        &code.replace('-', ""),
        session.as_str(),
        seal.as_str(),
    ];
    for reply in &replies {
        let text = format!("{}\n{}", reply.head, reply.text());
        for sentinel in sentinels {
            assert!(!text.contains(sentinel), "{sentinel} in {text}");
        }
    }
    // The exchange response returns the session, and nothing else secret.
    let text = exchange.text();
    for sentinel in [
        STORED_KEY,
        OTHER_KEY,
        PROXY_PASSWORD,
        local_secret.as_str(),
        code.as_str(),
    ] {
        assert!(!text.contains(sentinel));
    }
    let output = ui.output();
    for sentinel in sentinels {
        assert!(
            !output.contains(sentinel),
            "{sentinel} in output:\n{output}"
        );
    }
}

/// The managed background proxy (no systemd user bus: a `systemctl` that
/// always fails comes first on `PATH`), stopped when dropped.
#[cfg(target_os = "linux")]
struct Background<'a>(&'a Sandbox);

#[cfg(target_os = "linux")]
impl Sandbox {
    fn managed(&self, args: &[&str]) -> (Option<i32>, String) {
        let shim = self.root.join("shim");
        let systemctl = shim.join("systemctl");
        if !systemctl.exists() {
            std::fs::create_dir_all(&shim).unwrap();
            std::fs::write(&systemctl, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![shim];
        paths.extend(std::env::split_paths(&path));
        let output = retry_busy(|| {
            self.command(args)
                .env("PATH", std::env::join_paths(&paths).unwrap())
                .env_remove("AITP_SKIP_START")
                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                .env_remove("XDG_RUNTIME_DIR")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
        });
        (
            output.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    }
}

#[cfg(target_os = "linux")]
impl Drop for Background<'_> {
    fn drop(&mut self) {
        let _ = self.0.managed(&["stop"]);
    }
}

/// §4 use with a running proxy: the switch is applied (hot), and the
/// snapshot shows it applied.
#[cfg(target_os = "linux")]
#[test]
fn use_is_applied_by_the_running_proxy() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    let _background = Background(&sandbox);
    let (code, text) = sandbox.managed(&["init", "--base-url", &gw.url, "--api-key", STORED_KEY]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("代理已生效"), "{text}");
    sandbox.run(&[
        "provider",
        "add",
        "--base-url",
        &format!("{}/b", gw.url),
        "--api-key",
        OTHER_KEY,
        "--name",
        "B",
    ]);
    let mut ui = sandbox.ui();
    ui.login();
    let snapshot = ui.snapshot();
    let profile = snapshot["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|profile| profile["name"] == "B")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let reply = ui.post(
        &format!("/api/profiles/{profile}/use"),
        &json!({"baseline": snapshot["baseline"]}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(reply.json()["disk"], "committed");
    assert_eq!(reply.json()["proxy"], "applied", "{}", reply.text());
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["proxy"]["state"], "applied", "{snapshot}");
    assert_eq!(snapshot["saved_active"], profile.as_str());
    assert_eq!(snapshot["receipt"]["status"], "present");
}

/// Switching needs Claude Code really routed through this instance; a
/// settings token that is still a migrated key puts the page in repair
/// mode (the proxy's next start replaces it, which needs its grant).
#[test]
fn settings_must_route_through_this_instance() {
    use sha2::Digest;
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    sandbox.run(&[
        "provider",
        "add",
        "--base-url",
        &gw.url,
        "--api-key",
        OTHER_KEY,
        "--name",
        "B",
    ]);
    let settings_path = sandbox.home.join(".claude/settings.json");
    let original = std::fs::read(&settings_path).unwrap();
    let mut settings: Value = serde_json::from_slice(&original).unwrap();
    settings["env"]["no_proxy"] = json!("localhost,api.anthropic.com");
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
    let mut ui = sandbox.ui();
    ui.login();
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["settings"], "foreign", "{snapshot}");
    let b = snapshot["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "B")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let reply = ui.post(
        &format!("/api/profiles/{b}/use"),
        &json!({"baseline": snapshot["baseline"]}),
    );
    assert_eq!(reply.json()["error"], "not_connected", "{}", reply.text());
    // Another backend, or an env that is not an object.
    let mut settings: Value = serde_json::from_slice(&original).unwrap();
    settings["env"]["CLAUDE_CODE_USE_BEDROCK"] = json!("1");
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
    assert_eq!(ui.snapshot()["settings"], "foreign");
    let mut settings: Value = serde_json::from_slice(&original).unwrap();
    settings["env"]["CLAUDE_CODE_USE_BEDROCK"] = json!(true);
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
    assert_eq!(
        ui.snapshot()["settings"],
        "unknown",
        "a non-string routing value"
    );
    settings["env"] = json!(["not", "an", "object"]);
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
    assert_eq!(ui.snapshot()["settings"], "unknown");
    std::fs::write(&settings_path, &original).unwrap();
    assert_eq!(ui.snapshot()["settings"], "this_instance");
    // The settings hold the active provider's key with its legacy grant.
    let store_path = sandbox.aitp_dir().join("providers.json");
    let mut store = sandbox.store();
    let active_profile = store["active"]["claude"].as_str().unwrap().to_string();
    let provider_id = store["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == active_profile.as_str())
        .unwrap()["tiers"]["default"]["provider"]
        .clone();
    let digest: String = sha2::Sha256::digest(STORED_KEY.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    store["legacy_grants"] = json!([{"provider": provider_id, "credential_sha256": digest, "created_at": "2026-01-01T00:00:00Z", "reason": "migration"}]);
    std::fs::write(&store_path, serde_json::to_vec_pretty(&store).unwrap()).unwrap();
    std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut settings: Value = serde_json::from_slice(&original).unwrap();
    settings["env"]["CLAUDE_CODE_OAUTH_TOKEN"] = json!(STORED_KEY);
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["mode"], "repair", "{snapshot}");
    assert_eq!(snapshot["repair"]["code"], "settings_migration_pending");
    assert_eq!(snapshot["repair"]["command"], "aitp restart");
    assert!(!snapshot.to_string().contains(STORED_KEY));
}

/// B3: the exchange proves it comes from the process that served the page
/// (HMAC under the key embedded in the first page served; later pages carry
/// none). B7: a GET with a body, repeated or unknown fields: 400.
#[test]
fn the_exchange_is_proven_and_bodies_are_strict() {
    use p256::ecdsa::signature::Verifier;
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let mut ui = sandbox.ui();
    let key_of = |page: &str| {
        page.split(r#"<meta name="aitp-key" content=""#)
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string()
    };
    // Every copy of the page carries the same public key: an anonymous
    // pre-read takes nothing away.
    let key = key_of(&ui.get("/").text());
    assert_eq!(key.len(), 87, "uncompressed P-256 point");
    assert_eq!(key_of(&ui.get("/index.html").text()), key);
    let decode = |text: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .unwrap()
    };
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&decode(&key)).unwrap();
    let verify = |message: String, signature: &str| {
        let signature = p256::ecdsa::Signature::from_slice(&decode(signature)).unwrap();
        verifying.verify(message.as_bytes(), &signature).is_ok()
    };
    // The challenge: no session, no code.
    let hello = ui.post("/api/hello", &json!({"nonce": NONCE}));
    assert_eq!(hello.status, 200, "{}", hello.text());
    let challenge = hello.json()["challenge"].as_str().unwrap().to_string();
    assert!(verify(
        format!("aitp-ui-hello\n{NONCE}\n{challenge}"),
        hello.json()["signature"].as_str().unwrap()
    ));
    // A wrong code with a real challenge: refused; a tampered challenge:
    // unknown.
    let reply = ui.post(
        "/api/session",
        &proof_body("AAAA-AAAA-AAAA-AAAB", &challenge),
    );
    assert_eq!(reply.status, 401);
    let mut tampered = decode(&challenge);
    tampered[20] ^= 1;
    let tampered = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tampered);
    let reply = ui.post("/api/session", &proof_body(&ui.code.clone(), &tampered));
    assert_eq!(
        reply.json()["error"],
        "challenge_unknown",
        "{}",
        reply.text()
    );
    assert_eq!(
        ui.post("/api/hello", &json!({"nonce": "short"})).status,
        400
    );
    assert_eq!(
        ui.post("/api/hello", &json!([NONCE])).status,
        400,
        "an array is not an object"
    );
    // S1: an anonymous flood of hellos is never throttled and evicts
    // nothing: the challenge issued before it still logs the code holder in.
    let flood_started = Instant::now();
    let mut hellos = 0;
    while hellos < 300 || flood_started.elapsed() < Duration::from_secs(2) {
        assert_eq!(
            ui.post("/api/hello", &json!({"nonce": NONCE})).status,
            200,
            "hello {hellos}"
        );
        hellos += 1;
    }
    let body = proof_body(&ui.code.clone(), &challenge);
    let reply = ui.post("/api/session", &body);
    assert_eq!(reply.status, 200, "{}", reply.text());
    ui.session = Some(reply.json()["session"].as_str().unwrap().to_string());
    ui.seal = Some(reply.json()["seal"].as_str().unwrap().to_string());
    let data = reply.json();
    assert!(
        !body.to_string().contains(&ui.code.replace('-', "")),
        "the code is never sent"
    );
    assert!(verify(
        format!(
            "aitp-ui-exchange\n{NONCE}\n{challenge}\n{}\n{}",
            data["session"].as_str().unwrap(),
            data["seal"].as_str().unwrap()
        ),
        data["signature"].as_str().unwrap()
    ));
    // A replay of the winning body: the code is used.
    let reply = ui.post("/api/session", &body);
    assert_eq!(reply.json()["error"], "code_gone", "{}", reply.text());
    // A GET with a body.
    let session = ui.session.clone().unwrap();
    for extra in [
        "Content-Length: 2\r\n\r\n{}",
        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    ] {
        let reply = raw(
            ui.port,
            format!(
                "GET /api/snapshot HTTP/1.1\r\nHost: {}\r\nX-AITP-Session: {session}\r\n{extra}",
                ui.host()
            )
            .as_bytes(),
        );
        assert_eq!(reply.status, 400, "{extra}");
    }
    // Repeated and unknown fields.
    let baseline = ui.baseline();
    let first = ui.snapshot()["providers"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/api/providers/{first}/test");
    let body = format!(r#"{{"baseline":"{baseline}","baseline":"{baseline}"}}"#);
    let reply = raw(
        ui.port,
        format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\nContent-Type: application/json\r\nX-AITP-Session: {session}\r\nContent-Length: {}\r\n\r\n{body}",
            ui.host(),
            ui.origin(),
            body.len()
        )
        .as_bytes(),
    );
    assert_eq!(reply.status, 400);
    let reply = ui.post(&path, &json!({"baseline": baseline, "extra": 1}));
    assert_eq!(reply.status, 400);
    for bad in ["", "ABSENT", "0123", &"g".repeat(32)] {
        assert_eq!(
            ui.post(&path, &json!({"baseline": bad})).status,
            400,
            "{bad:?}"
        );
    }
    assert_eq!(ui.post(&path, &json!([baseline])).status, 400, "an array");
}

/// The state directory reached through a link on the raw path: the page
/// resolves it once at start, and every later read and commit lands in the
/// directory it checked, even after the link is pointed elsewhere.
#[test]
fn a_link_on_the_state_path_is_resolved_once() {
    let mut sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let real = sandbox.home.clone();
    let link = sandbox.root.join("home-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    sandbox.home = link.clone();
    let mut ui = sandbox.ui();
    ui.login();
    assert_eq!(ui.snapshot()["mode"], "ok");
    // The link now leads to a copy of the state.
    let decoy = sandbox.root.join("decoy");
    std::fs::create_dir(&decoy).unwrap();
    std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o700)).unwrap();
    let status = Command::new("cp")
        .arg("-a")
        .arg(real.join(".aitp"))
        .arg(&decoy)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&decoy, &link).unwrap();
    let before = std::fs::read(decoy.join(".aitp/providers.json")).unwrap();
    let reply = ui.add_custom(&gw.url, OTHER_KEY, "after-swap");
    assert_eq!(reply.status, 200, "{}", reply.text());
    let names = |dir: &PathBuf| -> Vec<String> {
        let store: Value =
            serde_json::from_slice(&std::fs::read(dir.join(".aitp/providers.json")).unwrap())
                .unwrap();
        store["providers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|provider| provider["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert!(names(&real).contains(&"after-swap".to_string()));
    assert_eq!(
        std::fs::read(decoy.join(".aitp/providers.json")).unwrap(),
        before,
        "nothing written through the swapped link"
    );
    assert!(
        ui.snapshot()["providers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|provider| provider["name"] == "after-swap")
    );
}

/// B4: routing inputs others could change put the page in repair mode
/// with the command that fixes it; B5: a UI write leaves the receipt's
/// mode as it was.
#[test]
fn untrusted_inputs_are_refused_and_the_receipt_is_not_repaired() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let receipt = sandbox.aitp_dir().join("providers.applied.json");
    let uid = unsafe { libc::geteuid() };
    std::fs::write(
        &receipt,
        serde_json::to_vec_pretty(&json!({
            "schema": 1, "run_id": "r", "pid": 1, "listen": "127.0.0.1:9", "user": format!("uid:{uid}"),
            "applied": {"store_id": null, "revision": 0, "store_sha256": null, "active_profile": null, "status": "inactive"},
            "trusted": null, "last_refused": null, "pending_journal": false, "written_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut ui = sandbox.ui();
    ui.login();
    assert_eq!(ui.snapshot()["mode"], "ok");
    let reply = ui.add_custom(&gw.url, OTHER_KEY, "B");
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(
        std::fs::metadata(&receipt).unwrap().mode() & 0o777,
        0o644,
        "the receipt is not repaired by a UI write"
    );
    let config = sandbox.aitp_dir().join("config.json");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o666)).unwrap();
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["mode"], "repair", "{snapshot}");
    assert_eq!(snapshot["repair"]["code"], "permissions");
    let command = snapshot["repair"]["command"].as_str().unwrap();
    assert!(
        command.starts_with("chmod go-w '") && command.contains("config.json"),
        "{command}"
    );
    assert_eq!(
        std::fs::metadata(&config).unwrap().mode() & 0o777,
        0o666,
        "nothing repaired"
    );
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    // S2: a non-loopback listen address is a repair state and is never
    // connected to.
    let original = std::fs::read(&config).unwrap();
    let listener = listener_on(std::net::Ipv4Addr::UNSPECIFIED);
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut edited: Value = serde_json::from_slice(&original).unwrap();
    edited["listen"] = json!(format!("0.0.0.0:{port}"));
    std::fs::write(&config, serde_json::to_vec_pretty(&edited).unwrap()).unwrap();
    for _ in 0..2 {
        let snapshot = ui.snapshot();
        assert_eq!(snapshot["repair"]["code"], "listen_invalid", "{snapshot}");
    }
    std::thread::sleep(Duration::from_millis(200));
    match listener.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("the invalid listen address was connected to: {other:?}"),
    }
    std::fs::write(&config, &original).unwrap();
    assert_eq!(ui.snapshot()["mode"], "ok");
    // A link: replaced, never re-permissioned through it.
    let real = sandbox.root.join("config-real.json");
    std::fs::rename(&config, &real).unwrap();
    std::os::unix::fs::symlink(&real, &config).unwrap();
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["repair"]["code"], "symlink", "{snapshot}");
    assert!(
        snapshot["repair"]["command"]
            .as_str()
            .unwrap()
            .starts_with("rm '")
    );
    std::fs::remove_file(&config).unwrap();
    std::fs::rename(&real, &config).unwrap();
    assert_eq!(ui.snapshot()["mode"], "ok");
    // S3: the state directory's parent writable by others (no sticky bit):
    // the checked and the read files could differ, so the page refuses;
    // manual steps only. (The parent, not a directory further up: those
    // are pruned when a private directory above them shields them, as the
    // macOS temporary directory does.)
    std::fs::set_permissions(&sandbox.home, std::fs::Permissions::from_mode(0o770)).unwrap();
    let snapshot = ui.snapshot();
    std::fs::set_permissions(&sandbox.home, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(snapshot["repair"]["code"], "path_replaceable", "{snapshot}");
    assert!(snapshot["repair"]["command"].is_null());
    assert!(
        snapshot["repair"]["manual"]
            .as_str()
            .unwrap()
            .contains("粘滞位")
    );
    assert_eq!(ui.snapshot()["mode"], "ok");
}

/// A store with providers A (the one-click one), B and C, where A's
/// profile also sends Haiku to C as `kimi-x` (a hand edit: nothing creates
/// such a profile), B's profile active. Returns (A's profile id, C's id).
fn cross_store(sandbox: &Sandbox, gw: &Gateway) -> (String, String) {
    sandbox.init(&gw.url, STORED_KEY);
    for (name, path) in [("B", "b"), ("C", "c")] {
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            &format!("{}/{path}", gw.url),
            "--api-key",
            OTHER_KEY,
            "--name",
            name,
        ]);
    }
    let path = sandbox.aitp_dir().join("providers.json");
    let mut store = sandbox.store();
    let c = store["providers"][2]["id"].as_str().unwrap().to_string();
    store["schema"] = 2.into();
    for profile in store["profiles"].as_array_mut().unwrap() {
        profile["passthrough"] = true.into();
    }
    store["profiles"][0]["tiers"]["haiku"] = json!({"provider": c, "model": "kimi-x"});
    std::fs::write(&path, serde_json::to_vec_pretty(&store).unwrap()).unwrap();
    sandbox.run(&["profile", "use", "B"]);
    let a_profile = sandbox.store()["profiles"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    (a_profile, c)
}

/// The confirmation of a 409 `route_confirmation`, checked for its shape.
fn route_confirmation(reply: &Reply) -> Value {
    assert_eq!(reply.status, 409, "{}", reply.text());
    assert_eq!(
        reply.json()["error"],
        "route_confirmation",
        "{}",
        reply.text()
    );
    let confirm = reply.json()["confirm"].clone();
    let token = confirm["token"].as_str().unwrap();
    assert_eq!(token.len(), 32);
    assert_eq!(confirm["after"].as_array().unwrap().len(), 5);
    confirm
}

/// Stage 3b-2: every change that needs the cross-provider confirmation
/// (enabling such a profile, a same-origin path change or an egress change
/// of a provider the active one uses) is answered 409 with the rows before
/// and after and a token; nothing is written until the same request comes
/// back with that token. A wrong token, or one for another baseline, is
/// refused. Deleting a provider another profile's tier uses removes that
/// profile too (the page lists it from `removes`).
#[test]
fn cross_provider_changes_need_the_page_confirmation() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    let (a_profile, c) = cross_store(&sandbox, &gw);
    let path = sandbox.aitp_dir().join("providers.json");
    let mut ui = sandbox.ui();
    ui.login();
    let snapshot = ui.snapshot();
    let c_dto = snapshot["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == c.as_str())
        .unwrap()
        .clone();
    assert_eq!(
        c_dto["removes"],
        json!([a_profile, snapshot["profiles"][2]["id"]])
    );
    assert!(
        c_dto["used_by"]
            .as_array()
            .unwrap()
            .contains(&json!({"profile_id": a_profile, "tier": "haiku"}))
    );
    // Enabling the cross-provider profile.
    let bytes = std::fs::read(&path).unwrap();
    let use_path = format!("/api/profiles/{a_profile}/use");
    let baseline = ui.baseline();
    let reply = ui.post(&use_path, &json!({"baseline": baseline}));
    let confirm = route_confirmation(&reply);
    assert_eq!(confirm["after"][2]["provider_id"], c.as_str());
    assert_eq!(confirm["after"][2]["model"], "kimi-x");
    assert_eq!(confirm["before"].as_array().unwrap().len(), 5);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let token = confirm["token"].as_str().unwrap().to_string();
    let reply = ui.post(
        &use_path,
        &json!({"baseline": baseline, "confirm": "0".repeat(32)}),
    );
    route_confirmation(&reply);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let reply = ui.post(&use_path, &json!({"baseline": baseline, "confirm": null}));
    assert_eq!(reply.status, 400);
    let reply = ui.post(&use_path, &json!({"baseline": baseline, "confirm": token}));
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(sandbox.store()["active"]["claude"], a_profile.as_str());
    // The same token after the store moved: the baseline refuses it first.
    let reply = ui.post(&use_path, &json!({"baseline": baseline, "confirm": token}));
    assert_eq!(reply.status, 409);
    assert_eq!(reply.json()["error"], "baseline");
    // C's path and egress are A's route now.
    let edit = format!("/api/providers/{c}/edit");
    for change in [
        json!({"base_url": format!("{}/c2", gw.url)}),
        json!({"egress": {"mode": "direct"}}),
    ] {
        let bytes = std::fs::read(&path).unwrap();
        let mut body = json!({"baseline": ui.baseline(), "credential": null});
        for (key, value) in change.as_object().unwrap() {
            body[key] = value.clone();
        }
        let confirm = route_confirmation(&ui.post(&edit, &body));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        body["confirm"] = confirm["token"].clone();
        let reply = ui.post(&edit, &body);
        assert_eq!(reply.status, 200, "{}", reply.text());
    }
    // The token binds the whole change: two egress proxies that read the
    // same once redacted (other passwords) get other tokens, and one's
    // token does not confirm the other.
    let proxy_body = |password: &str| {
        let baseline = ui.baseline();
        let proxy = format!("http://user:{password}@127.0.0.1:7890");
        json!({"baseline": baseline, "credential": null, "egress": {"mode": "proxy", "proxy": ui.seal(&edit, &baseline, &proxy)}})
    };
    let first = proxy_body("SENTINELPWONE1");
    let second = proxy_body("SENTINELPWTWO2");
    let one = route_confirmation(&ui.post(&edit, &first));
    let two = route_confirmation(&ui.post(&edit, &second));
    assert_eq!(one["after"], two["after"], "the rows read the same");
    assert_ne!(one["token"], two["token"]);
    let bytes = std::fs::read(&path).unwrap();
    let mut crossed = second.clone();
    crossed["confirm"] = one["token"].clone();
    route_confirmation(&ui.post(&edit, &crossed));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let stored = sandbox.store();
    assert_eq!(stored["providers"][2]["base_url"], format!("{}/c2", gw.url));
    assert_eq!(stored["providers"][2]["egress"]["mode"], "direct");
    assert_eq!(one["egress_changed"], json!(["haiku"]));
    assert_eq!(one["egress_credentials_changed"], json!([]));
    // Committed with the first proxy; then only its password changes: the
    // rows read the same, the confirmation says the credentials changed
    // (and never shows them).
    let mut committed = first.clone();
    committed["confirm"] = one["token"].clone();
    let reply = ui.post(&edit, &committed);
    assert_eq!(reply.status, 200, "{}", reply.text());
    let third = proxy_body("SENTINELPWTHREE3");
    let reply = ui.post(&edit, &third);
    let three = route_confirmation(&reply);
    assert_eq!(three["egress_changed"], json!(["haiku"]));
    assert_eq!(three["egress_credentials_changed"], json!(["haiku"]));
    assert_eq!(three["before"][2]["egress"], three["after"][2]["egress"]);
    for secret in ["SENTINELPWONE1", "SENTINELPWTHREE3"] {
        assert!(
            !reply.text().contains(secret),
            "{secret} in {}",
            reply.text()
        );
    }
    // A rename changes no destination: no confirmation.
    let reply = ui.post(
        &edit,
        &json!({"baseline": ui.baseline(), "name": "C2", "credential": null}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    // Back on B, deleting C removes A's profile with it (listed).
    sandbox.run(&["profile", "use", "B"]);
    let reply = ui.post(
        &format!("/api/providers/{c}/delete"),
        &json!({"baseline": ui.baseline()}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    let store = sandbox.store();
    assert!(
        store["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["id"] != a_profile.as_str())
    );
}

/// Stage 3b-1 confirm round: a strict profile whose default tier forwards
/// nothing (no model, passthrough off) and whose family tiers all go to
/// another provider still sends `/v1/models` to its default provider, so
/// changing that provider's address or egress needs the confirmation.
#[test]
fn a_default_provider_that_only_serves_models_still_needs_the_confirmation() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    for (name, path) in [("B", "b"), ("C", "c")] {
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            &format!("{}/{path}", gw.url),
            "--api-key",
            OTHER_KEY,
            "--name",
            name,
        ]);
    }
    let path = sandbox.aitp_dir().join("providers.json");
    let mut store = sandbox.store();
    let b = store["providers"][1]["id"].as_str().unwrap().to_string();
    let c = store["providers"][2]["id"].as_str().unwrap().to_string();
    store["schema"] = 2.into();
    for profile in store["profiles"].as_array_mut().unwrap() {
        profile["passthrough"] = true.into();
    }
    let profile = &mut store["profiles"][1];
    profile["passthrough"] = false.into();
    for tier in ["opus", "sonnet", "haiku", "fable"] {
        profile["tiers"][tier] = json!({"provider": c, "model": "kimi-x"});
    }
    let b_profile = profile["id"].as_str().unwrap().to_string();
    std::fs::write(&path, serde_json::to_vec_pretty(&store).unwrap()).unwrap();
    sandbox.run(&["profile", "use", &b_profile, "--yes"]);
    let mut ui = sandbox.ui();
    ui.login();
    let bytes = std::fs::read(&path).unwrap();
    let edit = format!("/api/providers/{b}/edit");
    for body in [
        json!({"baseline": ui.baseline(), "base_url": format!("{}/b2", gw.url), "credential": null}),
        json!({"baseline": ui.baseline(), "credential": null, "egress": {"mode": "direct"}}),
    ] {
        let confirm = route_confirmation(&ui.post(&edit, &body));
        // The default tier forwards nothing, but /v1/models goes to B.
        assert_eq!(confirm["after"][4]["forwards"], false);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

/// Raw bytes to a POST endpoint (duplicate keys cannot be built as a
/// `Value`).
fn post_raw(ui: &Ui, path: &str, body: &str) -> Reply {
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\nContent-Type: application/json\r\nX-AITP-Session: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        ui.host(),
        ui.origin(),
        ui.session.as_ref().unwrap(),
        body.len()
    );
    raw(ui.port, request.as_bytes())
}

/// Stage 3b-2, `POST /api/profiles/<id>`: the tier DTO (three states, the
/// preview from the same read), strict bodies (unknown, repeated, `null`
/// and provider fields refused), `unchanged` for an empty form, a page
/// that does not send a tier never clears it, the first schema 2 save with
/// the proxy not running ("saved only"), an inactive profile's edit not
/// waited on, a stale baseline refused with nothing written, and the
/// errors of an invalid mapping.
#[test]
fn mapping_writes_through_the_page() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    sandbox.run(&[
        "provider",
        "add",
        "--base-url",
        &format!("{}/b", gw.url),
        "--api-key",
        OTHER_KEY,
        "--name",
        "B",
    ]);
    let path = sandbox.aitp_dir().join("providers.json");
    let mut ui = sandbox.ui();
    ui.login();
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["store_schema"], 1);
    let profile = snapshot["profiles"][0].clone();
    let a = profile["provider_id"].as_str().unwrap().to_string();
    let id = profile["id"].as_str().unwrap().to_string();
    let b_profile = snapshot["profiles"][1]["id"].as_str().unwrap().to_string();
    let tiers: Vec<&str> = profile["tiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["tier"].as_str().unwrap())
        .collect();
    assert_eq!(tiers, ["opus", "sonnet", "haiku", "fable", "default"]);
    assert_eq!(profile["tiers"][0]["state"], "inherit");
    assert_eq!(profile["tiers"][4]["state"], "keep");
    assert_eq!(profile["tiers"][0]["provider_id"], a.as_str());
    assert_eq!(profile["passthrough"], true);
    assert_eq!(profile["preview"][0]["sent"], "claude-opus-5-5");
    assert_eq!(profile["preview"][0]["rule"], "passthrough");
    assert_eq!(snapshot["providers"][0]["in_active_route"], true);
    assert_eq!(snapshot["providers"][1]["in_active_route"], false);
    let endpoint = format!("/api/profiles/{id}");
    // An empty form: unchanged, nothing written.
    let bytes = std::fs::read(&path).unwrap();
    let reply = ui.post(&endpoint, &json!({"baseline": ui.baseline()}));
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(reply.json()["disk"], "unchanged");
    assert_eq!(reply.json()["proxy"], "not_waited");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    // Strict bodies.
    let baseline = ui.baseline();
    for body in [
        json!({"baseline": baseline, "extra": 1}),
        json!({"baseline": baseline, "tiers": null}),
        json!({"baseline": baseline, "passthrough": null}),
        json!({"baseline": baseline, "tiers": {"opus": null}}),
        json!({"baseline": baseline, "tiers": {"sonnet_1m": {"op": "keep"}}}),
        json!({"baseline": baseline, "tiers": {"opus": {"op": "set", "model": "x", "provider": a}}}),
        json!({"baseline": baseline, "tiers": {"opus": {"op": "keep", "model": "x"}}}),
        json!({"baseline": baseline, "tiers": {"opus": {"op": "set"}}}),
        json!({"baseline": baseline, "tiers": {"opus": {"op": "remove", "model": null}}}),
        json!({"baseline": baseline, "tiers": {"opus": {"op": "rename", "model": "x"}}}),
        // Objects only (serde would take a struct written as an array).
        json!({"baseline": baseline, "tiers": [{"op": "keep"}]}),
        json!({"baseline": baseline, "tiers": {"opus": ["set", "model-a"]}}),
    ] {
        let reply = ui.post(&endpoint, &body);
        assert_eq!(reply.status, 400, "{body}: {}", reply.text());
    }
    let reply = post_raw(
        &ui,
        &endpoint,
        &format!(r#"{{"baseline":"{baseline}","passthrough":true,"passthrough":false}}"#),
    );
    assert_eq!(reply.status, 400);
    let reply = post_raw(
        &ui,
        &endpoint,
        &format!(
            r#"{{"baseline":"{baseline}","tiers":{{"opus":{{"op":"keep"}},"opus":{{"op":"remove"}}}}}}"#
        ),
    );
    assert_eq!(reply.status, 400);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    // Invalid mappings.
    let reply = ui.post(
        &endpoint,
        &json!({"baseline": baseline, "tiers": {"default": {"op": "set", "model": " glm"}}}),
    );
    assert_eq!(reply.status, 400);
    assert_eq!(reply.json()["error"], "mapping_invalid");
    assert!(reply.json()["message"].as_str().unwrap().contains("其他"));
    let reply = ui.post(
        &endpoint,
        &json!({"baseline": baseline, "tiers": {"default": {"op": "remove"}}}),
    );
    assert_eq!(reply.json()["error"], "mapping_invalid");
    // The first schema 2 save, proxy not running: saved only.
    let reply = ui.post(
        &endpoint,
        &json!({"baseline": baseline, "tiers": {"opus": {"op": "set", "model": "glm-5"}, "fable": {"op": "set", "model": "glm-5-plus"}}}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(reply.json()["disk"], "committed");
    assert_eq!(reply.json()["proxy"], "not_running");
    assert_eq!(sandbox.store()["schema"], 2);
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["store_schema"], 2);
    let profile = &snapshot["profiles"][0];
    assert_eq!(profile["tiers"][0]["state"], "model");
    assert_eq!(profile["tiers"][0]["model"], "glm-5");
    assert_eq!(profile["preview"][0]["sent"], "glm-5");
    assert_eq!(profile["preview"][0]["rule"], "mapped");
    // A page that sends only passthrough never clears Fable; strict mode
    // shows the refused tiers.
    let reply = ui.post(
        &endpoint,
        &json!({"baseline": ui.baseline(), "passthrough": false}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    let store = sandbox.store();
    assert_eq!(
        store["profiles"][0]["tiers"]["fable"]["model"],
        "glm-5-plus"
    );
    let snapshot = ui.snapshot();
    let profile = &snapshot["profiles"][0];
    assert_eq!(profile["tiers"][1]["forwards"], false);
    assert_eq!(profile["preview"][1]["refused"], "mapping_not_mapped");
    // `rotated_from` (rotate-secret's record of the replaced secret) is
    // never shown, and the page has no field that writes it.
    let marker = "ab".repeat(32);
    let mut store = sandbox.store();
    store["rotated_from"] = marker.clone().into();
    std::fs::write(&path, serde_json::to_vec_pretty(&store).unwrap()).unwrap();
    let reply = ui.get("/api/snapshot");
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert!(!reply.text().contains(&marker));
    assert!(!reply.text().contains("rotated_from"));
    let reply = ui.post(
        &endpoint,
        &json!({"baseline": ui.baseline(), "rotated_from": null}),
    );
    assert_eq!(reply.status, 400);
    // Settings model hints carry the variable and its handling only: a
    // variable holding a stored key never reaches the page.
    let settings_path = sandbox.home.join(".claude/settings.json");
    let mut settings: Value =
        serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
    settings["env"]["ANTHROPIC_MODEL"] = STORED_KEY.into();
    settings["env"]["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = "glm-5".into();
    std::fs::write(
        &settings_path,
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
    let reply = ui.get("/api/snapshot");
    assert!(!reply.text().contains(STORED_KEY), "{}", reply.text());
    let hints = reply.json()["model_hints"].clone();
    assert_eq!(
        hints,
        json!([
            {"variable": "ANTHROPIC_MODEL", "tier": null},
            {"variable": "ANTHROPIC_DEFAULT_HAIKU_MODEL", "tier": "opus"},
        ])
    );
    // A stale baseline: refused, nothing written.
    let bytes = std::fs::read(&path).unwrap();
    let reply = ui.post(
        &endpoint,
        &json!({"baseline": baseline, "passthrough": true}),
    );
    assert_eq!(reply.status, 409);
    assert_eq!(reply.json()["error"], "baseline");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    // An inactive profile's edit: saved, not waited on.
    let reply = ui.post(
        &format!("/api/profiles/{b_profile}"),
        &json!({"baseline": ui.baseline(), "tiers": {"haiku": {"op": "set", "model": "glm-4.5-air"}}}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(reply.json()["proxy"], "not_waited");
    // A tier on another provider (hand edit): its override is not removed.
    let mut store = sandbox.store();
    let b = store["providers"][1]["id"].clone();
    store["profiles"][0]["tiers"]["haiku"] = json!({"provider": b, "model": "kimi-x"});
    std::fs::write(&path, serde_json::to_vec_pretty(&store).unwrap()).unwrap();
    let reply = ui.post(
        &endpoint,
        &json!({"baseline": ui.baseline(), "tiers": {"haiku": {"op": "remove"}}}),
    );
    assert_eq!(reply.status, 400);
    assert_eq!(reply.json()["error"], "cross_provider_remove");
    // Renaming its target moves where "kimi-x" goes (B → refused): the
    // active route changes, so it is confirmed first.
    let body =
        json!({"baseline": ui.baseline(), "tiers": {"haiku": {"op": "set", "model": "kimi-y"}}});
    let confirm = route_confirmation(&ui.post(&endpoint, &body));
    // The tiers read the same; the names say where each moves (strict
    // mode: a name no tier sends is refused locally).
    assert_eq!(
        confirm["names"],
        json!([
            {"name": "kimi-x", "before": "B", "after": null},
            {"name": "kimi-y", "before": null, "after": "B"},
        ])
    );
    let mut confirmed = body.clone();
    confirmed["confirm"] = confirm["token"].clone();
    let reply = ui.post(&endpoint, &confirmed);
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(
        sandbox.store()["profiles"][0]["tiers"]["haiku"]["model"],
        "kimi-y"
    );
}

/// Stage 3b-2 with a running proxy: a page mapping edit of the active
/// profile asks the proxy's capabilities first (supported), and the
/// result is "applied"; the snapshot's saved status follows the receipt.
#[cfg(target_os = "linux")]
#[test]
fn a_page_mapping_edit_is_applied_by_the_running_proxy() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    let _background = Background(&sandbox);
    let (code, text) = sandbox.managed(&["init", "--base-url", &gw.url, "--api-key", STORED_KEY]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("代理已生效"), "{text}");
    let mut ui = sandbox.ui();
    ui.login();
    let snapshot = ui.snapshot();
    let id = snapshot["profiles"][0]["id"].as_str().unwrap().to_string();
    let reply = ui.post(
        &format!("/api/profiles/{id}"),
        &json!({"baseline": ui.baseline(), "tiers": {"opus": {"op": "set", "model": "glm-5"}}}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(reply.json()["proxy"], "applied", "{}", reply.text());
    let snapshot = ui.snapshot();
    assert_eq!(snapshot["store_schema"], 2);
    assert_eq!(snapshot["saved_status"], "applied");
    assert_eq!(snapshot["proxy"]["state"], "applied");
}

/// Multi-environment routes in the old layout: `/api/env/<current id>/…`
/// is served only while `<root>/services.json` is exactly absent. Once it
/// appears after the page started (a migration) and cannot be read, or
/// cannot be examined, current-environment reads and writes answer 409
/// like `/api/environments` (in the new layout the unprefixed routes too;
/// in the old layout they keep their behaviour).
#[test]
fn environment_routes_follow_the_layout_after_start() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    sandbox.init(&gw.url, STORED_KEY);
    let mut ui = sandbox.ui();
    ui.login();
    let write = "/api/env/default/profiles/c_0123456789ab/use";
    let assert_served = |ui: &Ui| {
        assert_eq!(ui.get("/api/environments").status, 200);
        assert_eq!(ui.get("/api/env/default/snapshot").status, 200);
        assert_eq!(ui.get("/api/env/default/diagnostics").status, 200);
        assert_eq!(ui.get("/api/snapshot").status, 200);
        // Reaches the handler (strict body: refused there, not by the gate).
        let reply = ui.post(write, &json!({}));
        assert_ne!(reply.status, 409, "{}", reply.text());
    };
    let assert_refused = |ui: &Ui, why: &str, code: &str| {
        for path in [
            "/api/environments",
            "/api/env/default/snapshot",
            "/api/env/default/diagnostics",
        ] {
            let reply = ui.get(path);
            assert_eq!(reply.status, 409, "{why} {path}: {}", reply.text());
            assert_eq!(reply.json()["error"], code, "{why} {path}");
        }
        let reply = ui.post(write, &json!({}));
        assert_eq!(reply.status, 409, "{why}: {}", reply.text());
        assert_eq!(reply.json()["error"], code, "{why}");
        // The unprefixed routes of the new layout go through the same
        // registry check.
        let reply = ui.get("/api/snapshot");
        assert_eq!(reply.status, 409, "{why}: {}", reply.text());
        assert_eq!(reply.json()["error"], code, "{why}");
    };
    assert_served(&ui);
    let services = sandbox.aitp_dir().join("services.json");
    // Created after the page started: the new layout, whose registry
    // cannot be read here (never taken for the old layout).
    std::fs::write(&services, b"{}").unwrap();
    assert_refused(&ui, "services.json exists", "registry_unreadable");
    std::fs::remove_file(&services).unwrap();
    assert_served(&ui);
    // A dangling link: present but unreadable, never the old layout.
    std::os::unix::fs::symlink(sandbox.root.join("nowhere"), &services).unwrap();
    assert_refused(&ui, "dangling link", "registry_unreadable");
    std::fs::remove_file(&services).unwrap();
    assert_served(&ui);
    // Cannot be examined at all (no search permission on the directory;
    // root is not stopped by modes, so only checked as another user).
    if unsafe { libc::geteuid() } != 0 {
        let dir = sandbox.aitp_dir();
        let mode = std::fs::metadata(&dir).unwrap().mode() & 0o777;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o600)).unwrap();
        let reply = ui.get("/api/env/default/snapshot");
        let post = ui.post(write, &json!({}));
        // The unprefixed route too: never served as the old layout.
        let plain = ui.get("/api/snapshot");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(reply.status, 409, "{}", reply.text());
        assert_eq!(reply.json()["error"], "layout_unsupported");
        assert_eq!(post.status, 409, "{}", post.text());
        assert_eq!(plain.status, 409, "{}", plain.text());
        assert_eq!(plain.json()["error"], "layout_unsupported");
        assert_served(&ui);
    }
}

type HealthSeen = Arc<Mutex<Vec<(String, String, Vec<(String, String)>)>>>;

/// Custom mock HTTP server for Codex / Antigravity `/health` probe tests:
/// records `(method, path, headers)` and responds with scripted status.
struct HealthMock {
    url: String,
    seen: HealthSeen,
}

fn health_mock(status: u16, extra_header: Option<(&'static str, &'static str)>) -> HealthMock {
    let listener = loopback_listener();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let mut lines = text.split("\r\n");
            let first = lines.next().unwrap_or_default();
            let mut parts = first.split(' ');
            let method = parts.next().unwrap_or_default().to_string();
            let path = parts.next().unwrap_or_default().to_string();
            let headers: Vec<(String, String)> = lines
                .filter_map(|line| line.split_once(':'))
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                .collect();
            log.lock().unwrap().push((method, path, headers));
            let body = r#"{"ok":true}"#;
            let extra = extra_header
                .map(|(k, v)| format!("{k}: {v}\r\n"))
                .unwrap_or_default();
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    HealthMock { url, seen }
}

/// Codex multi-provider WebUI flow:
/// - strictly read-only snapshot showing `(pending)` before migration without
///   writing `codex-providers.json`;
/// - sealed add (AAD bound to full scoped path) with proxy password redaction;
/// - sealed edit (empty api_key preserves original key, then key + egress edit);
/// - hot-switch + config.json projection + refusing active deletion;
/// - non-billable `/health` test (200 ok, 404 lenient, 302 refused, zero creds);
/// - delete inactive + diagnostics scrubbing.
#[test]
fn codex_ui_snapshot_readonly_and_crud_sealed_and_health_test() {
    const CODEX_KEY_A: &str = "SENTINEL-CODEX-KEY-AAA111";
    const CODEX_KEY_B: &str = "SENTINEL-CODEX-KEY-BBB222";
    const CODEX_KEY_B2: &str = "SENTINEL-CODEX-KEY-CCC333";

    let sandbox = Sandbox::new();
    let gw = gateway();
    let health_ok = health_mock(200, None);
    let health_404 = health_mock(404, None);
    let health_302 = health_mock(302, Some(("Location", "http://127.0.0.1:9/elsewhere")));

    sandbox.init(&gw.url, STORED_KEY);
    sandbox.run(&[
        "init-codex",
        "--base-url",
        &gw.url,
        "--api-key",
        CODEX_KEY_A,
    ]);
    // Remove codex-providers.json to verify strictly read-only pending view.
    let codex_store_path = sandbox.aitp_dir().join("codex-providers.json");
    assert!(codex_store_path.exists());
    std::fs::remove_file(&codex_store_path).unwrap();

    let mut ui = sandbox.ui();
    ui.login();

    // 1. Read-only snapshot shows pending migration without writing to disk.
    let snap = ui.get("/api/env/default/snapshot");
    assert_eq!(snap.status, 200, "{}", snap.text());
    assert!(!snap.text().contains(CODEX_KEY_A));
    let snap_json = snap.json();
    assert_eq!(snap_json["codex"]["supported"], true);
    assert_eq!(snap_json["codex"]["configured"], true);
    assert_eq!(snap_json["codex"]["pending_migration"], true);
    assert_eq!(snap_json["codex"]["baseline"], "pending");
    assert!(snap_json["codex"]["active_id"].is_null());
    assert_eq!(snap_json["codex"]["providers"].as_array().unwrap().len(), 1);
    assert_eq!(snap_json["codex"]["providers"][0]["id"], "(pending)");
    assert_eq!(snap_json["codex"]["providers"][0]["credential"], "****A111");
    assert!(
        !codex_store_path.exists(),
        "read-only snapshot must NOT trigger persistent migration"
    );

    // 2. Wrong AAD path AND cross-field ciphertext substitution (`proxy` -> `api_key`) are rejected.
    let add_path = "/api/env/default/codex/providers";
    let bad_aad = ui.post(
        add_path,
        &json!({
            "baseline": "pending",
            "name": "Codex B",
            "base_url": health_ok.url,
            "api_key": ui.seal_field("/api/codex/providers", "pending", "api_key", CODEX_KEY_B),
            "egress": {"mode": "inherit"},
            "activate": false,
        }),
    );
    assert_eq!(bad_aad.status, 400, "{}", bad_aad.text());
    assert_eq!(bad_aad.json()["error"], "credential_sealed");

    let proxy_url = format!("http://puser:{PROXY_PASSWORD}@127.0.0.1:7890");
    let cross_field = ui.post(
        add_path,
        &json!({
            "baseline": "pending",
            "name": "Codex CrossField",
            "base_url": health_ok.url,
            "api_key": ui.seal_field(add_path, "pending", "proxy", &proxy_url),
            "egress": {"mode": "inherit"},
        }),
    );
    assert_eq!(cross_field.status, 400, "{}", cross_field.text());
    assert_eq!(cross_field.json()["error"], "credential_sealed");

    // 2b. Failed mutation while pending MUST NOT persist `codex-providers.json`!
    let failed_dup_name = snap_json["codex"]["providers"][0]["name"]
        .as_str()
        .unwrap()
        .to_string();
    let failed_add = ui.post(
        add_path,
        &json!({
            "baseline": "pending",
            "name": failed_dup_name,
            "base_url": health_ok.url,
            "api_key": ui.seal_field(add_path, "pending", "api_key", CODEX_KEY_B),
            "egress": {"mode": "inherit"},
        }),
    );
    assert_eq!(failed_add.status, 400, "{}", failed_add.text());
    assert_eq!(failed_add.json()["error"], "name_taken");
    assert!(
        !codex_store_path.exists(),
        "failed add while pending must NOT persist codex-providers.json"
    );
    let failed_use = ui.post(
        "/api/env/default/codex/providers/cx_000000000000/use",
        &json!({"baseline": "pending"}),
    );
    assert_eq!(failed_use.status, 404, "{}", failed_use.text());
    assert!(
        !codex_store_path.exists(),
        "404 use while pending must NOT persist codex-providers.json"
    );

    // 3. Valid sealed add with custom proxy password migrates A and adds B.
    let added = ui.post(
        add_path,
        &json!({
            "baseline": "pending",
            "name": "Codex B",
            "base_url": format!("{}/v1", health_ok.url),
            "api_key": ui.seal_field(add_path, "pending", "api_key", CODEX_KEY_B),
            "egress": {"mode": "proxy", "proxy": ui.seal_field(add_path, "pending", "proxy", &proxy_url)},
            "activate": false,
        }),
    );
    assert_eq!(added.status, 200, "{}", added.text());
    let added_json = added.json();
    assert_eq!(added_json["disk"], "committed");
    let id_b = added_json["id"].as_str().unwrap().to_string();
    assert!(id_b.starts_with("cx_"), "{id_b}");
    assert!(codex_store_path.exists());

    // Snapshot now shows migrated store with 2 providers and zero secrets.
    let snap2 = ui.get("/api/env/default/snapshot");
    assert_eq!(snap2.status, 200);
    let snap2_text = snap2.text();
    for secret in [CODEX_KEY_A, CODEX_KEY_B, PROXY_PASSWORD] {
        assert!(!snap2_text.contains(secret), "secret leaked in snapshot");
    }
    let snap2_json = snap2.json();
    assert_eq!(snap2_json["codex"]["pending_migration"], false);
    let baseline = snap2_json["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let id_a = snap2_json["codex"]["active_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(id_a.starts_with("cx_"));
    assert_ne!(id_a, id_b);
    let prov_b = snap2_json["codex"]["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id_b)
        .unwrap();
    assert_eq!(prov_b["base_url"], health_ok.url);
    assert_eq!(prov_b["credential"], "****B222");
    assert_eq!(prov_b["egress"]["mode"], "proxy");

    // 4. Edit with api_key: null preserves CODEX_KEY_B while updating name & egress.
    let edit_path = format!("/api/env/default/codex/providers/{id_b}/edit");
    let edited1 = ui.post(
        &edit_path,
        &json!({
            "baseline": baseline,
            "name": "Codex B Renamed",
            "api_key": null,
            "egress": {"mode": "direct"},
        }),
    );
    assert_eq!(edited1.status, 200, "{}", edited1.text());
    assert_eq!(edited1.json()["disk"], "committed");
    let on_disk: Value =
        serde_json::from_slice(&std::fs::read(&codex_store_path).unwrap()).unwrap();
    let disk_b = on_disk["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id_b)
        .unwrap();
    assert_eq!(disk_b["name"], "Codex B Renamed");
    assert_eq!(disk_b["api_key"], CODEX_KEY_B);
    assert_eq!(disk_b["egress"]["mode"], "direct");

    // 5. Edit changing origin (host or HTTPS->HTTP downgrade) WITHOUT new api_key MUST be refused!
    let baseline = ui.snapshot()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let bad_origin_edit = ui.post(
        &edit_path,
        &json!({
            "baseline": baseline,
            "base_url": "https://other-origin.example",
            "api_key": null,
        }),
    );
    assert_eq!(bad_origin_edit.status, 400, "{}", bad_origin_edit.text());
    assert_eq!(bad_origin_edit.json()["error"], "credential_required");
    // Same-origin HTTPS -> HTTP downgrade without new api_key is also refused.
    let https_url = health_ok.url.replacen("http://", "https://", 1);
    let upgrade_with_key = ui.post(
        &edit_path,
        &json!({
            "baseline": baseline,
            "base_url": https_url,
            "api_key": ui.seal_field(&edit_path, &baseline, "api_key", CODEX_KEY_B),
        }),
    );
    assert_eq!(upgrade_with_key.status, 200, "{}", upgrade_with_key.text());
    let baseline = ui.snapshot()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let downgrade_no_key = ui.post(
        &edit_path,
        &json!({
            "baseline": baseline,
            "base_url": health_ok.url,
            "api_key": null,
        }),
    );
    assert_eq!(downgrade_no_key.status, 400, "{}", downgrade_no_key.text());
    assert_eq!(downgrade_no_key.json()["error"], "credential_required");

    // 5b. Edit with new sealed api_key rotates the key and restores loopback URL.
    let edited2 = ui.post(
        &edit_path,
        &json!({
            "baseline": baseline,
            "base_url": health_ok.url,
            "api_key": ui.seal_field(&edit_path, &baseline, "api_key", CODEX_KEY_B2),
        }),
    );
    assert_eq!(edited2.status, 200, "{}", edited2.text());
    let on_disk: Value =
        serde_json::from_slice(&std::fs::read(&codex_store_path).unwrap()).unwrap();
    let disk_b = on_disk["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id_b)
        .unwrap();
    assert_eq!(disk_b["api_key"], CODEX_KEY_B2);

    // 6. Hot-switch to B and verify config.json compatibility projection.
    let baseline = ui.snapshot()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let switched = ui.post(
        &format!("/api/env/default/codex/providers/{id_b}/use"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(switched.status, 200, "{}", switched.text());
    assert_eq!(switched.json()["active_id"], id_b);
    let cfg: Value =
        serde_json::from_slice(&std::fs::read(sandbox.aitp_dir().join("config.json")).unwrap())
            .unwrap();
    assert_eq!(cfg["providers"]["codex"]["base_url"], health_ok.url);
    assert_eq!(cfg["providers"]["codex"]["api_key"], CODEX_KEY_B2);

    // 7. Refuses deleting active provider B.
    let baseline = ui.snapshot()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let del_active = ui.post(
        &format!("/api/env/default/codex/providers/{id_b}/delete"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(del_active.status, 409, "{}", del_active.text());
    assert_eq!(del_active.json()["error"], "provider_active");

    // 8. Non-billable health test on B (200 -> health, zero credentials sent).
    let tested = ui.post(
        &format!("/api/env/default/codex/providers/{id_b}/test"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(tested.status, 200, "{}", tested.text());
    assert_eq!(tested.json()["ok"], true);
    assert_eq!(tested.json()["via"], "health");
    assert_eq!(tested.json()["status"], 200);
    {
        let seen = health_ok.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "GET");
        assert_eq!(seen[0].1, "/health");
        assert!(
            !seen[0]
                .2
                .iter()
                .any(|(k, _)| k == "authorization" || k == "x-api-key")
        );
    }

    // Add a 404 server and verify Health::Lenient accepts 404 as reachable.
    let add_404 = ui.post(
        add_path,
        &json!({
            "baseline": baseline,
            "name": "Codex 404",
            "base_url": health_404.url,
            "api_key": ui.seal_field(add_path, &baseline, "api_key", "sk-codex-404-key"),
            "egress": {"mode": "direct"},
        }),
    );
    assert_eq!(add_404.status, 200, "{}", add_404.text());
    let id_404 = add_404.json()["id"].as_str().unwrap().to_string();
    let baseline = ui.snapshot()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let test_404 = ui.post(
        &format!("/api/env/default/codex/providers/{id_404}/test"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(test_404.status, 200, "{}", test_404.text());
    assert_eq!(test_404.json()["ok"], true);
    assert_eq!(test_404.json()["via"], "health_lenient");
    assert_eq!(test_404.json()["status"], 404);

    // Add a 302 redirect server and verify redirect is NOT followed.
    let add_302 = ui.post(
        add_path,
        &json!({
            "baseline": baseline,
            "name": "Codex 302",
            "base_url": health_302.url,
            "api_key": ui.seal_field(add_path, &baseline, "api_key", "sk-codex-302-key"),
            "egress": {"mode": "direct"},
        }),
    );
    assert_eq!(add_302.status, 200, "{}", add_302.text());
    let id_302 = add_302.json()["id"].as_str().unwrap().to_string();
    let baseline = ui.snapshot()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let test_302 = ui.post(
        &format!("/api/env/default/codex/providers/{id_302}/test"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(test_302.status, 200, "{}", test_302.text());
    assert_eq!(test_302.json()["ok"], false);
    assert_eq!(test_302.json()["stage"], "http");
    assert_eq!(test_302.json()["status"], 302);

    // 9. Delete inactive provider A succeeds.
    let del_a = ui.post(
        &format!("/api/env/default/codex/providers/{id_a}/delete"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(del_a.status, 200, "{}", del_a.text());
    assert_eq!(del_a.json()["disk"], "committed");

    // 10. Diagnostics includes Codex summary and scrubs every secret.
    let diag = ui.get("/api/env/default/diagnostics").text();
    assert!(diag.contains("Codex 服务商"), "{diag}");
    for secret in [CODEX_KEY_A, CODEX_KEY_B, CODEX_KEY_B2, PROXY_PASSWORD] {
        assert!(!diag.contains(secret), "secret leaked in diagnostics");
    }
}

/// Codex hot-switch through `aitp ui` against a live background proxy:
/// confirms the running proxy picks up the switch and publishes an
/// authenticated receipt (`proxy: "applied"`).
#[cfg(target_os = "linux")]
#[test]
fn codex_ui_hot_switch_applies_on_running_proxy() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    let _background = Background(&sandbox);
    let (code, text) = sandbox.managed(&["init", "--base-url", &gw.url, "--api-key", STORED_KEY]);
    assert_eq!(code, Some(0), "{text}");
    let (code, text) = sandbox.managed(&[
        "init-codex",
        "--base-url",
        &gw.url,
        "--api-key",
        "sk-codex-live-a",
    ]);
    assert_eq!(code, Some(0), "{text}");

    let mut ui = sandbox.ui();
    ui.login();
    let baseline = ui.snapshot()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let add_path = "/api/env/default/codex/providers";
    let added = ui.post(
        add_path,
        &json!({
            "baseline": baseline,
            "name": "Codex Live B",
            "base_url": gw.url,
            "api_key": ui.seal_field(add_path, &baseline, "api_key", "sk-codex-live-b"),
            "egress": {"mode": "direct"},
            "activate": false,
        }),
    );
    assert_eq!(added.status, 200, "{}", added.text());
    let id_b = added.json()["id"].as_str().unwrap().to_string();

    let baseline = ui.snapshot()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let switched = ui.post(
        &format!("/api/env/default/codex/providers/{id_b}/use"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(switched.status, 200, "{}", switched.text());
    assert_eq!(switched.json()["proxy"], "applied", "{}", switched.text());
    let snap = ui.snapshot();
    assert_eq!(snap["codex"]["active_id"], id_b);
    assert_eq!(snap["codex"]["receipt"]["status"], "applied", "{snap}");
}

/// Antigravity multi-provider WebUI flow:
/// - strictly read-only snapshot showing `(pending)` before migration;
/// - sealed add / edit (empty api_key keeps key, egress update);
/// - zero-relogin hot-switch preserving `placeholder_refresh` and
///   `placeholder_access` verbatim in `agy-gateway.json`;
/// - refusing active deletion + non-billable `/health` test + diagnostics scrubbing.
#[test]
fn agy_ui_snapshot_readonly_crud_zero_relogin_and_health_test() {
    const AGY_KEY_A: &str = "SENTINEL-AGY-KEY-AAA111";
    const AGY_KEY_B: &str = "SENTINEL-AGY-KEY-BBB222";

    let sandbox = Sandbox::new();
    let gw = gateway();
    let health_ok = health_mock(200, None);
    let fake_agy = sandbox.bin.join("agy");
    std::fs::write(&fake_agy, "#!/bin/sh\necho '1.5.32'\n").unwrap();
    std::fs::set_permissions(&fake_agy, std::fs::Permissions::from_mode(0o755)).unwrap();
    sandbox.init(&gw.url, STORED_KEY);
    sandbox.run(&[
        "init-antigravity",
        "--base-url",
        &gw.url,
        "--api-key",
        AGY_KEY_A,
    ]);

    let agy_gw_path = sandbox.aitp_dir().join("agy-gateway.json");
    let agy_store_path = sandbox.aitp_dir().join("agy-providers.json");
    assert!(agy_gw_path.exists());
    assert!(agy_store_path.exists());
    let initial_gw: Value = serde_json::from_slice(&std::fs::read(&agy_gw_path).unwrap()).unwrap();
    let orig_refresh = initial_gw["active"]["placeholder_refresh"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_access = initial_gw["active"]["placeholder_access"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_gen = initial_gw["active"]["generation"].as_u64().unwrap();

    // Remove agy-providers.json to verify strictly read-only pending view.
    std::fs::remove_file(&agy_store_path).unwrap();

    let mut ui = sandbox.ui();
    ui.login();

    // 1. Read-only snapshot shows pending migration without writing agy-providers.json.
    let snap = ui.get("/api/env/default/snapshot");
    assert_eq!(snap.status, 200, "{}", snap.text());
    assert!(!snap.text().contains(AGY_KEY_A));
    assert!(!snap.text().contains(&orig_refresh));
    let snap_json = snap.json();
    assert_eq!(snap_json["antigravity"]["supported"], true);
    assert_eq!(snap_json["antigravity"]["configured"], true);
    assert_eq!(snap_json["antigravity"]["pending_migration"], true);
    assert_eq!(snap_json["antigravity"]["baseline"], "pending");
    assert_eq!(snap_json["antigravity"]["providers"][0]["id"], "(pending)");
    assert!(
        !agy_store_path.exists(),
        "read-only snapshot must NOT create agy-providers.json"
    );

    // 2. Rejects remote plain http:// URL for Antigravity, AND failed pending writes
    //    must NOT persist agy-providers.json!
    let add_path = "/api/env/default/agy/providers";
    let bad_url = ui.post(
        add_path,
        &json!({
            "baseline": "pending",
            "name": "Bad Remote HTTP",
            "base_url": "http://remote.example",
            "api_key": ui.seal_field(add_path, "pending", "api_key", AGY_KEY_B),
            "egress": {"mode": "inherit"},
        }),
    );
    assert_eq!(bad_url.status, 400, "{}", bad_url.text());
    assert_eq!(bad_url.json()["error"], "base_url_invalid");
    assert!(!agy_store_path.exists());

    let agy_dup_name = snap_json["antigravity"]["providers"][0]["name"]
        .as_str()
        .unwrap()
        .to_string();
    let failed_agy_add = ui.post(
        add_path,
        &json!({
            "baseline": "pending",
            "name": agy_dup_name,
            "base_url": health_ok.url,
            "api_key": ui.seal_field(add_path, "pending", "api_key", AGY_KEY_B),
            "egress": {"mode": "inherit"},
        }),
    );
    assert_eq!(failed_agy_add.status, 400, "{}", failed_agy_add.text());
    assert_eq!(failed_agy_add.json()["error"], "name_taken");
    assert!(
        !agy_store_path.exists(),
        "failed add while pending must NOT persist agy-providers.json"
    );

    // 3. Valid sealed add (loopback http allowed for Antigravity) with proxy password.
    let proxy_url = format!("http://puser:{PROXY_PASSWORD}@127.0.0.1:7891");
    let added = ui.post(
        add_path,
        &json!({
            "baseline": "pending",
            "name": "Agy B",
            "base_url": health_ok.url,
            "api_key": ui.seal_field(add_path, "pending", "api_key", AGY_KEY_B),
            "egress": {"mode": "proxy", "proxy": ui.seal_field(add_path, "pending", "proxy", &proxy_url)},
            "activate": false,
        }),
    );
    assert_eq!(added.status, 200, "{}", added.text());
    let id_b = added.json()["id"].as_str().unwrap().to_string();
    assert!(id_b.starts_with("ag_"), "{id_b}");
    assert!(agy_store_path.exists());

    // 4. Edit with api_key: null preserves AGY_KEY_B and updates egress to direct.
    let snap2 = ui.snapshot();
    let baseline = snap2["antigravity"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let id_a = snap2["antigravity"]["active_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(id_a.starts_with("ag_"));
    let edit_path = format!("/api/env/default/agy/providers/{id_b}/edit");
    let edited = ui.post(
        &edit_path,
        &json!({
            "baseline": baseline,
            "name": "Agy B Direct",
            "api_key": null,
            "egress": {"mode": "direct"},
        }),
    );
    assert_eq!(edited.status, 200, "{}", edited.text());
    let on_disk: Value = serde_json::from_slice(&std::fs::read(&agy_store_path).unwrap()).unwrap();
    let disk_b = on_disk["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id_b)
        .unwrap();
    assert_eq!(disk_b["name"], "Agy B Direct");
    assert_eq!(disk_b["api_key"], AGY_KEY_B);

    // 4b. Changing origin without new api_key is refused on Antigravity too!
    let baseline_after_edit = ui.snapshot()["antigravity"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let bad_agy_origin = ui.post(
        &edit_path,
        &json!({
            "baseline": baseline_after_edit,
            "base_url": "https://other-agy-origin.example",
            "api_key": null,
        }),
    );
    assert_eq!(bad_agy_origin.status, 400, "{}", bad_agy_origin.text());
    assert_eq!(bad_agy_origin.json()["error"], "credential_required");

    // 5. Zero-relogin hot-switch to B: projects base_url + api_key into
    //    agy-gateway.json while keeping placeholder_refresh & placeholder_access IDENTICAL!
    let baseline = ui.snapshot()["antigravity"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let switched = ui.post(
        &format!("/api/env/default/agy/providers/{id_b}/use"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(switched.status, 200, "{}", switched.text());
    assert_eq!(switched.json()["active_id"], id_b);

    let updated_gw: Value = serde_json::from_slice(&std::fs::read(&agy_gw_path).unwrap()).unwrap();
    assert_eq!(updated_gw["active"]["base_url"], health_ok.url);
    assert_eq!(updated_gw["active"]["api_key"], AGY_KEY_B);
    assert!(updated_gw["active"]["generation"].as_u64().unwrap() > orig_gen);
    assert_eq!(
        updated_gw["active"]["placeholder_refresh"], orig_refresh,
        "placeholder_refresh must be preserved verbatim for zero-relogin"
    );
    assert_eq!(
        updated_gw["active"]["placeholder_access"], orig_access,
        "placeholder_access must be preserved verbatim for zero-relogin"
    );

    // 6. Refuses deleting active provider B.
    let baseline = ui.snapshot()["antigravity"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let del_active = ui.post(
        &format!("/api/env/default/agy/providers/{id_b}/delete"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(del_active.status, 409, "{}", del_active.text());
    assert_eq!(del_active.json()["error"], "provider_active");

    // 7. Non-billable health test on B (GET /health, zero credentials).
    let tested = ui.post(
        &format!("/api/env/default/agy/providers/{id_b}/test"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(tested.status, 200, "{}", tested.text());
    assert_eq!(tested.json()["ok"], true);
    assert_eq!(tested.json()["via"], "health");
    {
        let seen = health_ok.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, "/health");
        assert!(
            !seen[0]
                .2
                .iter()
                .any(|(k, _)| k == "authorization" || k == "x-api-key")
        );
    }

    // 8. Delete inactive provider A succeeds.
    let del_a = ui.post(
        &format!("/api/env/default/agy/providers/{id_a}/delete"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(del_a.status, 200, "{}", del_a.text());

    // 9. Diagnostics includes Antigravity summary and scrubs every secret.
    let diag = ui.get("/api/env/default/diagnostics").text();
    assert!(diag.contains("Antigravity 服务商"), "{diag}");
    for secret in [
        AGY_KEY_A,
        AGY_KEY_B,
        PROXY_PASSWORD,
        &orig_refresh,
        &orig_access,
    ] {
        assert!(!diag.contains(secret), "secret leaked in diagnostics");
    }
}

/// Grok UI panel:
/// - strictly read-only GET snapshot (does NOT persist `grok-providers.json` when pending);
/// - sealed add / edit (same-origin empty-key preserves key; origin change requires key);
/// - zero-relogin hot-switch preserving `placeholder_refresh` and `placeholder_access`
///   verbatim in `grok-gateway.json`;
/// - refusing active deletion + non-billable `/health` test + diagnostics scrubbing.
#[test]
fn grok_ui_snapshot_readonly_crud_zero_relogin_and_health_test() {
    const GROK_KEY_A: &str = "SENTINEL-GROK-KEY-AAA111";
    const GROK_KEY_B: &str = "SENTINEL-GROK-KEY-BBB222";

    let sandbox = Sandbox::new();
    let gw = gateway();
    let health_ok = health_mock(200, None);
    sandbox.init(&gw.url, STORED_KEY);
    sandbox.run(&["init-grok", "--base-url", &gw.url, "--api-key", GROK_KEY_A]);

    let grok_gw_path = sandbox.aitp_dir().join("grok-gateway.json");
    let grok_store_path = sandbox.aitp_dir().join("grok-providers.json");
    assert!(grok_gw_path.exists());
    assert!(grok_store_path.exists());
    let initial_gw: Value = serde_json::from_slice(&std::fs::read(&grok_gw_path).unwrap()).unwrap();
    let orig_refresh = initial_gw["active"]["placeholder_refresh"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_access = initial_gw["active"]["placeholder_access"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_gen = initial_gw["active"]["generation"].as_u64().unwrap();

    // Remove grok-providers.json to verify strictly read-only pending view.
    std::fs::remove_file(&grok_store_path).unwrap();

    let mut ui = sandbox.ui();
    ui.login();

    // 1. Read-only snapshot shows pending migration without writing grok-providers.json.
    let snap = ui.get("/api/env/default/snapshot");
    assert_eq!(snap.status, 200, "{}", snap.text());
    assert!(!snap.text().contains(GROK_KEY_A));
    assert!(!snap.text().contains(&orig_refresh));
    let snap_json = snap.json();
    assert_eq!(snap_json["grok"]["supported"], true);
    assert_eq!(snap_json["grok"]["configured"], true);
    assert_eq!(snap_json["grok"]["pending_migration"], true);
    assert_eq!(snap_json["grok"]["baseline"], "pending");
    assert_eq!(snap_json["grok"]["providers"][0]["id"], "(pending)");
    assert!(
        !grok_store_path.exists(),
        "read-only snapshot must NOT create grok-providers.json"
    );

    // 2. Rejects remote plain http:// URL for Grok, AND failed pending writes
    //    must NOT persist grok-providers.json!
    let add_path = "/api/env/default/grok/providers";
    let bad_url = ui.post(
        add_path,
        &json!({
            "baseline": "pending",
            "name": "Bad Remote HTTP",
            "base_url": "http://remote.example",
            "api_key": ui.seal_field(add_path, "pending", "api_key", GROK_KEY_B),
            "egress": {"mode": "inherit"},
        }),
    );
    assert_eq!(bad_url.status, 400, "{}", bad_url.text());
    assert_eq!(bad_url.json()["error"], "base_url_invalid");
    assert!(!grok_store_path.exists());

    // 3. Valid sealed add (loopback http allowed for Grok) with proxy password.
    let proxy_url = format!("http://puser:{PROXY_PASSWORD}@127.0.0.1:7892");
    let added = ui.post(
        add_path,
        &json!({
            "baseline": "pending",
            "name": "Grok B",
            "base_url": health_ok.url,
            "api_key": ui.seal_field(add_path, "pending", "api_key", GROK_KEY_B),
            "egress": {"mode": "proxy", "proxy": ui.seal_field(add_path, "pending", "proxy", &proxy_url)},
            "activate": false,
        }),
    );
    assert_eq!(added.status, 200, "{}", added.text());
    let id_b = added.json()["id"].as_str().unwrap().to_string();
    assert!(id_b.starts_with("gk_"), "{id_b}");
    assert!(grok_store_path.exists());

    // 4. Edit with api_key: null preserves GROK_KEY_B and updates egress to direct.
    let snap2 = ui.snapshot();
    let baseline = snap2["grok"]["baseline"].as_str().unwrap().to_string();
    let id_a = snap2["grok"]["active_id"].as_str().unwrap().to_string();
    assert!(id_a.starts_with("gk_"));
    let edit_path = format!("/api/env/default/grok/providers/{id_b}/edit");
    let edited = ui.post(
        &edit_path,
        &json!({
            "baseline": baseline,
            "name": "Grok B Direct",
            "api_key": null,
            "egress": {"mode": "direct"},
        }),
    );
    assert_eq!(edited.status, 200, "{}", edited.text());
    let on_disk: Value = serde_json::from_slice(&std::fs::read(&grok_store_path).unwrap()).unwrap();
    let disk_b = on_disk["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id_b)
        .unwrap();
    assert_eq!(disk_b["name"], "Grok B Direct");
    assert_eq!(disk_b["api_key"], GROK_KEY_B);

    // 4b. Changing origin without new api_key is refused on Grok too!
    let baseline_after_edit = ui.snapshot()["grok"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let bad_grok_origin = ui.post(
        &edit_path,
        &json!({
            "baseline": baseline_after_edit,
            "base_url": "https://other-grok-origin.example",
            "api_key": null,
        }),
    );
    assert_eq!(bad_grok_origin.status, 400, "{}", bad_grok_origin.text());
    assert_eq!(bad_grok_origin.json()["error"], "credential_required");

    // 5. Zero-relogin hot-switch to B: projects base_url + api_key into
    //    grok-gateway.json while keeping placeholder_refresh & placeholder_access IDENTICAL!
    let baseline = ui.snapshot()["grok"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let switched = ui.post(
        &format!("/api/env/default/grok/providers/{id_b}/use"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(switched.status, 200, "{}", switched.text());
    assert_eq!(switched.json()["active_id"], id_b);

    let updated_gw: Value = serde_json::from_slice(&std::fs::read(&grok_gw_path).unwrap()).unwrap();
    assert_eq!(updated_gw["active"]["base_url"], health_ok.url);
    assert_eq!(updated_gw["active"]["api_key"], GROK_KEY_B);
    assert!(updated_gw["active"]["generation"].as_u64().unwrap() > orig_gen);
    assert_eq!(
        updated_gw["active"]["placeholder_refresh"], orig_refresh,
        "placeholder_refresh must be preserved verbatim for zero-relogin"
    );
    assert_eq!(
        updated_gw["active"]["placeholder_access"], orig_access,
        "placeholder_access must be preserved verbatim for zero-relogin"
    );

    // 6. Refuses deleting active provider B.
    let baseline = ui.snapshot()["grok"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let del_active = ui.post(
        &format!("/api/env/default/grok/providers/{id_b}/delete"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(del_active.status, 409, "{}", del_active.text());
    assert_eq!(del_active.json()["error"], "provider_active");

    // 7. Non-billable health test on B (GET /health, zero credentials).
    let tested = ui.post(
        &format!("/api/env/default/grok/providers/{id_b}/test"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(tested.status, 200, "{}", tested.text());
    assert_eq!(tested.json()["ok"], true);
    assert_eq!(tested.json()["via"], "health");
    {
        let seen = health_ok.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, "/health");
        assert!(
            !seen[0]
                .2
                .iter()
                .any(|(k, _)| k == "authorization" || k == "x-api-key")
        );
    }

    // 8. Delete inactive provider A succeeds.
    let del_a = ui.post(
        &format!("/api/env/default/grok/providers/{id_a}/delete"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(del_a.status, 200, "{}", del_a.text());

    // 9. Diagnostics includes Grok summary and scrubs every secret.
    let diag = ui.get("/api/env/default/diagnostics").text();
    assert!(diag.contains("Grok 服务商"), "{diag}");
    for secret in [
        GROK_KEY_A,
        GROK_KEY_B,
        PROXY_PASSWORD,
        &orig_refresh,
        &orig_access,
    ] {
        assert!(!diag.contains(secret), "secret leaked in diagnostics");
    }
}

/// Security & edge-case regressions for PR-3 review findings:
/// - P1 #2: group-writable Claude `providers.json` blocks Codex writes without
///   re-permissioning `providers.json`;
/// - P1 #3: legacy layout `AITP_HOME=.../environments/codex-*` is recognized as
///   `codex-*` (refusing Antigravity 409 and Claude 404);
/// - P1 #4: non-loopback `config.listen` blocks Codex/Antigravity writes and tests;
/// - P2 #5: GET snapshot/diagnostics NEVER chmods `agy-endpoint.json`;
/// - P2 #7: corrupt `config.json` refuses health tests (`409 config_unreadable`);
/// - P2 #8: hand-edited remote `http://` in `agy-providers.json` triggers repair
///   in snapshot and refuses health test with 0 upstream requests.
#[test]
fn codex_and_agy_ui_security_hardening_regressions() {
    let sandbox = Sandbox::new();
    let gw = gateway();
    let health_ok = health_mock(200, None);
    let fake_agy = sandbox.bin.join("agy");
    std::fs::write(&fake_agy, "#!/bin/sh\necho '1.5.32'\n").unwrap();
    std::fs::set_permissions(&fake_agy, std::fs::Permissions::from_mode(0o755)).unwrap();

    sandbox.init(&gw.url, STORED_KEY);
    sandbox.run(&[
        "init-codex",
        "--base-url",
        &gw.url,
        "--api-key",
        "sk-cx-sec-1",
    ]);
    sandbox.run(&[
        "init-antigravity",
        "--base-url",
        &health_ok.url,
        "--api-key",
        "sk-ag-sec-1",
    ]);

    let mut ui = sandbox.ui();
    ui.login();

    // P2 #5: GET snapshot / diagnostics must NEVER chmod agy-endpoint.json.
    let endpoint_path = sandbox.aitp_dir().join("agy-endpoint.json");
    std::fs::write(
        &endpoint_path,
        r#"{"version":2,"listen":"127.0.0.1:19999","main_listen":"127.0.0.1:19908","mode":"gateway","generation":1,"config_digest":"abcd"}"#,
    )
    .unwrap();
    std::fs::set_permissions(&endpoint_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(ui.get("/api/env/default/snapshot").status, 200);
    assert_eq!(ui.get("/api/env/default/diagnostics").status, 200);
    assert_eq!(
        std::fs::metadata(&endpoint_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644,
        "GET snapshot/diagnostics must never chmod agy-endpoint.json"
    );
    std::fs::remove_file(&endpoint_path).unwrap();

    // P1 #2: group-writable Claude providers.json blocks Codex writes and stays 0o660.
    let claude_store = sandbox.aitp_dir().join("providers.json");
    let cx_baseline = ui.snapshot()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    std::fs::set_permissions(&claude_store, std::fs::Permissions::from_mode(0o660)).unwrap();
    let add_path = "/api/env/default/codex/providers";
    let refused_cx = ui.post(
        add_path,
        &json!({
            "baseline": cx_baseline,
            "name": "BlockedByClaudePerm",
            "base_url": health_ok.url,
            "api_key": ui.seal_field(add_path, &cx_baseline, "api_key", "sk-cx-blocked"),
            "egress": {"mode": "direct"},
        }),
    );
    assert_eq!(refused_cx.status, 409, "{}", refused_cx.text());
    assert_eq!(refused_cx.json()["error"], "repair");
    assert_eq!(
        std::fs::metadata(&claude_store)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o660,
        "Codex write preflight must NOT chmod providers.json"
    );
    std::fs::set_permissions(&claude_store, std::fs::Permissions::from_mode(0o600)).unwrap();

    // P2 #8: hand-edited remote http:// in agy-providers.json puts Antigravity
    // into repair in snapshot AND blocks health probe with 0 requests sent.
    let agy_store_path = sandbox.aitp_dir().join("agy-providers.json");
    let orig_agy_bytes = std::fs::read(&agy_store_path).unwrap();
    let mut agy_json: Value = serde_json::from_slice(&orig_agy_bytes).unwrap();
    let agy_id = agy_json["providers"][0]["id"].as_str().unwrap().to_string();
    agy_json["providers"][0]["base_url"] = json!("http://remote.example");
    let tampered = serde_json::to_vec_pretty(&agy_json).unwrap();
    std::fs::write(&agy_store_path, &tampered).unwrap();
    let tampered_snap = ui.snapshot();
    assert!(
        !tampered_snap["antigravity"]["repair"].is_null(),
        "hand-edited remote HTTP must put Antigravity snapshot in repair: {tampered_snap}"
    );
    // Compute exact baseline of the tampered store and attempt a direct test POST.
    let tampered_rev = agy_json["revision"].as_u64().unwrap();
    let tampered_digest = {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(&tampered);
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let tampered_baseline = {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(format!("{tampered_rev}\n{tampered_digest}").as_bytes());
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()[..32].to_string()
    };
    let bad_agy_test = ui.post(
        &format!("/api/env/default/agy/providers/{agy_id}/test"),
        &json!({"baseline": tampered_baseline}),
    );
    assert_eq!(bad_agy_test.status, 400, "{}", bad_agy_test.text());
    assert_eq!(bad_agy_test.json()["error"], "base_url_invalid");
    assert_eq!(health_ok.seen.lock().unwrap().len(), 0);
    std::fs::write(&agy_store_path, &orig_agy_bytes).unwrap();

    // P1 #4: non-loopback config.listen blocks Codex & Antigravity writes and tests.
    let cfg_path = sandbox.aitp_dir().join("config.json");
    let orig_cfg = std::fs::read(&cfg_path).unwrap();
    let mut cfg_json: Value = serde_json::from_slice(&orig_cfg).unwrap();
    cfg_json["listen"] = json!("192.0.2.1:19908");
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_json).unwrap()).unwrap();
    let cx_refused_listen = ui.post(
        add_path,
        &json!({
            "baseline": cx_baseline,
            "name": "BadListen",
            "base_url": health_ok.url,
            "api_key": ui.seal_field(add_path, &cx_baseline, "api_key", "sk-cx-badlisten"),
            "egress": {"mode": "direct"},
        }),
    );
    assert_eq!(
        cx_refused_listen.status,
        409,
        "{}",
        cx_refused_listen.text()
    );
    let agy_baseline = ui.snapshot()["antigravity"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let agy_add_path = "/api/env/default/agy/providers";
    let agy_refused_listen = ui.post(
        agy_add_path,
        &json!({
            "baseline": agy_baseline,
            "name": "BadListenAgy",
            "base_url": health_ok.url,
            "api_key": ui.seal_field(agy_add_path, &agy_baseline, "api_key", "sk-ag-badlisten"),
            "egress": {"mode": "direct"},
        }),
    );
    assert_eq!(
        agy_refused_listen.status,
        409,
        "{}",
        agy_refused_listen.text()
    );

    // P2 #7: corrupt config.json refuses health tests with 409 config_unreadable.
    std::fs::write(&cfg_path, b"{not valid json").unwrap();
    let corrupt_agy_test = ui.post(
        &format!("/api/env/default/agy/providers/{agy_id}/test"),
        &json!({"baseline": agy_baseline}),
    );
    assert_eq!(corrupt_agy_test.status, 409, "{}", corrupt_agy_test.text());
    assert_eq!(corrupt_agy_test.json()["error"], "config_unreadable");
    assert_eq!(health_ok.seen.lock().unwrap().len(), 0);
    std::fs::write(&cfg_path, &orig_cfg).unwrap();

    // P1 #3: legacy layout UI launched on a real `environments/codex-<24hex>`
    // (via `CODEX_HOME`) is classified as `codex-*`, NEVER `default` (refuses
    // Antigravity 409 & Claude 404).
    let custom_codex = sandbox.root.join("custom-codex");
    std::fs::create_dir_all(&custom_codex).unwrap();
    let init_custom_codex = retry_busy(|| {
        sandbox
            .command(&[
                "init-codex",
                "--base-url",
                &gw.url,
                "--api-key",
                "sk-cx-custom-legacy",
            ])
            .env("CODEX_HOME", &custom_codex)
            .output()
    });
    assert!(
        init_custom_codex.status.success(),
        "custom init-codex failed:\n{}{}",
        String::from_utf8_lossy(&init_custom_codex.stdout),
        String::from_utf8_lossy(&init_custom_codex.stderr)
    );
    let legacy_codex_dir = std::fs::read_dir(sandbox.aitp_dir().join("environments"))
        .unwrap()
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("codex-"))
        })
        .expect("init-codex with custom CODEX_HOME must create environments/codex-*");
    let expected_codex_id = legacy_codex_dir
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let mut legacy_codex_ui =
        sandbox.ui_with(&[("AITP_HOME", legacy_codex_dir.display().to_string())]);
    legacy_codex_ui.login();
    let envs = legacy_codex_ui.get("/api/environments").json();
    assert_eq!(envs["current"], expected_codex_id, "{envs}");
    assert_eq!(envs["environments"][0]["kind"], "codex", "{envs}");
    assert_eq!(envs["environments"][0]["providers"], false, "{envs}");
    assert_eq!(envs["environments"][0]["codex_providers"], true, "{envs}");
    let legacy_snap = legacy_codex_ui.get("/api/snapshot").json();
    assert_eq!(legacy_snap["codex"]["supported"], true);
    assert_eq!(legacy_snap["antigravity"]["supported"], false);
    let agy_refused = legacy_codex_ui.post("/api/agy/providers", &json!({}));
    assert_eq!(agy_refused.status, 409, "{}", agy_refused.text());
    assert_eq!(agy_refused.json()["error"], "not_applicable");
    let claude_refused = legacy_codex_ui.post("/api/providers", &json!({}));
    assert_eq!(claude_refused.status, 404, "{}", claude_refused.text());
    assert_eq!(claude_refused.json()["error"], "not_applicable");
}
