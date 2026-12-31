//! `aitp ui` in the new layout (one background service for every
//! environment, multi-environment spec §3.10) as a real process in a
//! throwaway home: the environment list from the registry and the
//! receipt, per-environment stores, start / stop through the service
//! operation layer, and adding a directory (preflight, sealed submit,
//! `init --create-only`). A failing `systemctl` is first on `PATH`, so the
//! service runs detached (`<root>/service.pid`); nothing reaches the
//! host's service managers. The platform opener only records the launch
//! file's path.
//!
//! Linux only: the detached service's identity check reads `/proc`.
#![cfg(target_os = "linux")]

use base64::Engine;
use ring::{aead, hkdf};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;
use common::loopback_listener;

const BINARY: &str = env!("CARGO_BIN_EXE_aitp");
const KEY: &str = "SENTINEL-SINGLE-KEY-3c1d77";
const NEW_KEY: &str = "SENTINEL-ADDED-KEY-9e02b4";
/// A page nonce (32 bytes, base64url).
const NONCE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
/// A well-formed id nothing is registered under.
const UNKNOWN: &str = "claude-000000000000000000000000";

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
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "XDG_CONFIG_HOME",
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_RUNTIME_DIR",
        ]
        .contains(&upper.as_str())
}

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

struct Sandbox {
    _temporary: tempfile::TempDir,
    base: PathBuf,
    home: PathBuf,
    bin: PathBuf,
    /// A gateway URL nothing answers on (init never calls it).
    gateway: String,
    _gateway: std::net::TcpListener,
}

impl Sandbox {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temporary.path()).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let home = base.join("home");
        let bin = base.join("bin");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::copy(BINARY, bin.join("aitp")).unwrap();
        let script = |name: &str, text: &str| {
            let path = bin.join(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        // No service manager: the service runs detached.
        script("systemctl", "#!/bin/sh\nexit 1\n");
        // The opener records the path it was given, nothing else.
        for opener in ["xdg-open", "open"] {
            script(
                opener,
                "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$UI_OPENED_LOG\"\n",
            );
        }
        let listener = loopback_listener();
        let gateway = format!("http://{}", listener.local_addr().unwrap());
        Self {
            _temporary: temporary,
            base,
            home,
            bin,
            gateway,
            _gateway: listener,
        }
    }

    fn root(&self) -> PathBuf {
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
        let paths = std::iter::once(self.bin.clone()).chain(std::env::split_paths(&path));
        command
            .args(args)
            .current_dir(&self.base)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("AITP_UPSTREAM_PROXY", "direct")
            .env("UI_OPENED_LOG", self.base.join("opened.log"))
            .env("PATH", std::env::join_paths(paths).unwrap())
            .stdin(Stdio::null());
        command
    }

    fn run_with(&self, args: &[&str], vars: &[(&str, &Path)]) -> (i32, String) {
        let output = retry_busy(|| {
            let mut command = self.command(args);
            for (name, value) in vars {
                command.env(name, value);
            }
            command.output()
        });
        (
            output.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    }

    fn ok(&self, args: &[&str], vars: &[(&str, &Path)]) -> String {
        let (code, text) = self.run_with(args, vars);
        assert_eq!(code, 0, "aitp {args:?}:\n{text}");
        text
    }

    /// A fresh installation: the registry, the default environment, the
    /// running service.
    fn init_default(&self) {
        self.ok(
            &["init", "--base-url", &self.gateway, "--api-key", KEY],
            &[],
        );
        assert!(self.root().join("services.json").is_file());
    }

    /// A Codex environment for `project` (registered and started).
    fn init_codex(&self, project: &str) -> String {
        let codex = self.base.join(project).join(".codex");
        std::fs::create_dir_all(&codex).unwrap();
        self.ok(
            &["init-codex", "--base-url", &self.gateway, "--api-key", KEY],
            &[("CODEX_HOME", &codex)],
        );
        self.environment("codex")[0].clone()
    }

    fn environment(&self, family: &str) -> Vec<String> {
        let mut found = std::fs::read_dir(self.root().join("environments"))
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.unwrap().file_name().into_string().ok())
                    .filter(|name| name.starts_with(&format!("{family}-")))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        found.sort();
        found
    }

    fn registry(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.root().join("services.json")).unwrap()).unwrap()
    }

    /// `aitp ui` (non-TTY, the launch file opened by the recording opener).
    fn ui(&self, env: &[(&str, &str)]) -> Ui {
        let opened = self.base.join("opened.log");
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
        let mut ui = Ui {
            child,
            port,
            session: None,
            seal: None,
        };
        ui.login(&code);
        ui
    }

    /// Live supervisors of this root.
    fn supervisors(&self) -> Vec<u32> {
        let wanted = format!("AITP_HOME={}", self.root().display());
        let mut found = Vec::new();
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
                continue;
            };
            if !cmdline.split(|b| *b == 0).any(|part| part == b"__service") {
                continue;
            }
            let Ok(environ) = std::fs::read(format!("/proc/{pid}/environ")) else {
                continue;
            };
            if environ
                .split(|b| *b == 0)
                .any(|part| part == wanted.as_bytes())
            {
                found.push(pid);
            }
        }
        found
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = self.run_with(&["--environment", "all", "stop"], &[]);
        for pid in self.supervisors() {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
        }
    }
}

struct Ui {
    child: Child,
    port: u16,
    session: Option<String>,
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

impl Ui {
    fn raw(&self, request: &[u8]) -> Reply {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(200)))
            .unwrap();
        stream.write_all(request).unwrap();
        let mut bytes = Vec::new();
        let _ = stream.read_to_end(&mut bytes);
        let end = bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap_or_else(|| panic!("no response head: {:?}", String::from_utf8_lossy(&bytes)));
        let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
        Reply {
            status: head.split(' ').nth(1).unwrap().parse().unwrap(),
            body: bytes[end + 4..].to_vec(),
        }
    }

    fn session_header(&self) -> String {
        self.session
            .as_ref()
            .map(|session| format!("X-AITP-Session: {session}\r\n"))
            .unwrap_or_default()
    }

    fn get(&self, path: &str) -> Reply {
        self.raw(
            format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{}Connection: close\r\n\r\n",
                self.port,
                self.session_header()
            )
            .as_bytes(),
        )
    }

    fn post(&self, path: &str, body: &Value) -> Reply {
        let body = body.to_string();
        self.raw(
            format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                self.session_header(),
                body.len(),
                port = self.port,
            )
            .as_bytes(),
        )
    }

    fn login(&mut self, code: &str) {
        let hello = self.post("/api/hello", &json!({"nonce": NONCE}));
        assert_eq!(hello.status, 200, "{}", hello.text());
        let challenge = hello.json()["challenge"].as_str().unwrap().to_string();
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
        let reply = self.post(
            "/api/session",
            &json!({
                "nonce": NONCE,
                "challenge": challenge,
                "proof": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref()),
            }),
        );
        assert_eq!(reply.status, 200, "{}", reply.text());
        self.session = Some(reply.json()["session"].as_str().unwrap().to_string());
        self.seal = Some(reply.json()["seal"].as_str().unwrap().to_string());
    }

    /// What the page does: AES-256-GCM under HKDF(seal key), bound to the
    /// method, path and context.
    fn seal(&self, path: &str, context: &str, plain: &str) -> Value {
        let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(self.seal.as_ref().unwrap())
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
            aead::Aad::from(format!("POST\n{path}\n{context}").as_bytes()),
            &mut buffer,
        )
        .unwrap();
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        json!({"nonce": encode(&nonce), "ct": encode(&buffer)})
    }

    fn seal_field(&self, path: &str, baseline: &str, field: &str, plain: &str) -> Value {
        self.seal(path, &format!("{baseline}\n{field}"), plain)
    }

    fn environments(&self) -> Value {
        let reply = self.get("/api/environments");
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.json()
    }

    fn env(&self, id: &str) -> Value {
        self.environments()["environments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|env| env["id"] == id)
            .unwrap_or_else(|| panic!("{id} not listed"))
            .clone()
    }

    fn preflight(&self, dir: &str) -> Reply {
        self.post("/api/environments/preflight", &json!({"dir": dir}))
    }

    /// The sealed submit of a preflight answer with `url` and `key`.
    fn add(&self, pre: &Value, url: &str, key: &str) -> Reply {
        let dir = pre["dir"].as_str().unwrap();
        let op = pre["op"].as_str().unwrap();
        let credential = self.seal("/api/environments", &format!("{dir}\n{url}\n{op}"), key);
        self.post(
            "/api/environments",
            &json!({"op": op, "id": pre["id"], "dir": dir, "base_url": url, "credential": credential}),
        )
    }
}

/// Every key of an environment entry the page requires.
const ENV_KEYS: [&str; 12] = [
    "id",
    "kind",
    "dir",
    "products",
    "identity",
    "enabled",
    "state",
    "reason",
    "listen",
    "probe",
    "providers",
    "service",
];

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn the_new_layout_lists_serves_and_starts_environments() {
    let sandbox = Sandbox::new();
    sandbox.init_default();
    let codex = sandbox.init_codex("project-b");
    let ui = sandbox.ui(&[]);

    // The list: the registry and the receipt, every key present.
    let list = ui.environments();
    assert_eq!(list["layout"], "ready", "{list}");
    assert!(list["notice"].is_null());
    assert_eq!(list["can_add"], true);
    assert_eq!(list["current"], "default");
    let ids: Vec<&str> = list["environments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|env| env["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["default", codex.as_str()], "{list}");
    for env in list["environments"].as_array().unwrap() {
        for key in ENV_KEYS {
            assert!(env.get(key).is_some(), "{key} missing: {env}");
        }
        assert_eq!(env["identity"], "confirmed", "{env}");
        assert_eq!(env["enabled"], true, "{env}");
        assert_eq!(env["service"], true, "{env}");
    }
    wait_for("both running in the list", || {
        ["default", codex.as_str()].iter().all(|id| {
            let env = ui.env(id);
            env["state"] == "running" && env["probe"] == "running"
        })
    });
    let default = ui.env("default");
    assert_eq!(default["kind"], "default");
    assert_eq!(default["providers"], true);
    let families: Vec<&str> = default["products"]
        .as_array()
        .unwrap()
        .iter()
        .map(|product| product["family"].as_str().unwrap())
        .collect();
    assert_eq!(families, ["claude", "codex"]);
    let codex_entry = ui.env(&codex);
    assert_eq!(codex_entry["kind"], "codex");
    assert_eq!(codex_entry["providers"], false);
    assert!(
        codex_entry["listen"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:")
    );

    // The unprefixed routes reach this process's environment through the
    // same checks.
    let plain = ui.get("/api/snapshot");
    assert_eq!(plain.status, 200, "{}", plain.text());
    // The default environment's stores through its registered context: a
    // snapshot, and a write sealed for the environment's path.
    let snapshot = ui.get("/api/env/default/snapshot");
    assert_eq!(snapshot.status, 200, "{}", snapshot.text());
    let baseline = snapshot.json()["baseline"].as_str().unwrap().to_string();
    assert_eq!(ui.get("/api/env/default/diagnostics").status, 200);
    let path = "/api/env/default/providers";
    let added = ui.post(
        path,
        &json!({
            "baseline": baseline,
            "template": "custom",
            "name": "second",
            "base_url": "https://second.example",
            "auth": "bearer",
            "credential": ui.seal(path, &baseline, "sk-second-provider"),
            "egress": {"mode": "inherit"},
        }),
    );
    assert_eq!(added.status, 200, "{}", added.text());
    assert_eq!(added.json()["disk"], "committed");
    let providers = ui.get("/api/env/default/snapshot").json()["providers"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(providers, 2);

    // A Codex environment has no Claude provider/profile routes (404),
    // supports Codex snapshot/diagnostics (200), and refuses Antigravity (409).
    let codex_snap = ui.get(&format!("/api/env/{codex}/snapshot"));
    assert_eq!(codex_snap.status, 200, "{}", codex_snap.text());
    assert_eq!(codex_snap.json()["codex"]["supported"], true);
    assert_eq!(codex_snap.json()["codex"]["configured"], true);
    assert_eq!(codex_snap.json()["antigravity"]["supported"], false);
    assert_eq!(ui.get(&format!("/api/env/{codex}/diagnostics")).status, 200);
    let reply = ui.post(&format!("/api/env/{codex}/providers"), &json!({}));
    assert_eq!(reply.status, 404, "{}", reply.text());
    let agy_on_codex = ui.post(&format!("/api/env/{codex}/agy/providers"), &json!({}));
    assert_eq!(agy_on_codex.status, 409, "{}", agy_on_codex.text());
    assert_eq!(agy_on_codex.json()["error"], "not_applicable");
    // An unknown id: 404, for reads, writes and start / stop alike.
    for reply in [
        ui.get(&format!("/api/env/{UNKNOWN}/snapshot")),
        ui.post(&format!("/api/env/{UNKNOWN}/providers"), &json!({})),
        ui.post(&format!("/api/env/{UNKNOWN}/service/start"), &json!({})),
    ] {
        assert_eq!(reply.status, 404, "{}", reply.text());
        assert_eq!(reply.json()["error"], "unknown_environment");
    }
    // Start / stop take exactly `{}`.
    let reply = ui.post(&format!("/api/env/{codex}/service/stop"), &json!({"x": 1}));
    assert_eq!(reply.status, 400);

    // Stop and start the Codex environment through the operation layer.
    let stopped = ui.post(&format!("/api/env/{codex}/service/stop"), &json!({}));
    assert_eq!(stopped.status, 200, "{}", stopped.text());
    let value = stopped.json();
    assert_eq!(value["outcome"], "ok", "{value}");
    assert_eq!(value["ok"], true);
    assert_eq!(value["state"], "stopped");
    assert!(value["message"].is_null());
    let entry = ui.env(&codex);
    assert_eq!(entry["enabled"], false);
    assert_eq!(entry["state"], "stopped");
    // A stopped slot has no listener: nothing to probe.
    assert!(entry["listen"].is_null(), "{entry}");
    assert_eq!(entry["probe"], "unknown");
    assert_eq!(sandbox.registry()["environments"][&codex]["enabled"], false);
    let started = ui.post(&format!("/api/env/{codex}/service/start"), &json!({}));
    assert_eq!(started.status, 200, "{}", started.text());
    assert_eq!(started.json()["outcome"], "ok", "{}", started.text());
    assert_eq!(started.json()["state"], "running");
    assert_eq!(ui.env(&codex)["enabled"], true);

    // A registry that cannot be read: an error, never an empty list, and
    // no environment route is served.
    let services = sandbox.root().join("services.json");
    let original = std::fs::read(&services).unwrap();
    std::fs::write(&services, b"{\"schema\": 1, \"unknown\": true}").unwrap();
    let reply = ui.get("/api/environments");
    assert_eq!(reply.status, 409, "{}", reply.text());
    assert_eq!(reply.json()["error"], "registry_unreadable");
    assert!(reply.json().get("environments").is_none());
    for reply in [
        ui.get("/api/env/default/snapshot"),
        // The unprefixed routes too (the same registry check).
        ui.get("/api/snapshot"),
        ui.get("/api/diagnostics"),
        ui.post("/api/providers", &json!({})),
        ui.post("/api/env/default/service/stop", &json!({})),
        ui.preflight(&sandbox.base.join("p").join(".claude").display().to_string()),
    ] {
        assert_eq!(reply.status, 409, "{}", reply.text());
    }
    std::fs::write(&services, original).unwrap();
    assert_eq!(ui.get("/api/environments").status, 200);
}

#[test]
fn adding_a_directory_creates_registers_and_starts_it() {
    let sandbox = Sandbox::new();
    sandbox.init_default();
    let ui = sandbox.ui(&[]);
    std::fs::create_dir_all(sandbox.base.join("work").join("a")).unwrap();
    let dir = sandbox.base.join("work").join("a").join(".claude");
    let dir_text = dir.display().to_string();

    // Refusals before anything is issued.
    for (input, status, code) in [
        (sandbox.home.join(".claude"), 409, "default_product_dir"),
        (sandbox.root(), 409, "inside_root"),
        (PathBuf::from("relative/.claude"), 400, "dir_invalid"),
    ] {
        let reply = ui.preflight(&input.display().to_string());
        assert_eq!(reply.status, status, "{}", reply.text());
        assert_eq!(reply.json()["error"], code, "{}", reply.text());
    }
    assert_eq!(
        ui.post(
            "/api/environments/preflight",
            &json!({"dir": dir_text, "x": 1})
        )
        .status,
        400
    );

    // The preflight: normalized directory, the id init would give it, a
    // one-time operation id; nothing written yet.
    let spelled = sandbox
        .base
        .join("work")
        .join(".")
        .join("a")
        .join(".claude");
    let pre = ui.preflight(&spelled.display().to_string());
    assert_eq!(pre.status, 200, "{}", pre.text());
    let pre = pre.json();
    assert_eq!(pre["dir"], dir_text.as_str());
    let id = pre["id"].as_str().unwrap().to_string();
    assert!(id.starts_with("claude-") && id.len() == 31, "{id}");
    assert!(!dir.exists());
    assert!(sandbox.environment("claude").is_empty());

    // A credential sealed for another context does not open, and the
    // operation id is used up by that request.
    let op = pre["op"].as_str().unwrap();
    let wrong = ui.post(
        "/api/environments",
        &json!({"op": op, "id": id, "dir": dir_text, "base_url": sandbox.gateway,
                "credential": ui.seal("/api/environments", "other", NEW_KEY)}),
    );
    assert_eq!(wrong.status, 400, "{}", wrong.text());
    let reused = ui.add(&pre, &sandbox.gateway, NEW_KEY);
    assert_eq!(reused.status, 409, "{}", reused.text());
    assert_eq!(reused.json()["error"], "op_unknown");
    // A submit that does not match its preflight: refused (op used up).
    let pre = ui.preflight(&dir_text).json();
    let mut other = pre.clone();
    other["id"] = json!(UNKNOWN);
    let reply = ui.add(&other, &sandbox.gateway, NEW_KEY);
    assert_eq!(reply.status, 409, "{}", reply.text());
    assert_eq!(
        ui.add(&pre, &sandbox.gateway, NEW_KEY).json()["error"],
        "op_unknown"
    );
    assert!(sandbox.environment("claude").is_empty());

    // The add: created, registered and running, reported one by one. The
    // key is the largest accepted (4 KiB): it reaches the child whole.
    let long_key = format!("{NEW_KEY}{}", "k".repeat(4096 - NEW_KEY.len()));
    let pre = ui.preflight(&dir_text).json();
    let added = ui.add(&pre, &sandbox.gateway, &long_key);
    assert_eq!(added.status, 200, "{}", added.text());
    let value = added.json();
    assert_eq!(value["outcome"], "done", "{value}");
    assert_eq!(value["ok"], true, "{value}");
    assert_eq!(
        (&value["created"], &value["registered"], &value["running"]),
        (&json!(true), &json!(true), &json!(true)),
        "{value}"
    );
    assert_eq!(value["id"], id.as_str());
    assert!(!added.text().contains(NEW_KEY));
    assert_eq!(sandbox.environment("claude"), vec![id.clone()]);
    assert_eq!(sandbox.registry()["environments"][&id]["enabled"], true);
    let entry = ui.env(&id);
    assert_eq!(entry["state"], "running", "{entry}");
    assert_eq!(entry["products"][0]["dir"], dir_text.as_str());
    // Its own stores: the provider of the add.
    let snapshot = ui.get(&format!("/api/env/{id}/snapshot"));
    assert_eq!(snapshot.status, 200, "{}", snapshot.text());
    let providers = snapshot.json()["providers"].clone();
    assert_eq!(providers.as_array().unwrap().len(), 1, "{providers}");
    assert_eq!(providers[0]["base_url"], sandbox.gateway.as_str());
    // The same operation id again: refused; the directory again: exists.
    assert_eq!(
        ui.add(&pre, &sandbox.gateway, NEW_KEY).json()["error"],
        "op_unknown"
    );
    let again = ui.preflight(&dir_text);
    assert_eq!(again.status, 409);
    assert_eq!(again.json()["error"], "exists");
    // Inside the new environment's directory: nested.
    let inside = ui.preflight(&dir.join("x").display().to_string());
    assert_eq!(inside.json()["error"], "nested", "{}", inside.text());

    // The last network failure is kept per environment: a failed test of
    // a default-environment provider is not shown for the new one.
    let baseline = ui.get("/api/env/default/snapshot").json()["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let path = "/api/env/default/providers";
    let reply = ui.post(
        path,
        &json!({
            "baseline": baseline,
            "template": "custom",
            "name": "refused",
            "base_url": "http://127.0.0.1:1",
            "auth": "bearer",
            "credential": ui.seal(path, &baseline, "sk-refused-provider"),
            "egress": {"mode": "inherit"},
        }),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    let snapshot = ui.get("/api/env/default/snapshot").json();
    let refused = snapshot["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|provider| provider["name"] == "refused")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let reply = ui.post(
        &format!("/api/env/default/providers/{refused}/test"),
        &json!({"baseline": snapshot["baseline"]}),
    );
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(reply.json()["ok"], false, "{}", reply.text());
    let diagnostics = |env: &str| ui.get(&format!("/api/env/{env}/diagnostics")).text();
    assert!(
        diagnostics("default").contains("test 阶段="),
        "{}",
        diagnostics("default")
    );
    assert!(
        diagnostics(&id).contains("网络操作失败: 无"),
        "{}",
        diagnostics(&id)
    );

    // An environment whose identity cannot be confirmed: only the
    // registry's facts and the identity error; start refused, stop still
    // goes to the service layer.
    std::fs::remove_file(
        sandbox
            .root()
            .join("environments")
            .join(&id)
            .join("product-dir"),
    )
    .unwrap();
    let entry = ui.env(&id);
    assert_ne!(entry["identity"], "confirmed", "{entry}");
    assert!(entry["products"][0]["dir"].is_null(), "{entry}");
    assert_eq!(entry["probe"], "unknown", "{entry}");
    assert_eq!(entry["enabled"], true, "{entry}");
    let reply = ui.post(&format!("/api/env/{id}/service/start"), &json!({}));
    assert_eq!(reply.status, 409, "{}", reply.text());
    assert_eq!(reply.json()["error"], "identity_unconfirmed");
    let reply = ui.post(&format!("/api/env/{id}/service/stop"), &json!({}));
    assert!(
        ![404, 409].contains(&reply.status),
        "{} {}",
        reply.status,
        reply.text()
    );
}

/// `init --create-only` itself: anything but exactly the expected new
/// environment exits 5 (exists) or 6 (changed) without writing.
#[test]
fn create_only_refuses_anything_but_the_expected_environment() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.base.join("work").join("b")).unwrap();
    let dir = sandbox.base.join("work").join("b").join(".claude");
    let root = sandbox.root();
    // `config`: what CLAUDE_CONFIG_DIR names (normally the directory).
    let run_as = |id: &str, dir: &Path, config: &Path, root: &Path| {
        let mut command = sandbox.command(&[
            "init",
            "--create-only",
            "--expect-id",
            id,
            "--expect-dir",
            dir.to_str().unwrap(),
            "--expect-root",
            root.to_str().unwrap(),
            "--brief",
            "--base-url",
            &sandbox.gateway,
            "--api-key-stdin",
        ]);
        command
            .env("CLAUDE_CONFIG_DIR", config)
            .env("AITP_HOME", root)
            .env("AITP_SKIP_START", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = retry_busy(|| command.spawn());
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{NEW_KEY}\n").as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let run = |id: &str, dir: &Path, root: &Path| run_as(id, dir, dir, root);
    // No registry yet (the old layout): never created by --create-only.
    let (code, text) = run(UNKNOWN, &dir, &root);
    assert_eq!(code, 6, "{text}");
    assert!(!root.join("services.json").exists());
    sandbox.ok(
        &["init", "--base-url", &sandbox.gateway, "--api-key", KEY],
        &[("AITP_SKIP_START", Path::new("1"))],
    );
    // The directory a link names at the start, and another one.
    let (first, second) = (
        sandbox.base.join("work").join("first"),
        sandbox.base.join("work").join("second"),
    );
    std::fs::create_dir_all(&first).unwrap();
    std::fs::create_dir_all(&second).unwrap();
    let (id, first_id) = {
        let ui = sandbox.ui(&[]);
        let id_of = |dir: &Path| {
            ui.preflight(&dir.display().to_string()).json()["id"]
                .as_str()
                .unwrap()
                .to_string()
        };
        (id_of(&dir), id_of(&first))
    };
    // Resolved again once L2 is held: the link re-pointed while the child
    // waited for the lock is another environment (changed), whatever the
    // process resolved at its start.
    let link = sandbox.base.join("work").join("link");
    std::os::unix::fs::symlink(&first, &link).unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("initialization.lock"))
        .unwrap();
    lock.lock().unwrap();
    let waiting = std::thread::scope(|threads| {
        let child = threads.spawn(|| run_as(&first_id, &first, &link, &root));
        std::thread::sleep(Duration::from_millis(1500));
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();
        lock.unlock().unwrap();
        child.join().unwrap()
    });
    assert_eq!(waiting.0, 6, "{}", waiting.1);
    assert!(sandbox.environment("claude").is_empty());
    // Another id, another root: changed, nothing written.
    let (code, text) = run(UNKNOWN, &dir, &root);
    assert_eq!(code, 6, "{text}");
    let (code, text) = run(&id, &dir, &sandbox.base.join("elsewhere"));
    assert_eq!(code, 6, "{text}");
    // The expected root is compared as given (the page's normalized one),
    // not normalized again: another spelling is another root.
    let spelled = root.join("..").join(root.file_name().unwrap());
    let (code, text) = run(&id, &dir, &spelled);
    assert_eq!(code, 6, "{text}");
    assert!(sandbox.environment("claude").is_empty());
    assert!(!dir.exists());
    // The environment exists in any form (here an empty directory, an
    // unfinished init): exists, the hint to finish it, nothing written.
    let env_dir = root.join("environments").join(&id);
    std::fs::create_dir_all(&env_dir).unwrap();
    let (code, text) = run(&id, &dir, &root);
    assert_eq!(code, 5, "{text}");
    assert!(
        text.contains("CLAUDE_CONFIG_DIR=") && text.contains("init"),
        "{text}"
    );
    assert!(!dir.exists());
    assert_eq!(std::fs::read_dir(&env_dir).unwrap().count(), 0);
    std::fs::remove_dir(&env_dir).unwrap();
    // Exactly the expected one: created (start skipped), then exists.
    let (code, text) = run(&id, &dir, &root);
    assert_eq!(code, 0, "{text}");
    assert_eq!(sandbox.environment("claude"), vec![id.clone()]);
    assert!(!text.contains(NEW_KEY));
    let (code, text) = run(&id, &dir, &root);
    assert_eq!(code, 5, "{text}");
}

/// An add that runs past its time limit (shortened by the debug-only
/// hook) is reported as timed out with what was observed afterwards,
/// never as "failed" or "done".
#[test]
fn an_add_past_its_time_limit_is_reported_as_timed_out() {
    let sandbox = Sandbox::new();
    sandbox.ok(
        &["init", "--base-url", &sandbox.gateway, "--api-key", KEY],
        &[("AITP_SKIP_START", Path::new("1"))],
    );
    let ui = sandbox.ui(&[("AITP_TEST_UI_ADD_TIMEOUT_MS", "1")]);
    std::fs::create_dir_all(sandbox.base.join("work").join("c")).unwrap();
    let dir = sandbox.base.join("work").join("c").join(".claude");
    let pre = ui.preflight(&dir.display().to_string());
    assert_eq!(pre.status, 200, "{}", pre.text());
    let reply = ui.add(&pre.json(), &sandbox.gateway, NEW_KEY);
    assert_eq!(reply.status, 200, "{}", reply.text());
    let value = reply.json();
    assert_eq!(value["outcome"], "timed_out", "{value}");
    assert_eq!(value["ok"], false);
    for key in ["created", "registered", "running"] {
        assert!(
            value[key].is_null() || value[key].is_boolean(),
            "{key}: {value}"
        );
    }
    assert!(value["message"].as_str().unwrap().contains("120"));
}

/// `aitp ui` whose environment cannot be resolved (a home variable naming
/// an environment that is not confirmed) stops before it creates a launch
/// file, opens a browser or prints a login code.
#[test]
fn a_ui_whose_service_root_cannot_be_resolved_stops_first() {
    let sandbox = Sandbox::new();
    sandbox.ok(
        &["init", "--base-url", &sandbox.gateway, "--api-key", KEY],
        &[("AITP_SKIP_START", Path::new("1"))],
    );
    let opened = sandbox.base.join("opened.log");
    let _ = std::fs::remove_file(&opened);
    let named = sandbox.root().join("environments").join(UNKNOWN);
    let mut child = retry_busy(|| {
        sandbox
            .command(&["ui"])
            .env("AITP_HOME", &named)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("aitp ui kept running");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = child.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!status.success(), "{text}");
    assert!(text.contains("not confirmed"), "{text}");
    assert!(!text.contains("http://127.0.0.1:"), "{text}");
    assert!(!opened.exists(), "a launch file was opened");
}

/// Multi-environment scope rules & live hot-switch for Codex and Antigravity:
/// - pure `claude-*` environment refuses BOTH Codex and Antigravity writes with 409;
/// - `codex-*` environment refuses Antigravity writes with 409, enforces full-path
///   AAD binding, and hot-switches Codex on the running single-service supervisor.
#[test]
fn codex_and_agy_environment_scope_and_hot_switch_in_single_layout() {
    let sandbox = Sandbox::new();
    sandbox.init_default();
    let codex = sandbox.init_codex("project-codex");
    let ui = sandbox.ui(&[]);

    // Add an isolated Claude environment via the UI preflight + add flow.
    std::fs::create_dir_all(sandbox.base.join("work").join("cl")).unwrap();
    let claude_dir = sandbox.base.join("work").join("cl").join(".claude");
    let pre = ui.preflight(&claude_dir.display().to_string());
    assert_eq!(pre.status, 200, "{}", pre.text());
    let pre_json = pre.json();
    let claude_id = pre_json["id"].as_str().unwrap().to_string();
    let added_env = ui.add(&pre_json, &sandbox.gateway, NEW_KEY);
    assert_eq!(added_env.status, 200, "{}", added_env.text());

    // Pure `claude-*` environment: codex.supported=false, antigravity.supported=false,
    // grok.supported=false, and Codex / Antigravity / Grok POST endpoints return 409 not_applicable.
    let cl_snap = ui.get(&format!("/api/env/{claude_id}/snapshot"));
    assert_eq!(cl_snap.status, 200, "{}", cl_snap.text());
    assert_eq!(cl_snap.json()["codex"]["supported"], false);
    assert_eq!(cl_snap.json()["antigravity"]["supported"], false);
    assert_eq!(cl_snap.json()["grok"]["supported"], false);
    for refused in [
        format!("/api/env/{claude_id}/codex/providers"),
        format!("/api/env/{claude_id}/codex/providers/cx_0123456789ab/use"),
        format!("/api/env/{claude_id}/agy/providers"),
        format!("/api/env/{claude_id}/agy/providers/ag_0123456789ab/use"),
        format!("/api/env/{claude_id}/grok/providers"),
        format!("/api/env/{claude_id}/grok/providers/gk_0123456789ab/use"),
    ] {
        let reply = ui.post(&refused, &json!({"baseline": "absent"}));
        assert_eq!(reply.status, 409, "{refused}: {}", reply.text());
        assert_eq!(reply.json()["error"], "not_applicable", "{refused}");
    }

    // Wait for the Codex environment to be running under the supervisor.
    wait_for("codex env running", || {
        let env = ui.env(&codex);
        env["state"] == "running" && env["probe"] == "running"
    });
    let cx_snap = ui.get(&format!("/api/env/{codex}/snapshot")).json();
    assert_eq!(cx_snap["codex"]["supported"], true);
    assert_eq!(cx_snap["codex"]["configured"], true);
    assert_eq!(cx_snap["antigravity"]["supported"], false);
    assert_eq!(cx_snap["grok"]["supported"], false);
    for refused in [
        format!("/api/env/{codex}/grok/providers"),
        format!("/api/env/{codex}/grok/providers/gk_0123456789ab/use"),
    ] {
        let reply = ui.post(&refused, &json!({"baseline": "absent"}));
        assert_eq!(reply.status, 409, "{refused}: {}", reply.text());
        assert_eq!(reply.json()["error"], "not_applicable", "{refused}");
    }
    let baseline = cx_snap["codex"]["baseline"].as_str().unwrap().to_string();

    // Cross-environment AAD binding: credential sealed for default is rejected on codex-*.
    let cx_add_path = format!("/api/env/{codex}/codex/providers");
    let wrong_env_seal = ui.post(
        &cx_add_path,
        &json!({
            "baseline": baseline,
            "name": "Cross Env",
            "base_url": sandbox.gateway,
            "api_key": ui.seal_field("/api/env/default/codex/providers", &baseline, "api_key", "sk-codex-second"),
            "egress": {"mode": "direct"},
        }),
    );
    assert_eq!(wrong_env_seal.status, 400, "{}", wrong_env_seal.text());
    assert_eq!(wrong_env_seal.json()["error"], "credential_sealed");

    // Valid sealed add + live hot-switch on the isolated Codex environment.
    let added = ui.post(
        &cx_add_path,
        &json!({
            "baseline": baseline,
            "name": "Codex Isolated B",
            "base_url": sandbox.gateway,
            "api_key": ui.seal_field(&cx_add_path, &baseline, "api_key", "sk-codex-isolated-b"),
            "egress": {"mode": "direct"},
            "activate": false,
        }),
    );
    assert_eq!(added.status, 200, "{}", added.text());
    let id_b = added.json()["id"].as_str().unwrap().to_string();
    assert!(id_b.starts_with("cx_"));

    let baseline = ui.get(&format!("/api/env/{codex}/snapshot")).json()["codex"]["baseline"]
        .as_str()
        .unwrap()
        .to_string();
    let switched = ui.post(
        &format!("/api/env/{codex}/codex/providers/{id_b}/use"),
        &json!({"baseline": baseline}),
    );
    assert_eq!(switched.status, 200, "{}", switched.text());
    assert_eq!(switched.json()["proxy"], "applied", "{}", switched.text());
    let after = ui.get(&format!("/api/env/{codex}/snapshot")).json();
    assert_eq!(after["codex"]["active_id"], id_b);
    assert_eq!(after["codex"]["receipt"]["status"], "applied", "{after}");
}
