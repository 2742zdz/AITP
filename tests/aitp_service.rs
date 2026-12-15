//! The single service (`aitp __service`) of the real program in a
//! throwaway home: one process serving the default environment and two
//! isolated ones, each on its own listener with its own CA, driven only by
//! its registry (no command writes the registry yet, so the tests write
//! it). It runs detached (its own state file), the identity a service
//! manager would otherwise vouch for; nothing reaches the host's service
//! managers.
//!
//! Linux only: the detached service's identity check reads `/proc`.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;
use common::loopback_listener;

const BINARY: &str = env!("CARGO_BIN_EXE_aitp");

/// Variables a developer or CI shell may carry; none reaches the program.
fn foreign_variable(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("AITP_")
        || upper.starts_with("VSCODE_")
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

struct Sandbox {
    _temporary: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    program: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temporary.path()).unwrap();
        let home = root.join("home");
        let bin = root.join("bin");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let program = bin.join("aitp");
        std::fs::copy(BINARY, &program).unwrap();
        // A failing `systemctl` first on PATH: the host's user manager is
        // never asked anything.
        use std::os::unix::fs::PermissionsExt;
        let shim = root.join("shim").join("systemctl");
        std::fs::create_dir_all(shim.parent().unwrap()).unwrap();
        std::fs::write(&shim, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            _temporary: temporary,
            root,
            home,
            program,
        }
    }

    /// The program root (`~/.aitp`).
    fn aitp(&self) -> PathBuf {
        self.home.join(".aitp")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.program);
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(foreign_variable) {
                command.env_remove(&name);
            }
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let paths = std::iter::once(self.root.join("shim")).chain(std::env::split_paths(&path));
        command
            .args(args)
            .current_dir(&self.root)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("AITP_SKIP_START", "1")
            // The tests write the registry themselves: a first init must not
            // create it (debug builds only; see aitp_service_commands for
            // the commands that do).
            .env("AITP_TEST_OLD_LAYOUT", "1")
            .env("PATH", std::env::join_paths(paths).unwrap())
            .stdin(Stdio::null());
        command
    }

    /// Runs `args` (with `vars`) to completion; success and output.
    fn run(&self, args: &[&str], vars: &[(&str, &Path)]) -> (bool, String) {
        let mut command = self.command(args);
        for (name, value) in vars {
            command.env(name, value);
        }
        let output = retry_busy(|| command.output());
        (
            output.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    }

    fn init(&self, command: &str, gateway: &str, vars: &[(&str, &Path)]) {
        let (success, text) = self.run(
            &[
                command,
                "--base-url",
                gateway,
                "--api-key",
                "TEST_ONLY_AITP_KEY",
            ],
            vars,
        );
        assert!(success, "aitp {command} failed:\n{text}");
    }

    /// The isolated environment directory created for `product`.
    fn environment(&self, product: &str) -> String {
        let found = std::fs::read_dir(self.aitp().join("environments"))
            .unwrap()
            .filter_map(|entry| entry.unwrap().file_name().into_string().ok())
            .filter(|name| name.starts_with(&format!("{product}-")))
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1, "{found:?}");
        found[0].clone()
    }

    fn env_dir(&self, id: &str) -> PathBuf {
        if id == "default" {
            self.aitp()
        } else {
            self.aitp().join("environments").join(id)
        }
    }

    fn config(&self, id: &str) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(self.env_dir(id).join("config.json")).unwrap())
            .unwrap()
    }

    /// Writes the registry (as the commands will).
    fn registry(&self, revision: u64, entries: &[(&str, bool, u64)]) {
        let environments = entries
            .iter()
            .map(|(id, enabled, restart)| {
                (
                    id.to_string(),
                    serde_json::json!({"enabled": enabled, "restart": restart}),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let registry = serde_json::json!({
            "schema": 1,
            "instance": "test-instance",
            "revision": revision,
            "environments": environments,
        });
        let path = self.aitp().join("services.json");
        let temporary = self.aitp().join("services.json.test-tmp");
        std::fs::write(&temporary, serde_json::to_vec_pretty(&registry).unwrap()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&temporary, path).unwrap();
    }

    fn receipt(&self) -> Option<serde_json::Value> {
        let bytes = std::fs::read(self.aitp().join("services.state.json")).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Starts the detached service; its output goes to `service.out`.
    fn service(&self) -> Service {
        self.service_with(&[])
    }

    /// [`Self::service`] with extra variables.
    fn service_with(&self, vars: &[(&str, &Path)]) -> Service {
        let log = self.root.join("service.out");
        let file = std::fs::File::create(&log).unwrap();
        let mut command = self.command(&["__service", "--detached"]);
        for (name, value) in vars {
            command.env(name, value);
        }
        command
            .env_remove("AITP_SKIP_START")
            .stdout(file.try_clone().unwrap())
            .stderr(file);
        let child = retry_busy(|| command.spawn());
        Service { child, log }
    }

    /// Waits (at most 30 s) for a receipt satisfying `ready`.
    fn wait(
        &self,
        service: &mut Service,
        what: &str,
        ready: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(receipt) = self.receipt()
                && ready(&receipt)
            {
                return receipt;
            }
            if let Some(status) = service.child.try_wait().unwrap() {
                panic!("the service exited with {status}:\n{}", service.output());
            }
            assert!(
                Instant::now() < deadline,
                "{what}: {:#?}\n{}",
                self.receipt(),
                service.output()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// `start` retried while another test's copy of the program is still open
/// for writing in a forked child ("text file busy").
fn retry_busy<T>(mut start: impl FnMut() -> std::io::Result<T>) -> T {
    let mut attempts = 0;
    loop {
        match start() {
            Ok(value) => return value,
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 100 =>
            {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("{error}"),
        }
    }
}

struct Service {
    child: Child,
    log: PathBuf,
}

impl Service {
    fn output(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// SIGTERM; how long it took to exit, and its status.
    fn terminate(&mut self) -> (Duration, std::process::ExitStatus) {
        let started = Instant::now();
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return (started.elapsed(), status);
            }
            assert!(Instant::now() < deadline, "{}", self.output());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn slot<'a>(receipt: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    &receipt["environments"][id]
}

fn state<'a>(receipt: &'a serde_json::Value, id: &str) -> &'a str {
    slot(receipt, id)["state"].as_str().unwrap_or_default()
}

/// TLS to `host` through `listen`, trusting only `ca`: the response to
/// `request`, or the handshake error.
fn through(listen: &str, ca: &Path, host: &str, request: &str) -> Result<TlsStream, String> {
    let mut tcp = TcpStream::connect(listen).map_err(|error| error.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    write!(
        tcp,
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
    )
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte)
            .map_err(|error| error.to_string())?;
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read(ca).unwrap();
    for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connection = rustls::ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from(host.to_string()).unwrap(),
    )
    .unwrap();
    let mut tls = rustls::StreamOwned::new(connection, tcp);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|error| error.to_string())?;
    }
    if !request.is_empty() {
        tls.write_all(request.as_bytes())
            .map_err(|error| error.to_string())?;
        tls.flush().map_err(|error| error.to_string())?;
    }
    Ok(tls)
}

type TlsStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

fn codex_request() -> &'static str {
    "POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer local-placeholder\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"
}

/// A gateway answering every request with a server-sent event stream: one
/// event at once, the rest after `release`.
struct SlowGateway {
    url: String,
    release: Arc<AtomicBool>,
    requests: Arc<Mutex<usize>>,
}

fn slow_gateway() -> SlowGateway {
    let listener = loopback_listener();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let release = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(Mutex::new(0));
    let (released, counted) = (Arc::clone(&release), Arc::clone(&requests));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let released = Arc::clone(&released);
            let counted = Arc::clone(&counted);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.trim().eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0; length];
                let _ = reader.read_exact(&mut body);
                *counted.lock().unwrap() += 1;
                let stream = reader.get_mut();
                let chunk = |text: &str| format!("{:x}\r\n{text}\r\n", text.len());
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{}",
                        chunk("data: one\n\n")
                    )
                    .as_bytes(),
                );
                let _ = stream.flush();
                let deadline = Instant::now() + Duration::from_secs(120);
                while !released.load(Ordering::SeqCst) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let _ = stream.write_all(format!("{}0\r\n\r\n", chunk("data: two\n\n")).as_bytes());
                let _ = stream.flush();
            });
        }
    });
    SlowGateway {
        url,
        release,
        requests,
    }
}

/// One service, three environments (default, an isolated Claude and an
/// isolated Codex one), each on its own configured listener presenting
/// only its own CA. While a slow stream runs on the default environment,
/// the isolated Codex environment is stopped, started, restarted, given a
/// damaged config and restarted into a failure; the stream completes
/// untouched, and SIGTERM stops everything within the budget.
#[test]
fn one_service_serves_every_environment_independently() {
    let sandbox = Sandbox::new();
    let gateway_a = slow_gateway();
    let gateway_b = slow_gateway();
    gateway_b.release.store(true, Ordering::SeqCst);
    let claude_dir = sandbox.root.join("claude-config");
    let codex_dir = sandbox.root.join("codex-home");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::create_dir_all(&codex_dir).unwrap();
    sandbox.init("init", &gateway_a.url, &[]);
    sandbox.init("init-codex", &gateway_a.url, &[]);
    sandbox.init(
        "init",
        &gateway_b.url,
        &[("CLAUDE_CONFIG_DIR", &claude_dir)],
    );
    sandbox.init("init-codex", &gateway_b.url, &[("CODEX_HOME", &codex_dir)]);
    let claude = sandbox.environment("claude");
    let codex = sandbox.environment("codex");
    let all = ["default", claude.as_str(), codex.as_str()];
    sandbox.registry(
        1,
        &[("default", true, 0), (&claude, true, 0), (&codex, true, 0)],
    );
    let mut service = sandbox.service();
    let receipt = sandbox.wait(&mut service, "all running", |receipt| {
        all.iter().all(|id| state(receipt, id) == "running")
    });
    // The receipt names this process (its state file too) and the
    // configured listeners.
    assert_eq!(receipt["run"]["pid"], service.child.id());
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(sandbox.aitp().join("service.pid")).unwrap())
            .unwrap();
    assert_eq!(record["pid"], service.child.id());
    assert_eq!(record["started"], receipt["run"]["started"]);
    assert_eq!(receipt["registry"]["observed_revision"], 1);
    for id in all {
        let config = sandbox.config(id);
        assert_eq!(slot(&receipt, id)["listen"], config["listen"], "{id}");
        assert!(slot(&receipt, id)["profile_run_id"].is_string(), "{id}");
    }
    // Each listener presents its own CA, and only that one.
    for id in all {
        let listen = sandbox.config(id)["listen"].as_str().unwrap().to_string();
        for other in all {
            let ca = PathBuf::from(sandbox.config(other)["ca_cert_path"].as_str().unwrap());
            let handshake = through(&listen, &ca, "api.anthropic.com", "");
            assert_eq!(handshake.is_ok(), id == other, "{id} with {other}'s CA");
        }
    }

    // A slow stream on the default environment.
    let default_config = sandbox.config("default");
    let mut stream = through(
        default_config["listen"].as_str().unwrap(),
        Path::new(default_config["ca_cert_path"].as_str().unwrap()),
        "api.openai.com",
        codex_request(),
    )
    .unwrap();
    let mut seen = Vec::new();
    let mut byte = [0_u8; 1];
    while !String::from_utf8_lossy(&seen).contains("data: one") {
        stream.read_exact(&mut byte).unwrap();
        seen.push(byte[0]);
    }
    assert_eq!(*gateway_a.requests.lock().unwrap(), 1);

    let codex_listen = sandbox.config(&codex)["listen"]
        .as_str()
        .unwrap()
        .to_string();
    // Stop.
    sandbox.registry(
        2,
        &[("default", true, 0), (&claude, true, 0), (&codex, false, 0)],
    );
    let receipt = sandbox.wait(&mut service, "codex stopped", |receipt| {
        state(receipt, &codex) == "stopped" && receipt["registry"]["observed_revision"] == 2
    });
    assert_eq!(slot(&receipt, &codex)["enabled_seen"], false);
    assert!(TcpStream::connect(&codex_listen).is_err());
    assert_eq!(state(&receipt, "default"), "running");
    // Start again: a new generation on the same address.
    sandbox.registry(
        3,
        &[("default", true, 0), (&claude, true, 0), (&codex, true, 0)],
    );
    let receipt = sandbox.wait(&mut service, "codex running", |receipt| {
        state(receipt, &codex) == "running"
    });
    assert_eq!(slot(&receipt, &codex)["generation"], 2);
    assert_eq!(slot(&receipt, &codex)["listen"], codex_listen.as_str());
    // Restart.
    sandbox.registry(
        4,
        &[("default", true, 0), (&claude, true, 0), (&codex, true, 1)],
    );
    sandbox.wait(&mut service, "codex restarted", |receipt| {
        state(receipt, &codex) == "running"
            && slot(receipt, &codex)["generation"] == 3
            && slot(receipt, &codex)["applied_restart"] == 1
    });
    // A damaged config: it keeps running, and says so.
    let config_path = sandbox.env_dir(&codex).join("config.json");
    std::fs::write(&config_path, b"{damaged").unwrap();
    sandbox.wait(&mut service, "codex config unreadable", |receipt| {
        state(receipt, &codex) == "running"
            && slot(receipt, &codex)["reason"] == "config_unreadable"
    });
    // Restarted with it: failed.
    sandbox.registry(
        5,
        &[("default", true, 0), (&claude, true, 0), (&codex, true, 2)],
    );
    let receipt = sandbox.wait(&mut service, "codex failed", |receipt| {
        state(receipt, &codex) == "failed"
    });
    assert_eq!(slot(&receipt, &codex)["reason"], "config_unreadable");
    assert_eq!(state(&receipt, "default"), "running");
    assert_eq!(state(&receipt, &claude), "running");

    // The stream on the default environment was never interrupted.
    gateway_a.release.store(true, Ordering::SeqCst);
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    seen.extend(rest);
    let text = String::from_utf8_lossy(&seen);
    assert!(text.contains("data: two"), "{text}");
    assert_eq!(*gateway_a.requests.lock().unwrap(), 1);

    // SIGTERM: within the budget (8 s, the service manager allows 10 s),
    // exit 0, no run left in the receipt and no state file.
    let (took, status) = service.terminate();
    assert!(status.success(), "{status}\n{}", service.output());
    assert!(took < Duration::from_secs(10), "{took:?}");
    let receipt = sandbox.receipt().unwrap();
    assert!(receipt["run"].is_null(), "{receipt:#}");
    assert!(!sandbox.aitp().join("service.pid").exists());
    for id in all {
        let listen = sandbox.config_or_none(id);
        if let Some(listen) = listen {
            assert!(TcpStream::connect(&listen).is_err(), "{id}");
        }
    }
    let output = service.output();
    assert!(output.contains("[service] started"), "{output}");
    assert!(output.contains(&format!("[env={codex}]")), "{output}");
    // Lines of the provider store's startup name their environment too.
    assert!(output.contains("[env=default] provider store:"), "{output}");
}

impl Sandbox {
    fn config_or_none(&self, id: &str) -> Option<String> {
        let bytes = std::fs::read(self.env_dir(id).join("config.json")).ok()?;
        let config: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        config["listen"].as_str().map(str::to_string)
    }
}

/// The default environment of a Codex-only setup (no Claude directory at
/// all) reaches `running`, and writes no provider receipt: there are no
/// Claude settings to prove anything with, and none is read elsewhere.
#[test]
fn a_codex_only_default_environment_runs_without_a_provider_receipt() {
    let sandbox = Sandbox::new();
    sandbox.init("init-codex", "http://127.0.0.1:9", &[]);
    assert!(!sandbox.home.join(".claude").exists());
    sandbox.registry(1, &[("default", true, 0)]);
    let mut service = sandbox.service();
    sandbox.wait(&mut service, "default running", |receipt| {
        state(receipt, "default") == "running"
    });
    assert!(!sandbox.aitp().join("providers.applied.json").exists());
    assert!(!sandbox.home.join(".claude").exists());
    let (_, status) = service.terminate();
    assert!(status.success());
}

/// Without a registry (a root that still runs one service per
/// environment) the service refuses to start; a second service of the same
/// root refuses too.
#[test]
fn the_service_starts_only_once_and_only_for_a_registered_root() {
    let sandbox = Sandbox::new();
    sandbox.init("init-codex", "http://127.0.0.1:9", &[]);
    let (success, text) = sandbox.run(&["__service", "--detached"], &[]);
    assert!(!success, "{text}");
    assert!(text.contains("aitp migrate"), "{text}");
    assert!(!sandbox.aitp().join("services.state.json").exists());
    sandbox.registry(1, &[("default", true, 0)]);
    let mut service = sandbox.service();
    sandbox.wait(&mut service, "running", |receipt| {
        state(receipt, "default") == "running"
    });
    let (success, text) = sandbox.run(&["__service", "--detached"], &[]);
    assert!(!success, "{text}");
    assert!(text.contains("is running"), "{text}");
    // The first one is undisturbed.
    assert_eq!(state(&sandbox.receipt().unwrap(), "default"), "running");
    assert!(service.child.try_wait().unwrap().is_none());
}

/// The stop budget holds with everything slow at once: a dispatched
/// stream that never ends, and a trace writer stuck on a file nobody reads
/// (a FIFO whose buffer is full) with records still queued. SIGTERM to
/// exit stays within the budget (8 s; the service manager allows 10 s).
#[test]
fn sigterm_stops_within_the_budget_with_a_stuck_stream_and_trace() {
    let sandbox = Sandbox::new();
    let gateway = slow_gateway();
    sandbox.init("init-codex", &gateway.url, &[]);
    sandbox.registry(1, &[("default", true, 0)]);
    let fifo = sandbox.root.join("trace.fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    // A reader that never reads: the writer's opens succeed, its writes
    // block once the pipe is full.
    use std::os::unix::fs::OpenOptionsExt;
    let _reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .unwrap();
    let one = Path::new("1");
    let mut service = sandbox.service_with(&[
        ("AITP_OPENAI_TRACE", one),
        ("AITP_OPENAI_TRACE_PATH", &fifo),
    ]);
    sandbox.wait(&mut service, "running", |receipt| {
        state(receipt, "default") == "running"
    });
    let config = sandbox.config("default");
    let listen = config["listen"].as_str().unwrap().to_string();
    let ca = PathBuf::from(config["ca_cert_path"].as_str().unwrap());
    // Requests whose trace records (a large body each) fill the pipe; the
    // last one stays streaming.
    let body = format!("{{\"input\":\"{}\"}}", "a".repeat(200 * 1024));
    let request = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer local-placeholder\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut streams = Vec::new();
    for _ in 0..3 {
        let mut stream = through(&listen, &ca, "api.openai.com", &request).unwrap();
        let mut seen = Vec::new();
        let mut byte = [0_u8; 1];
        while !String::from_utf8_lossy(&seen).contains("data: one") {
            stream.read_exact(&mut byte).unwrap();
            seen.push(byte[0]);
        }
        streams.push(stream);
    }
    let (took, status) = service.terminate();
    assert!(status.success(), "{status}\n{}", service.output());
    assert!(
        took < Duration::from_secs(10),
        "{took:?}\n{}",
        service.output()
    );
    // The dispatched streams kept it for the grace at least, and the trace
    // writer was in play.
    assert!(took >= Duration::from_secs(4), "{took:?}");
    assert!(
        service.output().contains("OpenAI trace enabled path="),
        "{}",
        service.output()
    );
    drop(streams);
    gateway.release.store(true, Ordering::SeqCst);
}
