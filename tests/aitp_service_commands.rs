//! The single service's commands with the real program in a throwaway
//! home: a fresh `init` creates the registry and the one background
//! service, every later environment joins it, and `start` / `stop` /
//! `restart` / `status` act on the whole service or one environment
//! through the registry and the receipt. A failing `systemctl` is first on
//! PATH, so the service runs detached (`<root>/service.pid`); nothing
//! reaches the host's service managers.
//!
//! Linux only: the detached service's identity check reads `/proc`.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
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
    base: PathBuf,
    home: PathBuf,
    program: PathBuf,
    /// A gateway URL nothing answers on (init never calls it).
    gateway: String,
    _gateway: std::net::TcpListener,
}

impl Sandbox {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temporary.path()).unwrap();
        let home = base.join("home");
        let bin = base.join("bin");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let program = bin.join("aitp");
        std::fs::copy(BINARY, &program).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let shim = base.join("shim").join("systemctl");
        std::fs::create_dir_all(shim.parent().unwrap()).unwrap();
        std::fs::write(&shim, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = loopback_listener();
        let gateway = format!("http://{}", listener.local_addr().unwrap());
        Self {
            _temporary: temporary,
            base,
            home,
            program,
            gateway,
            _gateway: listener,
        }
    }

    fn root(&self) -> PathBuf {
        self.home.join(".aitp")
    }

    /// A project's Claude directory (an isolated environment).
    fn project(&self, name: &str) -> PathBuf {
        let dir = self.base.join(name).join(".claude");
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn command(&self, args: &[&str], vars: &[(&str, &Path)]) -> Command {
        let mut command = Command::new(&self.program);
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(foreign_variable) {
                command.env_remove(&name);
            }
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let paths = std::iter::once(self.base.join("shim")).chain(std::env::split_paths(&path));
        command
            .args(args)
            .current_dir(&self.base)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("AITP_UPSTREAM_PROXY", "direct")
            .env("PATH", std::env::join_paths(paths).unwrap())
            .stdin(Stdio::null());
        for (name, value) in vars {
            command.env(name, value);
        }
        command
    }

    fn output(&self, args: &[&str], vars: &[(&str, &Path)]) -> Output {
        let mut command = self.command(args, vars);
        retry_busy(|| command.output())
    }

    /// Runs `args`; exit code and the combined output.
    fn run(&self, args: &[&str], vars: &[(&str, &Path)]) -> (i32, String) {
        let output = self.output(args, vars);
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
        let (code, text) = self.run(args, vars);
        assert_eq!(code, 0, "aitp {args:?} failed:\n{text}");
        text
    }

    fn spawn(&self, args: &[&str], vars: &[(&str, &Path)]) -> Child {
        let mut command = self.command(args, vars);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        retry_busy(|| command.spawn())
    }

    fn init(&self, vars: &[(&str, &Path)], key: &str) -> String {
        self.ok(
            &["init", "--base-url", &self.gateway, "--api-key", key],
            vars,
        )
    }

    fn registry(&self) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(self.root().join("services.json")).unwrap()).unwrap()
    }

    fn receipt(&self) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(self.root().join("services.state.json")).unwrap())
            .unwrap()
    }

    fn write_registry(&self, registry: &serde_json::Value) {
        let path = self.root().join("services.json");
        let temporary = self.root().join("services.json.test-tmp");
        std::fs::write(&temporary, serde_json::to_vec_pretty(registry).unwrap()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&temporary, path).unwrap();
    }

    /// The isolated environment id under the root.
    fn environment(&self, product: &str) -> String {
        let found = std::fs::read_dir(self.root().join("environments"))
            .unwrap()
            .filter_map(|entry| entry.unwrap().file_name().into_string().ok())
            .filter(|name| name.starts_with(&format!("{product}-")))
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1, "{found:?}");
        found[0].clone()
    }

    fn env_dir(&self, id: &str) -> PathBuf {
        if id == "default" {
            self.root()
        } else {
            self.root().join("environments").join(id)
        }
    }

    fn listen(&self, id: &str) -> String {
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(self.env_dir(id).join("config.json")).unwrap())
                .unwrap();
        config["listen"].as_str().unwrap().to_string()
    }

    fn ca(&self, id: &str) -> PathBuf {
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(self.env_dir(id).join("config.json")).unwrap())
                .unwrap();
        PathBuf::from(config["ca_cert_path"].as_str().unwrap())
    }

    /// Live supervisors of this root (any process running `__service`
    /// with this root as its home variable).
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
                && std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    .is_ok_and(|stat| !stat.contains(") Z "))
            {
                found.push(pid);
            }
        }
        found
    }

    fn state<'a>(receipt: &'a serde_json::Value, id: &str) -> &'a str {
        receipt["environments"][id]["state"]
            .as_str()
            .unwrap_or_default()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = self.run(&["stop"], &[]);
        for pid in self.supervisors() {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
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

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether `listen` answers TLS for `api.anthropic.com` with the CA `ca`.
fn presents(listen: &str, ca: &Path) -> bool {
    let Ok(mut tcp) = TcpStream::connect(listen) else {
        return false;
    };
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let host = "api.anthropic.com";
    if write!(
        tcp,
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
    )
    .is_err()
    {
        return false;
    }
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if tcp.read_exact(&mut byte).is_err() {
            return false;
        }
        head.push(byte[0]);
    }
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
    let mut connection = rustls::ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from(host.to_string()).unwrap(),
    )
    .unwrap();
    while connection.is_handshaking() {
        if connection.complete_io(&mut tcp).is_err() {
            return false;
        }
    }
    true
}

fn file_text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// The local secret Claude Code holds in `settings` (its auth token).
fn settings_token(settings: &Path) -> String {
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(settings).unwrap())
        .unwrap_or(serde_json::Value::Null);
    value["env"]["CLAUDE_CODE_OAUTH_TOKEN"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// A fresh installation: the first `init` creates the registry and starts
/// the one service; a project's `init` joins it. Each listener presents
/// only its own CA; one environment's stop, start and restart leave the
/// other running; a provider switch and a secret rotation in the project
/// environment change nothing in the default one; the whole service stops
/// and starts with the enabled set unchanged.
#[test]
fn a_fresh_installation_serves_every_environment_from_one_service() {
    let sandbox = Sandbox::new();
    let text = sandbox.init(&[], "TEST_ONLY_AITP_KEY_A");
    assert!(text.contains("default: running"), "{text}");
    let project = sandbox.project("project");
    let project_vars: &[(&str, &Path)] = &[("CLAUDE_CONFIG_DIR", &project)];
    sandbox.init(project_vars, "TEST_ONLY_AITP_KEY_B");
    let b = sandbox.environment("claude");
    let registry = sandbox.registry();
    assert_eq!(registry["environments"]["default"]["enabled"], true);
    assert_eq!(registry["environments"][&b]["enabled"], true);
    assert_eq!(sandbox.supervisors().len(), 1);
    let receipt = sandbox.receipt();
    assert_eq!(Sandbox::state(&receipt, "default"), "running");
    assert_eq!(Sandbox::state(&receipt, &b), "running");
    let (listen_a, listen_b) = (sandbox.listen("default"), sandbox.listen(&b));
    let (ca_a, ca_b) = (sandbox.ca("default"), sandbox.ca(&b));
    assert!(presents(&listen_a, &ca_a));
    assert!(presents(&listen_b, &ca_b));
    assert!(!presents(&listen_a, &ca_b));
    assert!(!presents(&listen_b, &ca_a));
    // No old per-environment service was started.
    assert!(!sandbox.root().join("aitp.pid").exists());
    let status = sandbox.ok(&["status"], &[]);
    assert!(status.contains("service active: yes"), "{status}");
    assert!(
        status.contains(&format!("environment {b} (claude)")),
        "{status}"
    );

    // B alone: stop, restart refused while stopped, start, restart.
    let text = sandbox.ok(&["--environment", &b, "stop"], &[]);
    assert!(text.contains(&format!("{b}: stopped")), "{text}");
    assert!(!presents(&listen_b, &ca_b));
    assert!(presents(&listen_a, &ca_a));
    let (code, text) = sandbox.run(&["--environment", &b, "restart"], &[]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("start"), "{text}");
    sandbox.ok(&["--environment", &b, "start"], &[]);
    assert!(presents(&listen_b, &ca_b));
    let generation = sandbox.receipt()["environments"][&b]["generation"]
        .as_u64()
        .unwrap();
    // The product variable selects the environment, as before.
    sandbox.ok(&["restart"], project_vars);
    assert!(
        sandbox.receipt()["environments"][&b]["generation"]
            .as_u64()
            .unwrap()
            > generation
    );

    // B's provider switch and secret rotation: A untouched.
    let applied_a = file_text(&sandbox.root().join("providers.applied.json"));
    let generation_a = sandbox.receipt()["environments"]["default"]["generation"].clone();
    let token_a = settings_token(&sandbox.home.join(".claude").join("settings.json"));
    let token_b = settings_token(&project.join("settings.json"));
    assert!(!token_a.is_empty() && !token_b.is_empty());
    sandbox.ok(
        &[
            "provider",
            "add",
            "--name",
            "second",
            "--base-url",
            &sandbox.gateway,
            "--api-key",
            "TEST_ONLY_AITP_KEY_C",
        ],
        project_vars,
    );
    let text = sandbox.ok(&["profile", "use", "second", "--yes"], project_vars);
    assert!(text.contains("second"), "{text}");
    let text = sandbox.ok(&["rotate-secret"], project_vars);
    assert!(!text.is_empty());
    assert_ne!(settings_token(&project.join("settings.json")), token_b);
    assert_eq!(
        settings_token(&sandbox.home.join(".claude").join("settings.json")),
        token_a
    );
    assert_eq!(
        file_text(&sandbox.root().join("providers.applied.json")),
        applied_a
    );
    assert_eq!(
        sandbox.receipt()["environments"]["default"]["generation"],
        generation_a
    );

    // The whole service: stop (nothing listens, enabled set unchanged),
    // start (both back).
    sandbox.ok(&["stop"], &[]);
    assert!(sandbox.supervisors().is_empty());
    assert!(!presents(&listen_a, &ca_a));
    assert_eq!(sandbox.registry()["environments"][&b]["enabled"], true);
    sandbox.ok(&["start"], &[]);
    assert!(presents(&listen_a, &ca_a));
    assert!(presents(&listen_b, &ca_b));
    assert_eq!(sandbox.supervisors().len(), 1);
}

/// `stop` and `start` of the same environment race while the service is
/// paused: the earlier command sees the later one's write and exits 4
/// (superseded); the later one succeeds.
#[test]
fn a_stop_overtaken_by_a_start_is_reported_superseded() {
    let sandbox = Sandbox::new();
    sandbox.init(&[], "TEST_ONLY_AITP_KEY_A");
    let pid = sandbox.supervisors()[0];
    let revision = || sandbox.registry()["revision"].as_u64().unwrap();
    let before = revision();
    assert!(
        Command::new("kill")
            .args(["-STOP", &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
    let stop = sandbox.spawn(&["--environment", "default", "stop"], &[]);
    wait_for("the stop's write", || revision() == before + 1);
    let start = sandbox.spawn(&["--environment", "default", "start"], &[]);
    wait_for("the start's write", || revision() == before + 2);
    assert!(
        Command::new("kill")
            .args(["-CONT", &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
    let stop = stop.wait_with_output().unwrap();
    let start = start.wait_with_output().unwrap();
    let text = |output: &Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };
    assert_eq!(stop.status.code(), Some(4), "{}", text(&stop));
    assert!(text(&stop).contains("changed again"), "{}", text(&stop));
    assert_eq!(start.status.code(), Some(0), "{}", text(&start));
    assert_eq!(Sandbox::state(&sandbox.receipt(), "default"), "running");
}

/// Lock barrier: inits of two environments, whole-service starts and
/// stops and one environment's stops and starts, all at once and
/// repeatedly. The registry stays valid, every write advanced the
/// revision, at most one service runs at any time and exactly one at the
/// end.
#[test]
fn concurrent_init_start_and_stop_keep_one_service_and_a_valid_registry() {
    let sandbox = Sandbox::new();
    sandbox.init(&[], "TEST_ONLY_AITP_KEY_A");
    let project = sandbox.project("project");
    for round in 0..3 {
        let key = format!("TEST_ONLY_AITP_KEY_B{round}");
        let mut children = vec![
            sandbox.spawn(
                &["init", "--base-url", &sandbox.gateway, "--api-key", &key],
                &[("CLAUDE_CONFIG_DIR", &project)],
            ),
            sandbox.spawn(&["start"], &[]),
            sandbox.spawn(&["--environment", "default", "stop"], &[]),
            sandbox.spawn(&["stop"], &[]),
            sandbox.spawn(&["--environment", "default", "start"], &[]),
        ];
        let deadline = Instant::now() + Duration::from_secs(120);
        while children
            .iter_mut()
            .any(|child| child.try_wait().unwrap().is_none())
        {
            assert!(sandbox.supervisors().len() <= 1, "two services at once");
            assert!(Instant::now() < deadline, "round {round} did not finish");
            std::thread::sleep(Duration::from_millis(20));
        }
        for child in children {
            let output = child.wait_with_output().unwrap();
            // Any outcome but a crash: 0, 1 (refused), 3, 4.
            assert!(
                matches!(output.status.code(), Some(0 | 1 | 3 | 4)),
                "{output:?}"
            );
        }
        let registry = sandbox.registry();
        assert_eq!(registry["schema"], 1);
    }
    sandbox.ok(&["--environment", "default", "start"], &[]);
    let b = sandbox.environment("claude");
    sandbox.ok(&["--environment", &b, "start"], &[]);
    assert_eq!(sandbox.supervisors().len(), 1);
    let receipt = sandbox.receipt();
    assert_eq!(Sandbox::state(&receipt, "default"), "running");
    assert_eq!(Sandbox::state(&receipt, &b), "running");
    assert!(presents(&sandbox.listen(&b), &sandbox.ca(&b)));
}

fn set_hold(sandbox: &Sandbox, id: &str, pid: u32, started: &str) {
    let mut registry = sandbox.registry();
    registry["environments"][id]["hold"] = serde_json::json!({"pid": pid, "started": started});
    registry["revision"] = serde_json::json!(registry["revision"].as_u64().unwrap() + 1);
    sandbox.write_registry(&registry);
}

fn process_start(pid: u32) -> String {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let close = stat.rfind(')').unwrap();
    let ticks = stat[close + 1..].split_whitespace().nth(19).unwrap();
    format!("ticks:{ticks}")
}

/// A hold left by an initialization that crashed (before its commit, or
/// after it but before releasing): the slot stays down, `start` and
/// `restart` refuse it, and the next `init` of that environment takes it
/// over, finishes and releases it. A hold of a live process refuses init.
#[test]
fn a_crashed_initialization_hold_is_taken_over_by_the_next_init() {
    let sandbox = Sandbox::new();
    sandbox.init(&[], "TEST_ONLY_AITP_KEY_A");
    // A process that is gone: this test's short-lived child.
    let mut gone = Command::new("true").spawn().unwrap();
    let gone_pid = gone.id();
    let gone_start = format!("ticks:{}", u64::MAX);
    gone.wait().unwrap();
    set_hold(&sandbox, "default", gone_pid, &gone_start);
    wait_for("the slot held", || {
        Sandbox::state(&sandbox.receipt(), "default") == "held"
    });
    for command in [
        ["--environment", "default", "start"],
        ["--environment", "default", "restart"],
    ] {
        let (code, text) = sandbox.run(&command, &[]);
        assert_eq!(code, 1, "{text}");
        assert!(
            text.contains("rerun the original init") || text.contains("Rerun the original init"),
            "{text}"
        );
    }
    let text = sandbox.init(&[], "TEST_ONLY_AITP_KEY_A2");
    assert!(text.contains("took over"), "{text}");
    assert!(
        sandbox.registry()["environments"]["default"]
            .get("hold")
            .is_none()
    );
    wait_for("the slot running", || {
        Sandbox::state(&sandbox.receipt(), "default") == "running"
    });

    // A live holder (this test process): init refuses and changes nothing.
    let me = std::process::id();
    set_hold(&sandbox, "default", me, &process_start(me));
    let (code, text) = sandbox.run(
        &[
            "init",
            "--base-url",
            &sandbox.gateway,
            "--api-key",
            "TEST_ONLY_AITP_KEY_A3",
        ],
        &[],
    );
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("another initialization"), "{text}");
    assert_eq!(
        sandbox.registry()["environments"]["default"]["hold"]["pid"],
        me
    );
}

/// `provider add --use` that activates the first Claude profile of a
/// Codex-only environment publishes a first local secret: the registered
/// environment is held while the secret is written, then released and
/// restarted. A stale hold is taken over by it too.
#[test]
fn the_first_provider_activation_holds_the_environment() {
    let sandbox = Sandbox::new();
    sandbox.ok(
        &[
            "init-codex",
            "--base-url",
            &sandbox.gateway,
            "--api-key",
            "TEST_ONLY_AITP_KEY_X",
        ],
        &[],
    );
    assert_eq!(
        sandbox.registry()["environments"]["default"]["enabled"],
        true
    );
    let mut gone = Command::new("true").spawn().unwrap();
    let gone_pid = gone.id();
    gone.wait().unwrap();
    set_hold(&sandbox, "default", gone_pid, "ticks:1");
    let restart = sandbox.registry()["environments"]["default"]["restart"]
        .as_u64()
        .unwrap();
    let text = sandbox.ok(
        &[
            "provider",
            "add",
            "--name",
            "first",
            "--base-url",
            &sandbox.gateway,
            "--api-key",
            "TEST_ONLY_AITP_KEY_Y",
            "--use",
        ],
        &[],
    );
    assert!(text.contains("took over"), "{text}");
    let entry = sandbox.registry()["environments"]["default"].clone();
    assert!(entry.get("hold").is_none(), "{entry}");
    assert!(entry["restart"].as_u64().unwrap() > restart, "{entry}");
    wait_for("the slot running", || {
        Sandbox::state(&sandbox.receipt(), "default") == "running"
    });
    assert!(
        settings_token(&sandbox.home.join(".claude").join("settings.json"))
            .starts_with("aitp-local-")
    );
}

/// `AITP_SKIP_START=1`: the fresh installation's environment is registered
/// stopped and nothing starts; `start` of it starts the service.
#[test]
fn a_skipped_start_registers_the_environment_stopped() {
    let sandbox = Sandbox::new();
    let skip = PathBuf::from("1");
    let text = sandbox.ok(
        &[
            "init",
            "--base-url",
            &sandbox.gateway,
            "--api-key",
            "TEST_ONLY_AITP_KEY_A",
        ],
        &[("AITP_SKIP_START", &skip)],
    );
    assert!(text.contains("--environment default start"), "{text}");
    assert_eq!(
        sandbox.registry()["environments"]["default"]["enabled"],
        false
    );
    assert!(sandbox.supervisors().is_empty());
    assert!(!sandbox.root().join("service.pid").exists());
    sandbox.ok(&["--environment", "default", "start"], &[]);
    assert_eq!(
        sandbox.registry()["environments"]["default"]["enabled"],
        true
    );
    assert!(presents(&sandbox.listen("default"), &sandbox.ca("default")));
}

/// A supervisor state that cannot be read is never "not running": a stop
/// is not confirmed (exit 3, never "recorded as stopped") and the state
/// file stays as it is.
#[test]
fn an_unreadable_service_state_is_never_taken_for_stopped() {
    let sandbox = Sandbox::new();
    let skip = PathBuf::from("1");
    sandbox.ok(
        &[
            "init",
            "--base-url",
            &sandbox.gateway,
            "--api-key",
            "TEST_ONLY_AITP_KEY_A",
        ],
        &[("AITP_SKIP_START", &skip)],
    );
    assert!(sandbox.supervisors().is_empty());
    let pid_file = sandbox.root().join("service.pid");
    std::fs::write(&pid_file, "not a state file").unwrap();
    let (code, text) = sandbox.run(&["--environment", "default", "stop"], &[]);
    assert_eq!(code, 3, "{text}");
    assert!(
        !text.contains("recorded as stopped (the background"),
        "{text}"
    );
    assert!(text.contains("--environment default status"), "{text}");
    let (code, text) = sandbox.run(&["--environment", "all", "stop"], &[]);
    assert_eq!(code, 3, "{text}");
    assert!(text.contains("--environment all status"), "{text}");
    assert_eq!(file_text(&pid_file), "not a state file");
    let (_, status) = sandbox.run(&["--environment", "all", "status"], &[]);
    assert!(status.contains("service active: not confirmed"), "{status}");
}

/// systemd answers, but asking it for the supervisor's process fails:
/// the state is unknown (exit 3), never "not running".
#[test]
fn a_failed_systemd_query_is_never_taken_for_stopped() {
    let sandbox = Sandbox::new();
    let skip = PathBuf::from("1");
    sandbox.ok(
        &[
            "init",
            "--base-url",
            &sandbox.gateway,
            "--api-key",
            "TEST_ONLY_AITP_KEY_A",
        ],
        &[("AITP_SKIP_START", &skip)],
    );
    assert!(sandbox.supervisors().is_empty());
    // From now on systemd is available, but `show -p MainPID` fails.
    let shim = sandbox.base.join("shim").join("systemctl");
    std::fs::write(
        &shim,
        "#!/bin/sh\ncase \"$*\" in *MainPID*) exit 1;; esac\nexit 0\n",
    )
    .unwrap();
    let (code, text) = sandbox.run(&["--environment", "default", "stop"], &[]);
    assert_eq!(code, 3, "{text}");
    assert!(
        !text.contains("recorded as stopped (the background"),
        "{text}"
    );
    let (code, text) = sandbox.run(&["--environment", "all", "stop"], &[]);
    assert_eq!(code, 3, "{text}");
    let (code, text) = sandbox.run(&["--environment", "all", "start"], &[]);
    assert_eq!(code, 3, "{text}");
    assert!(text.contains("cannot tell whether"), "{text}");
    // Nothing was installed on an unknown state.
    assert!(
        !sandbox
            .home
            .join(".config/systemd/user/aitp-service.service")
            .exists()
    );
    let (_, status) = sandbox.run(&["--environment", "all", "status"], &[]);
    assert!(status.contains("service active: not confirmed"), "{status}");
    assert!(sandbox.supervisors().is_empty());
}

/// A root with an old per-environment service trace is not a fresh
/// installation: init, start, stop and status keep the one-service-per-
/// environment behavior and never create the registry; status shows how
/// to switch.
#[test]
fn an_old_layout_root_keeps_one_service_per_environment() {
    let sandbox = Sandbox::new();
    // An old unit of the default environment (never loaded: `systemctl`
    // fails here).
    let units = sandbox.home.join(".config").join("systemd").join("user");
    std::fs::create_dir_all(&units).unwrap();
    std::fs::write(units.join("aitp.service"), "[Service]\n").unwrap();
    sandbox.init(&[], "TEST_ONLY_AITP_KEY_A");
    assert!(!sandbox.root().join("services.json").exists());
    assert!(sandbox.supervisors().is_empty());
    let status = sandbox.ok(&["status"], &[]);
    assert!(status.contains("service active: yes"), "{status}");
    assert!(status.contains("aitp migrate"), "{status}");
    sandbox.ok(&["stop"], &[]);
    sandbox.ok(&["start"], &[]);
    sandbox.ok(&["restart"], &[]);
    assert!(!sandbox.root().join("services.json").exists());
    // `all` and ids are not environments there.
    let (code, text) = sandbox.run(&["--environment", "all", "status"], &[]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("unknown environment: all"), "{text}");
    sandbox.ok(&["stop"], &[]);
}

/// In a root that switched to the single service, the old service forms
/// (an old unit's `--instance-dir` start, the old background worker, a
/// home variable naming an environment directory) never serve.
#[test]
fn old_service_forms_refuse_in_the_new_layout() {
    let sandbox = Sandbox::new();
    sandbox.init(&[], "TEST_ONLY_AITP_KEY_A");
    let root = sandbox.root();
    let root_text = root.to_string_lossy().into_owned();
    for (args, vars) in [
        (vec!["--instance-dir", root_text.as_str()], vec![]),
        (
            vec!["__run-background-proxy"],
            vec![("AITP_HOME", root.as_path())],
        ),
    ] {
        let (code, text) = sandbox.run(&args, &vars);
        assert_ne!(code, 0, "{args:?}: {text}");
        assert!(text.contains("aitp migrate"), "{args:?}: {text}");
    }
    let project = sandbox.project("project");
    sandbox.init(&[("CLAUDE_CONFIG_DIR", &project)], "TEST_ONLY_AITP_KEY_B");
    let env = root
        .join("environments")
        .join(sandbox.environment("claude"));
    let (code, text) = sandbox.run(&["status"], &[("AITP_HOME", &env)]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("aitp migrate"), "{text}");
    // The service itself still serves.
    assert!(presents(&sandbox.listen("default"), &sandbox.ca("default")));
}

/// `update`'s refresh: after the program file was replaced, the new
/// program restarts the whole service; every environment then runs the
/// new file (a new run, no deleted executable).
#[test]
fn the_refresh_after_an_update_restarts_every_environment_with_the_new_program() {
    let sandbox = Sandbox::new();
    sandbox.init(&[], "TEST_ONLY_AITP_KEY_A");
    let project = sandbox.project("project");
    sandbox.init(&[("CLAUDE_CONFIG_DIR", &project)], "TEST_ONLY_AITP_KEY_B");
    let b = sandbox.environment("claude");
    let before = sandbox.receipt()["run"]["id"].clone();
    // Replace the program file the way `update` does (rename over it).
    let staged = sandbox.base.join("bin").join(".aitp-new");
    std::fs::copy(BINARY, &staged).unwrap();
    std::fs::rename(&staged, &sandbox.program).unwrap();
    let pid = sandbox.supervisors()[0];
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    assert!(exe.to_string_lossy().ends_with("(deleted)"), "{exe:?}");
    let text = sandbox.ok(&["__service-refresh", "--was-running"], &[]);
    assert!(text.contains("service: restarted"), "{text}");
    let receipt = sandbox.receipt();
    assert_ne!(receipt["run"]["id"], before);
    assert_eq!(Sandbox::state(&receipt, "default"), "running");
    assert_eq!(Sandbox::state(&receipt, &b), "running");
    let pids = sandbox.supervisors();
    assert_eq!(pids.len(), 1);
    let exe = std::fs::read_link(format!("/proc/{}/exe", pids[0])).unwrap();
    assert_eq!(exe, sandbox.program);
}
