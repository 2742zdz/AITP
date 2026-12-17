//! `aitp uninstall` of the single service, with the real program in a
//! throwaway home: a root that switched to the single service (registry +
//! a running detached `__service`) and a root that never did are both
//! removed entirely, with the service and the program; a root left with a
//! file of the user fails the uninstall and keeps the program. A failing
//! `systemctl` comes first on `PATH`, so nothing reaches the host's
//! service manager.
//!
//! Linux only: the detached service's identity check reads `/proc`.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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
    bin: PathBuf,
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
        use std::os::unix::fs::PermissionsExt;
        let shim = root.join("shim").join("systemctl");
        std::fs::create_dir_all(shim.parent().unwrap()).unwrap();
        std::fs::write(&shim, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            _temporary: temporary,
            root,
            home,
            bin,
            program,
        }
    }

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
            // A debug build then never asks the host's `systemd --user`
            // about old services (uninstall, through `service_migration`).
            .env("AITP_TEST_NO_SERVICE_MANAGER", "1")
            // Roots start in the old layout (a first init in a debug build
            // does not create the registry); tests of the single service
            // write theirs themselves.
            .env("AITP_TEST_OLD_LAYOUT", "1")
            // This run's installation directory (the program lives outside
            // the sandbox home).
            .env("AITP_INSTALL_DIR", &self.bin)
            .env("PATH", std::env::join_paths(paths).unwrap())
            .stdin(Stdio::null());
        command
    }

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

    /// The default environment and an isolated Claude one.
    fn init_two(&self) -> String {
        let claude_dir = self.root.join("claude-config");
        std::fs::create_dir_all(&claude_dir).unwrap();
        for vars in [&[][..], &[("CLAUDE_CONFIG_DIR", claude_dir.as_path())][..]] {
            let (success, text) = self.run(
                &[
                    "init",
                    "--base-url",
                    "http://127.0.0.1:9",
                    "--api-key",
                    "TEST_ONLY_AITP_KEY",
                ],
                vars,
            );
            assert!(success, "init failed:\n{text}");
        }
        let found = std::fs::read_dir(self.aitp().join("environments"))
            .unwrap()
            .filter_map(|entry| entry.unwrap().file_name().into_string().ok())
            .filter(|name| name.starts_with("claude-"))
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1, "{found:?}");
        found[0].clone()
    }

    /// The registry the commands write when a root switches to the single
    /// service.
    fn registry(&self, ids: &[&str]) {
        let environments = ids
            .iter()
            .map(|id| {
                (
                    id.to_string(),
                    serde_json::json!({"enabled": true, "restart": 0}),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let registry = serde_json::json!({
            "schema": 1,
            "instance": "test-instance",
            "revision": 1,
            "environments": environments,
        });
        let path = self.aitp().join("services.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&registry).unwrap()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// Starts the detached service and waits until every environment runs.
    fn service(&self, ids: &[&str]) -> Child {
        let log = self.root.join("service.out");
        let file = std::fs::File::create(&log).unwrap();
        let mut command = self.command(&["__service", "--detached"]);
        command
            .env_remove("AITP_SKIP_START")
            .stdout(file.try_clone().unwrap())
            .stderr(file);
        let mut child = retry_busy(|| command.spawn());
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let receipt = std::fs::read(self.aitp().join("services.state.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
            if receipt.as_ref().is_some_and(|receipt| {
                ids.iter()
                    .all(|id| receipt["environments"][id]["state"] == "running")
            }) && self.aitp().join("service.pid").exists()
            {
                return child;
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!(
                    "the service exited with {status}:\n{}",
                    std::fs::read_to_string(&log).unwrap_or_default()
                );
            }
            assert!(
                Instant::now() < deadline,
                "{receipt:#?}\n{}",
                std::fs::read_to_string(&log).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn bin_entries(&self) -> Vec<String> {
        std::fs::read_dir(&self.bin)
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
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

/// Waits (bounded) for `child` to exit.
fn exited(child: &mut Child) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// A root on the single service: the running detached service is stopped
/// by its recorded identity, the registry, receipt, state file, service
/// log, lock files and environments go, the root and the program too.
#[test]
fn uninstall_removes_the_single_service_and_its_whole_root() {
    let sandbox = Sandbox::new();
    let claude = sandbox.init_two();
    sandbox.registry(&["default", &claude]);
    let mut service = sandbox.service(&["default", &claude]);
    // A leftover migration intent (an interrupted `migrate`).
    std::fs::write(sandbox.aitp().join("migrate-intent.json"), b"{}").unwrap();

    let (success, plan) = sandbox.run(&["uninstall", "--dry-run"], &[]);
    assert!(success, "{plan}");
    for expected in [
        "stop and remove the AITP background service of",
        "services.json (under the service-control lock)",
        "service-control.lock (after releasing its lock)",
        "migrate-intent.json",
    ] {
        assert!(plan.contains(expected), "{expected}:\n{plan}");
    }
    assert!(service.try_wait().unwrap().is_none(), "dry run stopped it");

    let claude_dir = sandbox.home.join(".claude");
    for name in ["aitp-ca.crt", "aitp-ca.key"] {
        assert!(claude_dir.join(name).is_file(), "{name} not in ~/.claude");
    }
    let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
    assert!(success, "{text}");
    assert!(exited(&mut service), "the service still runs:\n{text}");
    assert!(!sandbox.aitp().exists(), "{text}");
    // The default environment's CA lives in ~/.claude, not in the root:
    // removed there, the directory and its settings stay.
    for name in ["aitp-ca.crt", "aitp-ca.key"] {
        assert!(!claude_dir.join(name).exists(), "{name} left:\n{text}");
    }
    assert!(claude_dir.join("settings.json").is_file(), "{text}");
    assert!(
        sandbox.bin_entries().is_empty(),
        "{:?}",
        sandbox.bin_entries()
    );
}

/// A root that never switched (no registry, one service per environment,
/// none running): removed entirely as well, with the program.
#[test]
fn uninstall_removes_a_root_that_never_switched() {
    let sandbox = Sandbox::new();
    sandbox.init_two();
    assert!(!sandbox.aitp().join("services.json").exists());
    let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
    assert!(success, "{text}");
    assert!(!sandbox.aitp().exists(), "{text}");
    assert!(
        sandbox.bin_entries().is_empty(),
        "{:?}",
        sandbox.bin_entries()
    );
}

/// A file of the user's own in the root: the uninstall fails naming it,
/// and the program stays (a rerun after moving the file finishes).
#[test]
fn a_root_with_a_file_of_the_user_fails_and_keeps_the_program() {
    let sandbox = Sandbox::new();
    sandbox.init_two();
    let notes = sandbox.aitp().join("notes.txt");
    std::fs::write(&notes, b"mine").unwrap();
    let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
    assert!(!success, "{text}");
    assert!(text.contains("is not empty, still there:"), "{text}");
    assert!(text.contains(&notes.display().to_string()), "{text}");
    assert!(sandbox.program.exists(), "{text}");
    assert_eq!(std::fs::read(&notes).unwrap(), b"mine");

    std::fs::remove_file(&notes).unwrap();
    let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
    assert!(success, "{text}");
    assert!(!sandbox.aitp().exists(), "{text}");
    assert!(
        sandbox.bin_entries().is_empty(),
        "{:?}",
        sandbox.bin_entries()
    );
}

/// While an `init` holds the initialization lock the uninstall waits (at
/// most 10 s), then stops before any change.
#[test]
fn uninstall_waits_for_a_running_initialization_then_stops() {
    let sandbox = Sandbox::new();
    sandbox.init_two();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(sandbox.aitp().join("initialization.lock"))
        .unwrap();
    lock.lock().unwrap();
    let config = std::fs::read(sandbox.aitp().join("config.json")).unwrap();
    let started = Instant::now();
    let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
    assert!(!success, "{text}");
    assert!(started.elapsed() >= Duration::from_secs(9), "{text}");
    assert!(text.contains("let it finish"), "{text}");
    assert!(text.contains("Nothing was removed"), "{text}");
    assert_eq!(
        std::fs::read(sandbox.aitp().join("config.json")).unwrap(),
        config
    );
    assert!(sandbox.program.exists());
}

/// An `aitp agy login`/`logout` in progress (its command lock held): the
/// uninstall stops at once before any change. Its lock is planned (and
/// removed last) whether or not the file existed.
#[test]
fn uninstall_stops_at_once_while_an_agy_command_runs() {
    let sandbox = Sandbox::new();
    sandbox.init_two();
    let lock_path = sandbox.aitp().join("agy-command.lock");
    let (success, plan) = sandbox.run(&["uninstall", "--dry-run"], &[]);
    assert!(success, "{plan}");
    assert!(
        plan.contains("agy-command.lock (after releasing its lock)"),
        "{plan}"
    );
    assert!(!lock_path.exists(), "{plan}");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    lock.lock().unwrap();
    let config = std::fs::read(sandbox.aitp().join("config.json")).unwrap();
    let started = Instant::now();
    let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
    assert!(!success, "{text}");
    assert!(started.elapsed() < Duration::from_secs(9), "{text}");
    assert!(text.contains("agy login"), "{text}");
    assert!(text.contains("Nothing was removed"), "{text}");
    assert_eq!(
        std::fs::read(sandbox.aitp().join("config.json")).unwrap(),
        config
    );
    assert!(sandbox.program.exists());
    drop(lock);
    let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
    assert!(success, "{text}");
    assert!(!sandbox.aitp().exists(), "{text}");
}

/// A registry of a future schema, or damaged: removed without being read,
/// with the whole root.
#[test]
fn uninstall_removes_a_future_or_damaged_registry_unread() {
    for registry in [&br#"{"schema":99}"#[..], b"{\"schema\": 1, broken"] {
        let sandbox = Sandbox::new();
        sandbox.init_two();
        std::fs::write(sandbox.aitp().join("services.json"), registry).unwrap();
        let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
        assert!(success, "{text}");
        assert!(!sandbox.aitp().exists(), "{text}");
        assert!(
            sandbox.bin_entries().is_empty(),
            "{:?}",
            sandbox.bin_entries()
        );
    }
}

/// A root reached through a symbolic link is refused before any change.
#[test]
fn uninstall_refuses_a_linked_root() {
    let sandbox = Sandbox::new();
    sandbox.init_two();
    let real = sandbox.root.join("real-home");
    std::fs::rename(sandbox.aitp(), &real).unwrap();
    std::os::unix::fs::symlink(&real, sandbox.aitp()).unwrap();
    let config = std::fs::read(real.join("config.json")).unwrap();
    let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
    assert!(!success, "{text}");
    assert!(text.contains("symbolic link"), "{text}");
    assert_eq!(std::fs::read(real.join("config.json")).unwrap(), config);
    assert!(sandbox.program.exists());
}

/// The start time of `pid` in clock ticks (`/proc/<pid>/stat` field 22).
fn start_ticks(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let close = stat.rfind(')').unwrap();
    stat[close + 1..]
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse()
        .unwrap()
}

/// A root that never switched, with a 0.2.x worker running for each
/// environment and a damaged intent file of an interrupted migration: the
/// workers are stopped through the migration's judgment (recorded pid and
/// start time, the worker argument), their state files, the intent (never
/// read) and the root go, with the program.
#[test]
fn uninstall_stops_old_workers_despite_a_damaged_intent() {
    let sandbox = Sandbox::new();
    let claude = sandbox.init_two();
    let mut workers = Vec::new();
    for dir in [
        sandbox.aitp(),
        sandbox.aitp().join("environments").join(&claude),
    ] {
        let child = Command::new("/bin/sh")
            .args([
                "-c",
                "while :; do sleep 1; done",
                "sh",
                "__run-background-proxy",
            ])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let state = serde_json::json!({
            "schema_version": 1,
            "pid": child.id(),
            "start_time_ticks": start_ticks(child.id()),
            "instance": dir.display().to_string(),
        });
        std::fs::write(dir.join("aitp.pid"), state.to_string()).unwrap();
        workers.push(child);
    }
    std::fs::write(sandbox.aitp().join("migrate-intent.json"), b"{").unwrap();

    let (success, plan) = sandbox.run(&["uninstall", "--dry-run"], &[]);
    assert!(success, "{plan}");
    assert!(
        plan.contains("stop and delete the old background service of"),
        "{plan}"
    );
    assert!(
        plan.contains("an earlier migration's record, not read"),
        "{plan}"
    );
    let (success, text) = sandbox.run(&["uninstall", "--yes"], &[]);
    for worker in &mut workers {
        let stopped = exited(worker);
        if !stopped {
            let _ = worker.kill();
        }
        assert!(stopped, "a worker still runs:\n{text}");
    }
    assert!(success, "{text}");
    assert!(!sandbox.aitp().exists(), "{text}");
    assert!(
        sandbox.bin_entries().is_empty(),
        "{:?}",
        sandbox.bin_entries()
    );
}

/// `uninstall --dry-run`: whether its plan removes (true) or keeps (false)
/// `CLAUDE_CODE_GZIP_REQUEST_BODIES` in the Claude directory `claude`. An
/// uninstall that stops before planning anything removes nothing.
fn compression_removed(sandbox: &Sandbox, vars: &[(&str, &Path)], claude: &Path) -> bool {
    let (success, plan) = sandbox.run(&["uninstall", "--dry-run"], vars);
    if !success {
        assert!(
            plan.contains("uninstall stopped before changing anything"),
            "{plan}"
        );
        return false;
    }
    let settings = claude.join("settings.json");
    let listed = |action: &str| {
        let prefix = format!("{action} {}:", settings.display());
        plan.lines().any(|line| {
            line.trim_start().starts_with(&prefix)
                && line.contains("env.CLAUDE_CODE_GZIP_REQUEST_BODIES")
        })
    };
    let (removed, kept) = (listed("- edit"), listed("= keep"));
    assert!(removed != kept, "{plan}");
    removed
}

fn user_settings(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("settings.json"),
        br#"{"env":{"CLAUDE_CODE_GZIP_REQUEST_BODIES":"1"}}"#,
    )
    .unwrap();
}

/// The request compression init wrote goes with the program's proxy
/// settings; the same value a user set where no proxy of this program is
/// configured stays, whatever AITP root is there: empty, with a broken
/// configuration, Codex only, or another Claude directory than the one
/// init configured.
#[test]
fn uninstall_removes_only_the_request_compression_init_wrote() {
    let init = [
        "init",
        "--base-url",
        "http://127.0.0.1:9",
        "--api-key",
        "TEST_ONLY_AITP_KEY",
    ];
    // Written by init: removed.
    let sandbox = Sandbox::new();
    let (success, text) = sandbox.run(&init, &[]);
    assert!(success, "{text}");
    let claude = sandbox.home.join(".claude");
    assert!(compression_removed(&sandbox, &[], &claude));

    // Another Claude directory (CLAUDE_CONFIG_DIR) than the one init
    // configured: kept.
    let other = sandbox.root.join("other-claude");
    user_settings(&other);
    assert!(!compression_removed(
        &sandbox,
        &[("CLAUDE_CONFIG_DIR", other.as_path())],
        &other
    ));

    // An empty root, and a root with a broken configuration: kept.
    for config in [None, Some(b"{broken".as_slice())] {
        let sandbox = Sandbox::new();
        std::fs::create_dir_all(sandbox.aitp()).unwrap();
        if let Some(bytes) = config {
            std::fs::write(sandbox.aitp().join("config.json"), bytes).unwrap();
        }
        let claude = sandbox.home.join(".claude");
        user_settings(&claude);
        assert!(!compression_removed(&sandbox, &[], &claude), "{config:?}");
    }

    // Codex only: kept.
    let sandbox = Sandbox::new();
    let (success, text) = sandbox.run(
        &[
            "init-codex",
            "--base-url",
            "http://127.0.0.1:9",
            "--api-key",
            "TEST_ONLY_AITP_KEY",
        ],
        &[],
    );
    assert!(success, "{text}");
    let claude = sandbox.home.join(".claude");
    user_settings(&claude);
    assert!(!compression_removed(&sandbox, &[], &claude));
}
