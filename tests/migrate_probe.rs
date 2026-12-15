//! The migration's discovery / stop / port steps through the hidden
//! `__migrate-probe` command, in a throwaway home with a stand-in worker
//! (a shell whose command line carries the worker argument) and stand-in
//! listeners. The service manager is switched off and a failing
//! `systemctl` comes first on `PATH`: nothing reaches the host's
//! `systemd --user`. The real 0.2.1 shapes run in tests/legacy.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::loopback_listener;

const BINARY: &str = env!("CARGO_BIN_EXE_aitp");

struct Sandbox {
    _temporary: tempfile::TempDir,
    base: PathBuf,
    home: PathBuf,
    root: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temporary.path()).unwrap();
        let home = base.join("home");
        let root = home.join(".aitp");
        std::fs::create_dir_all(&root).unwrap();
        let shim = base.join("shim");
        std::fs::create_dir_all(&shim).unwrap();
        write_executable(&shim.join("systemctl"), "#!/bin/sh\nexit 1\n");
        Self {
            _temporary: temporary,
            base,
            home,
            root,
        }
    }

    fn probe(&self, args: &[&str]) -> (bool, serde_json::Value, String) {
        let output = Command::new(BINARY)
            .arg("__migrate-probe")
            .args(args)
            .arg("--no-service-manager")
            .env_clear()
            .env("HOME", &self.home)
            .env("AITP_HOME", &self.root)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.base.join("shim").display()),
            )
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let value =
            serde_json::from_str(&stdout).unwrap_or_else(|error| panic!("{error}: {stdout}"));
        (
            output.status.success(),
            value,
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    fn config(&self, dir: &Path, listen: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("config.json"),
            format!("{{\"version\":1,\"listen\":\"{listen}\"}}"),
        )
        .unwrap();
    }
}

fn write_executable(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A process whose command line holds the worker argument, as 0.2.x's
/// `<program> __run-background-proxy`.
fn stand_in_worker() -> Child {
    Command::new("/bin/sh")
        .args(["-c", "sleep 30; true", "__run-background-proxy"])
        .stdin(Stdio::null())
        .spawn()
        .unwrap()
}

fn start_ticks(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = &stat[stat.rfind(')').unwrap() + 1..];
    rest.split_whitespace().nth(19).unwrap().parse().unwrap()
}

fn record(dir: &Path, pid: u32) {
    std::fs::write(
        dir.join("aitp.pid"),
        serde_json::json!({
            "schema_version": 1,
            "pid": pid,
            "start_time_ticks": start_ticks(pid),
            "instance": dir.display().to_string(),
        })
        .to_string(),
    )
    .unwrap();
}

fn free_address() -> String {
    loopback_listener().local_addr().unwrap().to_string()
}

fn exited(child: &mut Child, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn discovery_stop_and_port_check_of_background_workers() {
    let sandbox = Sandbox::new();
    let claude_dir = sandbox
        .root
        .join("environments")
        .join(format!("claude-{}", "a".repeat(24)));
    sandbox.config(&sandbox.root, &free_address());
    sandbox.config(&claude_dir, &free_address());
    let mut default_worker = stand_in_worker();
    let mut claude_worker = stand_in_worker();
    record(&sandbox.root, default_worker.id());
    record(&claude_dir, claude_worker.id());

    let (ok, report, stderr) = sandbox.probe(&["discover"]);
    assert!(ok, "{stderr}\n{report:#}");
    let running = report["running"].as_array().unwrap();
    assert_eq!(running.len(), 2, "{report:#}");
    assert_eq!(report["blockers"].as_array().unwrap().len(), 0);

    // A damaged intent file refuses before anything is stopped.
    let intent = sandbox.root.join("migrate-intent.json");
    std::fs::write(&intent, "{").unwrap();
    let (ok, report, _) = sandbox.probe(&["stop"]);
    assert!(!ok);
    assert_eq!(report["changed"], false, "{report:#}");
    assert!(!exited(&mut default_worker, Duration::from_millis(300)));
    std::fs::remove_file(&intent).unwrap();

    let (ok, report, stderr) = sandbox.probe(&["stop"]);
    assert!(ok, "{stderr}\n{report:#}");
    assert!(exited(&mut default_worker, Duration::from_secs(5)));
    assert!(exited(&mut claude_worker, Duration::from_secs(5)));
    assert!(!sandbox.root.join("aitp.pid").exists());
    assert!(!claude_dir.join("aitp.pid").exists());
    let recorded: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&intent).unwrap()).unwrap();
    assert_eq!(
        recorded["running"],
        serde_json::json!(["claude-aaaaaaaaaaaaaaaaaaaaaaaa", "default"])
    );
    // Again: nothing left, nothing lost from the intent.
    let (ok, report, stderr) = sandbox.probe(&["stop"]);
    assert!(ok, "{stderr}\n{report:#}");
    assert_eq!(report["intent"].as_array().unwrap().len(), 2);
}

#[test]
fn the_port_check_catches_a_listener_without_a_record() {
    let sandbox = Sandbox::new();
    // An old proxy whose state file is gone still holds the listen address.
    let held = loopback_listener();
    let address = held.local_addr().unwrap().to_string();
    sandbox.config(&sandbox.root, &address);
    let (ok, report, stderr) = sandbox.probe(&["stop"]);
    assert!(!ok, "{report:#}");
    let port = &report["ports"][0];
    assert_eq!(port["address"], address.as_str());
    assert_eq!(port["outcome"]["state"], "held");
    let holders = port["outcome"]["holders"].as_array().unwrap();
    assert!(
        holders
            .iter()
            .any(|holder| holder["pid"] == std::process::id()),
        "{report:#}"
    );
    assert!(stderr.contains(&address), "{stderr}");
    assert!(
        stderr.contains(&format!("pid {}", std::process::id())),
        "{stderr}"
    );
    drop(held);
    let (ok, report, stderr) = sandbox.probe(&["ports"]);
    assert!(ok, "{stderr}\n{report:#}");
}

#[test]
fn a_record_of_unknown_shape_refuses_without_changes() {
    let sandbox = Sandbox::new();
    sandbox.config(&sandbox.root, &free_address());
    std::fs::write(sandbox.root.join("aitp.pid"), "1234").unwrap();
    let (ok, report, stderr) = sandbox.probe(&["stop"]);
    assert!(!ok);
    assert_eq!(report["changed"], false);
    assert!(stderr.contains("cannot tell whether it runs"), "{stderr}");
    assert!(sandbox.root.join("aitp.pid").exists());
    assert!(!sandbox.root.join("migrate-intent.json").exists());
}
