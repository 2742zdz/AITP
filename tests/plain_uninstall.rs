//! The kernel without features (`examples/plain_kernel.rs`,
//! `Features::none()`: one service per environment) uninstalls exactly as
//! before the single service existed: on a fixture that also holds every
//! file of the single service, `uninstall --dry-run` and `uninstall --yes`
//! print, exit and leave the same as the recorded transcript
//! (`tests/fixtures/plain_uninstall.txt`, made by the version before the
//! single-service uninstall; `AITP_TEST_WRITE_TRANSCRIPT=1` rewrites it).
//!
//! Linux only: a failing `systemctl` first on `PATH` keeps the host's
//! service manager out.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const TRANSCRIPT: &str = "tests/fixtures/plain_uninstall.txt";

fn program() -> PathBuf {
    let path = Path::new(env!("CARGO_BIN_EXE_aitp"))
        .parent()
        .unwrap()
        .join("examples")
        .join("plain_kernel");
    assert!(
        path.exists(),
        "{} is missing: run the whole `cargo test` (it builds the examples)",
        path.display()
    );
    path
}

fn foreign_variable(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    (upper.starts_with("AITP_") || upper.starts_with("VSCODE_"))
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
}

impl Sandbox {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temporary.path()).unwrap();
        let home = root.join("home");
        let bin = root.join("bin");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::copy(program(), bin.join("aitp")).unwrap();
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
        }
    }

    /// Exit status, standard output and standard error.
    fn run(&self, args: &[&str], vars: &[(&str, &Path)]) -> (i32, String, String) {
        let mut command = Command::new(self.bin.join("aitp"));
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
            .env("AITP_INSTALL_DIR", &self.bin)
            .env("PATH", std::env::join_paths(paths).unwrap())
            .stdin(Stdio::null());
        for (name, value) in vars {
            command.env(name, value);
        }
        let output = loop {
            match command.output() {
                Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                result => break result.unwrap(),
            }
        };
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// Every path under the sandbox (but the program's own stand-ins), with
    /// its kind.
    fn tree(&self) -> Vec<String> {
        let mut rows = Vec::new();
        let mut pending = vec![self.root.clone()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                let relative = path.strip_prefix(&self.root).unwrap().display().to_string();
                if relative == "shim" {
                    continue;
                }
                if kind.is_dir() {
                    pending.push(path);
                    rows.push(format!("{relative}/"));
                } else {
                    rows.push(relative);
                }
            }
        }
        rows.sort();
        rows
    }
}

/// Replaces each run of characters accepted by `keep` that follows
/// `marker` with `with`.
fn replace_after(text: &str, marker: &str, keep: fn(char) -> bool, with: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(marker) {
        out.push_str(&rest[..at + marker.len()]);
        rest = &rest[at + marker.len()..];
        let end = rest.find(|ch: char| !keep(ch)).unwrap_or(rest.len());
        if end > 0 {
            out.push_str(with);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// Takes out what differs between runs: the sandbox path, the isolated
/// environment's id (a hash of that path), ports and backup times.
fn normalize(text: &str, sandbox: &Sandbox, environment: &str) -> String {
    let text = text
        .replace(&sandbox.root.display().to_string(), "<SANDBOX>")
        .replace(environment, "claude-<ID>");
    let text = replace_after(&text, "127.0.0.1:", |ch| ch.is_ascii_digit(), "<PORT>");
    replace_after(
        &text,
        ".bak-",
        |ch| ch.is_ascii_digit() || ch == '-' || ch == '.',
        "<TIME>",
    )
}

#[test]
fn the_plain_kernel_uninstalls_as_before() {
    let sandbox = Sandbox::new();
    let claude_dir = sandbox.root.join("claude-config");
    std::fs::create_dir_all(&claude_dir).unwrap();
    let init = [
        "init",
        "--base-url",
        "http://127.0.0.1:9",
        "--api-key",
        "TEST_ONLY_AITP_KEY",
    ];
    for vars in [&[][..], &[("CLAUDE_CONFIG_DIR", claude_dir.as_path())][..]] {
        let (code, out, err) = sandbox.run(&init, vars);
        assert_eq!(code, 0, "{out}{err}");
    }
    let aitp = sandbox.home.join(".aitp");
    let environment = std::fs::read_dir(aitp.join("environments"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .find(|name| name.starts_with("claude-"))
        .unwrap();
    // Every file of the single service: a distribution without it leaves
    // them as it always did.
    for (name, bytes) in [
        ("services.json", &br#"{"schema":1}"#[..]),
        ("services.state.json", b"{}"),
        ("service.pid", b"{}"),
        ("service.log", b"log"),
        ("supervisor.lock", b""),
        ("services.lock", b""),
        ("service-control.lock", b""),
        ("migrate-intent.json", b"{}"),
        (
            ".services.json.aitp-tmp-1-0123456789abcdef0123456789abcdef",
            b"{",
        ),
    ] {
        std::fs::write(aitp.join(name), bytes).unwrap();
    }

    let mut transcript = String::new();
    for args in [&["uninstall", "--dry-run"][..], &["uninstall", "--yes"]] {
        let (code, out, err) = sandbox.run(args, &[]);
        transcript.push_str(&format!(
            "$ aitp {}\nexit {code}\n--- stdout\n{out}--- stderr\n{err}--- end\n\n",
            args.join(" ")
        ));
    }
    transcript.push_str("--- tree\n");
    for row in sandbox.tree() {
        transcript.push_str(&row);
        transcript.push('\n');
    }
    let transcript = normalize(&transcript, &sandbox, &environment);
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(TRANSCRIPT);
    if std::env::var_os("AITP_TEST_WRITE_TRANSCRIPT").is_some() {
        std::fs::write(&path, &transcript).unwrap();
        return;
    }
    let recorded = std::fs::read_to_string(&path).unwrap();
    assert!(
        recorded == transcript,
        "the plain kernel's uninstall changed.\n--- recorded\n{recorded}\n--- now\n{transcript}"
    );
}

/// The plain kernel (`Cli::Single`) supports Antigravity Gateway mode
/// commands (`init-antigravity`, `agy status`, `agy logout`, `doctor antigravity`)
/// and refuses Broker-only `agy login`.
#[test]
fn the_plain_kernel_has_no_agy_command() {
    let sandbox = Sandbox::new();
    let (code, out, err) = sandbox.run(&["agy", "status"], &[]);
    assert_eq!(code, 0, "{out}{err}");
    let (code, out, err) = sandbox.run(&["agy", "login"], &[]);
    assert_ne!(code, 0, "{out}{err}");
    assert!(
        err.contains("init-antigravity"),
        "expected Broker login refusal pointing to init-antigravity: {out}{err}"
    );
    let (code, out, err) = sandbox.run(&["--help"], &[]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("init-antigravity"), "{out}");
    assert!(out.contains("doctor antigravity"), "{out}");
    assert!(!out.contains("agy login"), "{out}");
    // Started through a link named `agy`: enforces Gateway/Single behavior.
    let link = sandbox.bin.join("agy");
    std::os::unix::fs::symlink(program(), &link).unwrap();
    let output = Command::new(&link)
        .arg("login")
        .env_clear()
        .env("HOME", &sandbox.home)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("init-antigravity"), "{err}");
}
