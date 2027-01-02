//! The real `aitp` program in a throwaway home: it reports, writes and
//! names only AITP, and it updates from its own release channel without a
//! Gateway or an initialized configuration. No network access: the update
//! goes through a local proxy that refuses the tunnel.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;
use common::loopback_listener;

const BINARY: &str = env!("CARGO_BIN_EXE_aitp");
const MANIFEST_URL: &str =
    "https://github.com/2742zdz/AITP/releases/latest/download/aitp-manifest.json";

/// The variable through which a distribution built on this kernel names
/// itself (comma-separated, any case) for the checks below, which then
/// also refuse it. It starts with `AITP_`, so the program never sees it.
const FOREIGN_NAMES_VARIABLE: &str = "AITP_TEST_FOREIGN_NAMES";

/// The names of other distributions built on this kernel, lower case, that
/// nothing `aitp` prints, writes or carries may contain: always the neutral
/// test brand, plus each name in `AITP_TEST_FOREIGN_NAMES`. A set variable
/// that names nothing, or a name shorter than three letters or digits, is a
/// misconfiguration and fails the test instead of weakening the check.
fn foreign_names() -> Vec<String> {
    let value = std::env::var_os(FOREIGN_NAMES_VARIABLE).map(|value| {
        value
            .into_string()
            .unwrap_or_else(|value| panic!("{FOREIGN_NAMES_VARIABLE} is not UTF-8: {value:?}"))
    });
    parse_foreign_names(value.as_deref())
}

/// The kernel's neutral test brand (src/brand_test.rs).
const TEST_BRAND: &str = "ktest";

fn parse_foreign_names(value: Option<&str>) -> Vec<String> {
    let mut names = vec![TEST_BRAND.to_string()];
    for name in value.into_iter().flat_map(|value| value.split(',')) {
        let name = name.trim();
        assert!(
            name.len() >= 3 && name.bytes().all(|byte| byte.is_ascii_alphanumeric()),
            "{FOREIGN_NAMES_VARIABLE}={value:?}: {name:?} is not a name of at least three \
             letters or digits"
        );
        let name = name.to_ascii_lowercase();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// The neutral test brand is always refused; a set variable adds names and
/// never empties or weakens the list.
#[test]
fn foreign_names_always_include_the_test_brand() {
    assert_eq!(parse_foreign_names(None), [TEST_BRAND]);
    assert_eq!(
        parse_foreign_names(Some(" Other ,KTEST,other2")),
        ["ktest", "other", "other2"]
    );
    for value in [
        "",
        " ",
        "other,",
        ",other",
        "other,,more",
        "ab",
        "o-ther",
        "ot her",
    ] {
        assert!(
            std::panic::catch_unwind(|| parse_foreign_names(Some(value))).is_err(),
            "{value:?}"
        );
    }
    // Whatever the environment says, the list is never empty and holds no
    // empty name (which every text would contain).
    let names = foreign_names();
    assert!(names.contains(&TEST_BRAND.to_string()));
    assert!(names.iter().all(|name| name.len() >= 3));
}

/// The first foreign name `text` contains, in any case.
fn foreign_name_in(text: &str) -> Option<String> {
    let text = text.to_ascii_lowercase();
    foreign_names()
        .into_iter()
        .find(|name| text.contains(name.as_str()))
}

/// Environment variables of any distribution or client location that a
/// developer or CI shell may carry; none reaches the program.
fn foreign_variable(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("AITP_")
        // VSCode locations (portable, remote agent folder, ...).
        || upper.starts_with("VSCODE_")
        || foreign_names()
            .iter()
            .any(|other| upper.starts_with(&format!("{}_", other.to_ascii_uppercase())))
        || [
            "CLAUDE_CONFIG_DIR",
            // Claude settings a shell may export; status warns about them.
            "ANTHROPIC_BASE_URL",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_CODE_ATTRIBUTION_HEADER",
            "CODEX_HOME",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "NODE_EXTRA_CA_CERTS",
        ]
        .contains(&upper.as_str())
}

struct Sandbox {
    _temporary: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    /// The program, copied here so nothing it writes or prints carries the
    /// build directory's path.
    program: PathBuf,
    /// Everything the program printed, for the name check.
    printed: Mutex<Vec<String>>,
}

impl Sandbox {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = canonical(temporary.path());
        let home = root.join("home");
        let bin = root.join("bin");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let program = bin.join(Path::new(BINARY).file_name().unwrap());
        std::fs::copy(BINARY, &program).unwrap();
        // A `systemctl` that always fails comes first on `PATH`: no command
        // reaches the host's real `systemd --user` (see `managed`). The
        // program runs `launchctl` by absolute path; only a debug build
        // takes the failing stand-in's absolute path from
        // AITP_TEST_LAUNCHCTL (see `command_with`). So debug test runs (CI's
        // `cargo test`) never reach the user's launchd domain; a release-mode
        // test run on macOS is not isolated from it.
        #[cfg(unix)]
        // (`launchctl` exits 113, launchd's "no such service".)
        for (tool, code) in [("systemctl", 1), ("launchctl", 113)] {
            use std::os::unix::fs::PermissionsExt;
            let shim = root.join("shim").join(tool);
            std::fs::create_dir_all(shim.parent().unwrap()).unwrap();
            std::fs::write(&shim, format!("#!/bin/sh\nexit {code}\n")).unwrap();
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self {
            _temporary: temporary,
            root,
            home,
            program,
            printed: Mutex::new(Vec::new()),
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        self.command_with(&self.program, args)
    }

    /// `command`, running another copy of the program.
    fn command_with(&self, program: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(foreign_variable) {
                command.env_remove(&name);
            }
        }
        command
            .args(args)
            .current_dir(&self.root)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("APPDATA", self.home.join("AppData/Roaming"))
            .env("LOCALAPPDATA", self.home.join("AppData/Local"))
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("AITP_SKIP_START", "1")
            // A debug build then never asks the host's `systemd --user`
            // about old services (uninstall, through `service_migration`).
            .env("AITP_TEST_NO_SERVICE_MANAGER", "1")
            // These tests cover the one-service-per-environment behavior
            // (the old layout, kept for roots that have not switched to the
            // single service): a first init does not create the registry.
            // The single service has its own tests (aitp_service_commands).
            .env("AITP_TEST_OLD_LAYOUT", "1")
            .stdin(Stdio::null());
        #[cfg(unix)]
        {
            let path = std::env::var_os("PATH").unwrap_or_default();
            let paths = std::iter::once(self.root.join("shim")).chain(std::env::split_paths(&path));
            command.env("PATH", std::env::join_paths(paths).unwrap());
        }
        #[cfg(target_os = "macos")]
        command.env(
            "AITP_TEST_LAUNCHCTL",
            self.root.join("shim").join("launchctl"),
        );
        command
    }

    /// Runs to completion (bounded); output goes to a file so a chatty
    /// child cannot block on a full pipe.
    fn output(&self, command: &mut Command) -> (bool, String) {
        let log = self.root.join(format!("run-{}.log", std::process::id()));
        let file = std::fs::File::create(&log).unwrap();
        command.stdout(file.try_clone().unwrap()).stderr(file);
        let status = wait_bounded(command);
        let text = String::from_utf8_lossy(&std::fs::read(&log).unwrap()).into_owned();
        std::fs::remove_file(&log).unwrap();
        self.printed.lock().unwrap().push(text.clone());
        (status.success(), text)
    }

    /// Like `output`, with standard output and standard error apart.
    fn output_split(&self, command: &mut Command) -> (bool, String, String) {
        let read = |path: &Path| {
            let text = String::from_utf8_lossy(&std::fs::read(path).unwrap()).into_owned();
            std::fs::remove_file(path).unwrap();
            text
        };
        let out = self.root.join(format!("run-{}.out", std::process::id()));
        let err = self.root.join(format!("run-{}.err", std::process::id()));
        command
            .stdout(std::fs::File::create(&out).unwrap())
            .stderr(std::fs::File::create(&err).unwrap());
        let status = wait_bounded(command);
        let (stdout, stderr) = (read(&out), read(&err));
        self.printed
            .lock()
            .unwrap()
            .push(format!("{stdout}{stderr}"));
        (status.success(), stdout, stderr)
    }

    fn run(&self, args: &[&str]) -> String {
        let (success, text) = self.output(&mut self.command(args));
        assert!(success, "aitp {args:?} failed:\n{text}");
        text
    }

    /// Neither the files the program wrote anywhere in the sandbox (names
    /// and contents; links are reported, not followed) nor any output names
    /// another distribution (`foreign_names`). The copied program itself is
    /// checked separately (`the_program_carries_no_other_distribution_name`).
    fn assert_only_aitp_names(&self) {
        for text in self.printed.lock().unwrap().iter() {
            assert_eq!(foreign_name_in(&self.outside_root(text)), None, "{text}");
        }
        let mut pending = vec![self.root.clone()];
        let mut files = 0;
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                assert_eq!(
                    foreign_name_in(&path.strip_prefix(&self.root).unwrap().to_string_lossy()),
                    None,
                    "{}",
                    path.display()
                );
                let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
                if path == self.program {
                    continue;
                }
                if kind.is_symlink() {
                    let target = std::fs::read_link(&path).unwrap();
                    assert_eq!(
                        foreign_name_in(&self.outside_root(&target.to_string_lossy())),
                        None,
                        "{} -> {}",
                        path.display(),
                        target.display()
                    );
                } else if kind.is_dir() {
                    pending.push(path);
                } else if kind.is_file() {
                    // The receipt lock is empty and held by a running proxy
                    // (Windows byte-range locks refuse reads): nothing to
                    // check in it.
                    if path.file_name().is_some_and(|name| {
                        name == "providers.applied.lock"
                            || name == "codex-providers.applied.lock"
                            || name == "agy-providers.applied.lock"
                            || name == "grok-providers.applied.lock"
                    }) {
                        continue;
                    }
                    files += 1;
                    let bytes = std::fs::read(&path).unwrap();
                    assert_eq!(
                        foreign_name_in(&self.outside_root(&String::from_utf8_lossy(&bytes))),
                        None,
                        "{} names another distribution",
                        path.display()
                    );
                }
            }
        }
        assert!(files > 0, "the program wrote nothing to check");
    }

    /// `text` with the sandbox root removed where a path starts with it
    /// (plain, either separator, JSON-escaped): the root is a system
    /// temporary directory whose path may itself contain a checked name (a
    /// user or `TMPDIR` called ktest). Only a root that starts a path value
    /// and ends at a path boundary is removed, so everything the program
    /// added below it, even a repeated copy of the root's text, is checked.
    fn outside_root(&self, text: &str) -> String {
        let root = self.root.to_string_lossy();
        let forms = [
            root.replace('\\', "\\\\"),
            root.replace('\\', "/"),
            root.replace('/', "\\"),
            root.to_string(),
        ];
        strip_path_prefixes(text, &forms)
    }
}

/// `text` without each occurrence of one of `prefixes` that is not preceded
/// by a path character and is followed by a separator or a non-path
/// character (or the end).
fn strip_path_prefixes(text: &str, prefixes: &[String]) -> String {
    let path_char = |ch: char| ch.is_alphanumeric() || "/\\._-~:$".contains(ch);
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    // The character before `rest` in `text`.
    let mut previous: Option<char> = None;
    'outer: while !rest.is_empty() {
        for prefix in prefixes.iter().filter(|prefix| !prefix.is_empty()) {
            if let Some(after) = rest.strip_prefix(prefix.as_str()) {
                let before_ok = !previous.is_some_and(path_char);
                let after_ok = after
                    .chars()
                    .next()
                    .is_none_or(|ch| ch == '/' || ch == '\\' || !path_char(ch));
                if before_ok && after_ok {
                    previous = prefix.chars().next_back();
                    rest = after;
                    continue 'outer;
                }
            }
        }
        let ch = rest.chars().next().unwrap();
        result.push(ch);
        previous = Some(ch);
        rest = &rest[ch.len_utf8()..];
    }
    result
}

/// Only a root that starts a path is removed; a copy of its text below it,
/// or a sibling that merely starts with it, stays to be checked.
#[test]
fn only_a_leading_sandbox_root_is_set_aside() {
    let roots = ["/tmp/ktest-tmp/.tmpAbc".to_string()];
    let strip = |text: &str| strip_path_prefixes(text, &roots);
    assert_eq!(strip("/tmp/ktest-tmp/.tmpAbc/home/x"), "/home/x");
    assert_eq!(
        strip("Backup: /tmp/ktest-tmp/.tmpAbc/bin/a"),
        "Backup: /bin/a"
    );
    assert_eq!(strip("\"/tmp/ktest-tmp/.tmpAbc\""), "\"\"");
    assert_eq!(
        strip("/tmp/ktest-tmp/.tmpAbc/tmp/ktest-tmp/.tmpAbc/file"),
        "/tmp/ktest-tmp/.tmpAbc/file"
    );
    assert_eq!(
        strip("/tmp/ktest-tmp/.tmpAbcktest/file"),
        "/tmp/ktest-tmp/.tmpAbcktest/file"
    );
    assert_eq!(
        strip("x/tmp/ktest-tmp/.tmpAbc/file"),
        "x/tmp/ktest-tmp/.tmpAbc/file"
    );
    // The Windows spellings `outside_root` lists.
    let root = r"C:\Users\ktest\AppData\Local\Temp\.tmpAbc";
    let roots = [
        root.replace('\\', "\\\\"),
        root.replace('\\', "/"),
        root.to_string(),
    ];
    let strip = |text: &str| strip_path_prefixes(text, &roots);
    assert_eq!(
        strip(r"Backup: C:\Users\ktest\AppData\Local\Temp\.tmpAbc\bin\ktest.exe"),
        r"Backup: \bin\ktest.exe"
    );
    assert_eq!(
        strip(r#"{"home":"C:\\Users\\ktest\\AppData\\Local\\Temp\\.tmpAbc\\home"}"#),
        r#"{"home":"\\home"}"#
    );
    assert_eq!(
        strip("C:/Users/ktest/AppData/Local/Temp/.tmpAbc/home"),
        "/home"
    );
}

fn canonical(path: &Path) -> PathBuf {
    let path = std::fs::canonicalize(path).unwrap();
    #[cfg(windows)]
    {
        // The plain spelling, as the program records paths.
        let text = path.to_string_lossy();
        if let Some(plain) = text.strip_prefix(r"\\?\") {
            return PathBuf::from(plain);
        }
    }
    path
}

/// Spawns `command` and waits for it (at most 120 s).
fn wait_bounded(command: &mut Command) -> std::process::ExitStatus {
    // A test running in parallel may fork while another sandbox's copy
    // of the program is still open for writing ("text file busy").
    let mut attempts = 0;
    let mut child = loop {
        match command.spawn() {
            Ok(child) => break child,
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 =>
            {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("{command:?}: {error}"),
        }
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{command:?} did not finish within 120 s");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn read_json(path: &Path) -> serde_json::Value {
    let raw = std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_slice(&raw).unwrap()
}

/// The DER bytes of the first certificate in a PEM file.
fn certificate_der(path: &Path) -> Vec<u8> {
    use base64::Engine;
    let pem = std::fs::read_to_string(path).unwrap();
    let body: String = pem
        .lines()
        .skip_while(|line| !line.starts_with("-----BEGIN CERTIFICATE-----"))
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap()
}

/// The string value of the first X.501 attribute with object identifier
/// `oid` (DER: `06 03 <oid>` then a string of one length byte).
fn attribute(der: &[u8], oid: &[u8; 3]) -> Option<String> {
    let mut pattern = vec![0x06, 0x03];
    pattern.extend_from_slice(oid);
    let at = der
        .windows(pattern.len())
        .position(|window| window == pattern)?
        + pattern.len();
    let (tag, length) = (*der.get(at)?, usize::from(*der.get(at + 1)?));
    if !matches!(tag, 0x0c | 0x13) || length >= 0x80 {
        return None;
    }
    String::from_utf8(der.get(at + 2..at + 2 + length)?.to_vec()).ok()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A local "proxy" that records each request head and refuses it, so the
/// program's update request is observed and never leaves the machine.
fn refusing_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = loopback_listener();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).is_ok() {
                head.push(byte[0]);
            }
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        }
    });
    (port, seen)
}

#[test]
fn version_names_aitp_and_this_package() {
    let sandbox = Sandbox::new();
    assert_eq!(
        sandbox.run(&["--version"]),
        format!("aitp {}\n", env!("CARGO_PKG_VERSION"))
    );
    let help = sandbox.run(&["--help"]);
    assert!(help.contains("aitp init"), "{help}");
}

/// init and init-codex write the AITP configuration, CA and client
/// settings for a relay Gateway the user names; status reports AITP; and
/// nothing anywhere names the other distribution.
#[test]
fn initialization_writes_only_aitp_names() {
    let sandbox = Sandbox::new();
    let gateway = "http://127.0.0.1:9";
    sandbox.run(&[
        "init",
        "--base-url",
        gateway,
        "--api-key",
        "TEST_ONLY_AITP_CLAUDE_KEY",
    ]);
    let config = read_json(&sandbox.home.join(".aitp/config.json"));
    assert_eq!(config["base_url"], gateway, "{config}");
    // The default environment keeps its CA with the Claude settings.
    let ca = PathBuf::from(config["ca_cert_path"].as_str().unwrap());
    assert_eq!(ca, sandbox.home.join(".claude/aitp-ca.crt"));
    let der = certificate_der(&ca);
    // Subject (and issuer: self-signed) common name and organization.
    let common_name = attribute(&der, &[0x55, 0x04, 0x03]).unwrap();
    assert!(
        common_name.starts_with("AITP local installation CA "),
        "{common_name}"
    );
    assert_eq!(
        attribute(&der, &[0x55, 0x04, 0x0a]).as_deref(),
        Some("AITP")
    );
    let settings = read_json(&sandbox.home.join(".claude/settings.json"));
    let env = &settings["env"];
    assert_eq!(
        env["NODE_EXTRA_CA_CERTS"].as_str().map(PathBuf::from),
        Some(ca.clone()),
        "{settings}"
    );
    let listen = config["listen"].as_str().unwrap();
    assert_eq!(env["https_proxy"], format!("http://{listen}"), "{settings}");

    sandbox.run(&[
        "init-codex",
        "--base-url",
        gateway,
        "--api-key",
        "TEST_ONLY_AITP_CODEX_KEY",
    ]);
    let auth = read_json(&sandbox.home.join(".codex/auth.json"));
    let auth_text = auth.to_string();
    assert!(auth_text.contains("aitp-local-proxy-account"), "{auth}");
    let codex_config = std::fs::read_to_string(sandbox.home.join(".codex/config.toml")).unwrap();
    assert!(!codex_config.is_empty());

    // Not started (AITP_SKIP_START): status reads the configuration and
    // succeeds.
    let status = sandbox.run(&["status"]);
    let lines: Vec<&str> = status.lines().collect();
    assert!(lines.len() >= 3, "{status}");
    assert_eq!(
        lines[0],
        format!("aitp {}", env!("CARGO_PKG_VERSION")),
        "{status}"
    );
    // The same file, however the platform spells the path.
    let reported = lines[1].strip_prefix("config: ").expect(&status);
    assert_eq!(
        std::fs::canonicalize(reported).unwrap(),
        std::fs::canonicalize(sandbox.home.join(".aitp").join("config.json")).unwrap(),
        "{status}"
    );
    assert_eq!(lines[2], format!("base_url: {gateway}"), "{status}");
    sandbox.assert_only_aitp_names();
}

/// `init-codex --brief` (what the setup scripts run) prints none of the
/// informational lines, the new auth placeholder included; without it the
/// same first run reports the placeholder.
#[test]
fn brief_codex_initialization_hides_the_placeholder_note() {
    let gateway = "http://127.0.0.1:9";
    let codex = |brief: bool| {
        let sandbox = Sandbox::new();
        let mut args = vec![
            "init-codex",
            "--base-url",
            gateway,
            "--api-key",
            "TEST_ONLY_AITP",
        ];
        if brief {
            args.push("--brief");
        }
        let (success, stdout, stderr) = sandbox.output_split(&mut sandbox.command(&args));
        assert!(success, "{stdout}{stderr}");
        assert!(sandbox.home.join(".codex/auth.json").exists());
        stdout
    };
    let brief = codex(true);
    assert!(!brief.contains("auth placeholder"), "{brief}");
    assert!(!brief.contains("Updated:"), "{brief}");
    let full = codex(false);
    assert!(
        full.contains("Created local-proxy OAuth auth placeholder at "),
        "{full}"
    );
}

/// `update` needs no initialization: it asks the AITP release channel
/// (through the configured upstream proxy, which refuses here), and fails
/// without downloading or naming anything else.
#[test]
fn update_asks_the_release_channel_without_initialization() {
    let sandbox = Sandbox::new();
    let (port, seen) = refusing_proxy();
    let (success, text) = sandbox.output(
        sandbox
            .command(&["update"])
            .env("AITP_UPSTREAM_PROXY", format!("http://127.0.0.1:{port}")),
    );
    assert!(!success, "{text}");
    assert!(
        text.contains(&format!("Checking: {MANIFEST_URL}")),
        "{text}"
    );
    assert!(!text.contains("Downloading:"), "{text}");
    let heads = seen.lock().unwrap().clone();
    assert_eq!(heads.len(), 1, "{heads:?}");
    assert!(heads[0].starts_with("CONNECT github.com:443 "), "{heads:?}");
    // Nothing was staged next to the program.
    let staged: Vec<_> = std::fs::read_dir(sandbox.program.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with(".aitp-update-"))
        // The installation-directory lock files (Windows) stay.
        .filter(|name| {
            ![".aitp-update-lock", ".aitp-update-helper-lock"]
                .contains(&name.to_string_lossy().as_ref())
        })
        .collect();
    assert!(staged.is_empty(), "{staged:?}");
    assert_eq!(
        foreign_name_in(&sandbox.outside_root(&text)),
        None,
        "{text}"
    );
}

/// A configuration that exists but cannot be read stops `update` before
/// any request.
#[test]
fn update_refuses_an_unreadable_configuration() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.home.join(".aitp")).unwrap();
    std::fs::write(sandbox.home.join(".aitp/config.json"), b"{not json").unwrap();
    let (port, seen) = refusing_proxy();
    let (success, text) = sandbox.output(
        sandbox
            .command(&["update"])
            .env("AITP_UPSTREAM_PROXY", format!("http://127.0.0.1:{port}")),
    );
    assert!(!success, "{text}");
    assert!(text.contains("failed to parse"), "{text}");
    assert!(text.contains("config.json"), "{text}");
    assert!(seen.lock().unwrap().is_empty());
}

/// `bytes` lower-cased with both path separators as `/`, so a path matches
/// in any case and with either separator.
fn path_view(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|byte| match byte {
            b'\\' => b'/',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

/// The absolute build paths that spell `name` and that this build may embed
/// in the program (debug information, build script outputs, crate sources):
/// each ancestor of the package directory, of the program (its target
/// directory) and of the Cargo, rustup and user homes, also canonicalized,
/// in `path_view` form. A path that does not spell the name is not listed.
fn build_paths_naming(name: &str) -> Vec<Vec<u8>> {
    let mut roots = vec![
        PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        PathBuf::from(BINARY),
    ];
    for variable in ["CARGO_HOME", "RUSTUP_HOME", "HOME", "USERPROFILE"] {
        if let Some(value) = std::env::var_os(variable) {
            roots.push(PathBuf::from(value));
        }
    }
    let mut paths: Vec<Vec<u8>> = Vec::new();
    for root in roots {
        let resolved = std::fs::canonicalize(&root).ok();
        for form in std::iter::once(root).chain(resolved) {
            for ancestor in form.ancestors().filter(|path| path.is_absolute()) {
                let text = ancestor.to_string_lossy();
                let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
                let path = path_view(text.as_bytes());
                if contains(&path, name.as_bytes()) && !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
    }
    paths
}

/// Offsets of each occurrence of `name` in `view` that no occurrence of one
/// of `paths` covers: the name as the program spells it, not as part of a
/// build path.
fn unexplained_occurrences(view: &[u8], name: &[u8], paths: &[Vec<u8>]) -> Vec<usize> {
    let covered = |at: usize| {
        paths.iter().any(|path| {
            path.windows(name.len())
                .enumerate()
                .filter(|(_, window)| *window == name)
                .any(|(offset, _)| {
                    at >= offset
                        && view
                            .get(at - offset..at - offset + path.len())
                            .is_some_and(|found| found == path.as_slice())
                })
        })
    };
    view.windows(name.len())
        .enumerate()
        .filter(|(at, window)| *window == name && !covered(*at))
        .map(|(at, _)| at)
        .collect()
}

/// Neither the byte before nor the byte after `at..at + len` is an ASCII
/// letter or digit.
fn whole_token(view: &[u8], at: usize, len: usize) -> bool {
    let alnum = |index: Option<usize>| {
        index
            .and_then(|index| view.get(index))
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
    };
    !alnum(at.checked_sub(1)) && !alnum(Some(at + len))
}

/// The two accidental adjacencies seen in a macOS build are not tokens;
/// the test brand's own strings are.
#[test]
fn the_test_brand_counts_only_as_a_whole_token() {
    let found = |text: &[u8]| {
        let view = path_view(text);
        unexplained_occurrences(&view, TEST_BRAND.as_bytes(), &[])
            .into_iter()
            .filter(|&at| whole_token(&view, at, TEST_BRAND.len()))
            .count()
    };
    assert_eq!(found(b"keepdisktestchat"), 0);
    assert_eq!(found(b"\0Ktest0EBJ"), 0);
    for leaked in [
        &b"\0.ktest\0"[..],
        b"KTEST_HOME",
        b"x-ktest-client-proof",
        b"/tmp/ktest-tmp/",
        b"\"ktest\"",
        b"ktest",
    ] {
        assert_eq!(found(leaked), 1, "{}", String::from_utf8_lossy(leaked));
    }
}

#[test]
fn only_the_known_build_paths_explain_the_name() {
    let name = b"other";
    let paths = vec![path_view(br"C:\Work\Other-Client\tools")];
    let view = path_view(
        br"x C:\work\other-client\tools\k.rs y c:/WORK/OTHER-CLIENT/TOOLS/t \\?\C:\Work\Other-Client\tools z",
    );
    assert!(unexplained_occurrences(&view, name, &paths).is_empty());
    // The bare name, a different directory, or a shorter prefix of the path
    // are the program's own text.
    for text in [
        &b"an Other name"[..],
        b"C:/work/other-clients/tools",
        b"C:/work/other-client/",
        b"/work/other-client/tools other",
    ] {
        assert!(
            !unexplained_occurrences(&path_view(text), name, &paths).is_empty(),
            "{}",
            String::from_utf8_lossy(text)
        );
    }
    // Known limit: matching is by bytes, so with the full ancestor set (as
    // `build_paths_naming` lists it) text that starts with an ancestor is
    // explained too, even past a directory boundary.
    let ancestors = vec![paths[0].clone(), path_view(br"C:\Work\Other-Client")];
    let view = path_view(b"C:/work/other-clients/tools");
    assert!(unexplained_occurrences(&view, name, &ancestors).is_empty());
}

/// The program itself carries no other distribution's name
/// (`foreign_names`), wherever it is built. A build below a directory whose
/// path contains such a name embeds that directory in debug information, so
/// exactly those build paths are set aside; every other occurrence, in any case,
/// fails the test.
#[test]
fn the_program_carries_no_other_distribution_name() {
    let bytes = std::fs::read(BINARY).unwrap();
    assert!(contains(&bytes, b"AITP local installation CA"));
    let view = path_view(&bytes);
    for other in foreign_names() {
        let paths = build_paths_naming(&other);
        let mut unexplained = unexplained_occurrences(&view, other.as_bytes(), &paths);
        // The short test brand name also turns up where two unrelated
        // packed literals happen to meet ("disk" + "test", a 'K' byte before
        // "test"): for it only a whole token counts. Every string of the
        // test brand is one (`.ktest`, `KTEST_HOME`, `x-ktest-...`,
        // `ktest-tmp`), so a leaked brand is still found. Names passed in
        // the variable keep the plain substring check.
        if other == TEST_BRAND {
            unexplained.retain(|&at| whole_token(&view, at, other.len()));
        }
        let context: Vec<String> = unexplained
            .iter()
            .take(5)
            .map(|&at| {
                let around = &bytes[at.saturating_sub(60)..(at + 60).min(bytes.len())];
                String::from_utf8_lossy(around).escape_debug().to_string()
            })
            .collect();
        assert!(
            unexplained.is_empty(),
            "{} occurrence(s) of {other:?} outside the build paths {:?}: {context:#?}",
            unexplained.len(),
            paths
                .iter()
                .map(|path| String::from_utf8_lossy(path).into_owned())
                .collect::<Vec<_>>()
        );
    }
}

/// An installation CA of another program built on this kernel ("OTHER"),
/// with its key when `key` is given.
fn other_installation_ca_with_key(path: &Path, key_path: Option<&Path>) {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "OTHER local installation CA 0123abcd");
    name.push(DnType::OrganizationName, "OTHER");
    params.distinguished_name = name;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, params.self_signed(&key).unwrap().pem()).unwrap();
    if let Some(key_path) = key_path {
        std::fs::write(key_path, key.serialize_pem()).unwrap();
    }
}

fn other_installation_ca(path: &Path) {
    other_installation_ca_with_key(path, None);
}

/// The placeholder login of another program built on this kernel.
fn other_placeholder_login() -> String {
    use base64::Engine;
    let encode = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
    format!(
        "{}.{}.{}",
        encode(r#"{"alg":"none","typ":"JWT"}"#),
        encode(
            r#"{"email":"other-local-proxy@invalid","https://api.openai.com/auth":{"chatgpt_account_id":"other-local-proxy-account"}}"#
        ),
        encode("other-local-proxy")
    )
}

fn snapshot(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

/// The last setup run wins for Claude Code: aitp takes over the settings
/// another local proxy program wrote, keeps a copy of them, says how to
/// switch back, and leaves that program's CA alone.
#[test]
fn aitp_takes_over_claude_settings_of_another_program() {
    let sandbox = Sandbox::new();
    let ca = sandbox.home.join("other/other-ca.crt");
    other_installation_ca(&ca);
    let ca_before = snapshot(&ca);
    let settings = sandbox.home.join(".claude").join("settings.json");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    std::fs::write(
        &settings,
        serde_json::to_vec(&serde_json::json!({
            "env": {
                "https_proxy": "http://127.0.0.1:4000",
                "NODE_EXTRA_CA_CERTS": ca,
            },
            "theme": "dark",
        }))
        .unwrap(),
    )
    .unwrap();
    let before = snapshot(&settings);

    // The note goes to standard output (Windows PowerShell 5.1 turns
    // redirected standard error into a terminating error).
    let (success, text, errors) = sandbox.output_split(&mut sandbox.command(&[
        "init",
        "--base-url",
        "http://127.0.0.1:9",
        "--api-key",
        "TEST_ONLY_AITP",
    ]));
    assert!(success, "{text}{errors}");
    assert!(
        text.contains("Took over Claude Code from another local proxy program"),
        "{text}"
    );
    assert!(!errors.contains("Took over"), "{errors}");
    assert!(
        text.contains("To switch back, run that program's setup again."),
        "{text}"
    );

    let config = read_json(&sandbox.home.join(".aitp/config.json"));
    let listen = config["listen"].as_str().unwrap();
    let written = read_json(&settings);
    assert_eq!(
        written["env"]["https_proxy"],
        serde_json::json!(format!("http://{listen}"))
    );
    assert_eq!(
        written["env"]["NODE_EXTRA_CA_CERTS"],
        config["ca_cert_path"]
    );
    assert_ne!(written["env"]["NODE_EXTRA_CA_CERTS"], serde_json::json!(ca));
    assert_eq!(written["theme"], "dark");
    assert_eq!(snapshot(&ca), ca_before);

    let backups: Vec<_> = std::fs::read_dir(settings.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("settings.json.bak-")
        })
        .collect();
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert_eq!(snapshot(&backups[0]), before);
    assert!(text.contains(&backups[0].display().to_string()), "{text}");

    // A second run finds its own settings: nothing to take over.
    let again = sandbox.run(&[
        "init",
        "--base-url",
        "http://127.0.0.1:9",
        "--api-key",
        "TEST_ONLY_AITP",
    ]);
    assert!(!again.contains("Took over"), "{again}");
}

/// `aitp init-codex` takes over a Codex configuration managed by another
/// local proxy program (`.env` block and/or placeholder login), backs up the
/// replaced files, strips the foreign managed block while preserving user
/// variables and real ChatGPT logins, leaves the other program's CA intact,
/// and reports the takeover on stdout.
#[test]
fn aitp_takes_over_codex_configuration_of_another_program() {
    let gateway = "http://127.0.0.1:9";

    // Case 1: foreign `.env` managed block + foreign placeholder `auth.json` + user env var.
    let sandbox = Sandbox::new();
    let ca = sandbox.home.join("other/other-ca.crt");
    other_installation_ca(&ca);
    let ca_before = snapshot(&ca);
    let codex_dir = sandbox.home.join(".codex");
    std::fs::create_dir_all(&codex_dir).unwrap();
    let env_path = codex_dir.join(".env");
    let auth_path = codex_dir.join("auth.json");
    std::fs::write(
        &env_path,
        format!(
            "CUSTOM_USER_VAR=keep_me\n\n# BEGIN OTHER CODEX IDE (managed)\nSSL_CERT_FILE=\"{}\"\nHTTPS_PROXY=\"http://127.0.0.1:4000\"\nhttps_proxy=\"http://127.0.0.1:4000\"\n# END OTHER CODEX IDE (managed)\n",
            ca.display()
        ),
    )
    .unwrap();
    let foreign_token = other_placeholder_login();
    std::fs::write(
        &auth_path,
        serde_json::to_vec(&serde_json::json!({
            "auth_mode": "chatgpt",
            "tokens": {"access_token": foreign_token, "id_token": foreign_token}
        }))
        .unwrap(),
    )
    .unwrap();
    let env_before = snapshot(&env_path);
    let auth_before = snapshot(&auth_path);

    let (success, text, errors) = sandbox.output_split(&mut sandbox.command(&[
        "init-codex",
        "--base-url",
        gateway,
        "--api-key",
        "TEST_ONLY_AITP",
    ]));
    assert!(success, "{text}{errors}");
    assert!(
        text.contains("Took over Codex from another local proxy program"),
        "{text}"
    );
    assert!(!errors.contains("Took over"), "{errors}");
    assert!(
        text.contains("To switch back, run that program's setup again"),
        "{text}"
    );
    assert!(text.contains("CODEX_HOME"), "{text}");

    let env_after = std::fs::read_to_string(&env_path).unwrap();
    assert!(env_after.contains("CUSTOM_USER_VAR=keep_me"), "{env_after}");
    assert!(!env_after.contains("OTHER CODEX IDE"), "{env_after}");
    assert!(
        env_after.contains("# BEGIN AITP CODEX IDE (managed)"),
        "{env_after}"
    );
    assert_eq!(snapshot(&ca), ca_before);

    let auth_after = read_json(&auth_path);
    assert_eq!(auth_after["auth_mode"], "chatgptAuthTokens");
    assert_ne!(
        auth_after["tokens"]["access_token"].as_str().unwrap(),
        foreign_token
    );

    let env_backups: Vec<_> = std::fs::read_dir(&codex_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".env.bak-")
        })
        .collect();
    assert_eq!(env_backups.len(), 1, "{env_backups:?}");
    assert_eq!(snapshot(&env_backups[0]), env_before);
    assert!(
        text.contains(&env_backups[0].display().to_string()),
        "{text}"
    );

    let auth_backups: Vec<_> = std::fs::read_dir(&codex_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("auth.json.bak-")
        })
        .collect();
    let reported_auth_backup = auth_backups
        .iter()
        .find(|path| text.contains(&path.display().to_string()))
        .unwrap_or_else(|| panic!("expected one of {auth_backups:?} to be reported in:\n{text}"));
    assert_eq!(snapshot(reported_auth_backup), auth_before);

    // Repeat init-codex finds AITP's own settings: nothing to take over.
    let again = sandbox.run(&[
        "init-codex",
        "--base-url",
        gateway,
        "--api-key",
        "TEST_ONLY_AITP",
    ]);
    assert!(!again.contains("Took over"), "{again}");

    // Case 2: foreign `.env` block + REAL non-expired ChatGPT login in `auth.json`.
    let sandbox = Sandbox::new();
    let codex_dir = sandbox.home.join(".codex");
    std::fs::create_dir_all(&codex_dir).unwrap();
    let env_path = codex_dir.join(".env");
    let auth_path = codex_dir.join("auth.json");
    std::fs::write(
        &env_path,
        "# BEGIN OTHER CODEX IDE (managed)\nHTTPS_PROXY=\"http://127.0.0.1:4000\"\nhttps_proxy=\"http://127.0.0.1:4000\"\n# END OTHER CODEX IDE (managed)\n",
    )
    .unwrap();
    let real_access = {
        use base64::Engine;
        let encode = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
        format!(
            "{}.{}.real-sig",
            encode(r#"{"alg":"RS256","typ":"JWT"}"#),
            encode(r#"{"email":"real@example.com","exp":4102444800}"#)
        )
    };
    std::fs::write(
        &auth_path,
        serde_json::to_vec(&serde_json::json!({
            "auth_mode": "chatgpt",
            "tokens": {"access_token": real_access, "id_token": "real-id"}
        }))
        .unwrap(),
    )
    .unwrap();
    let (success, text, errors) = sandbox.output_split(&mut sandbox.command(&[
        "init-codex",
        "--base-url",
        gateway,
        "--api-key",
        "TEST_ONLY_AITP",
    ]));
    assert!(success, "{text}{errors}");
    assert!(
        text.contains("Took over Codex from another local proxy program"),
        "{text}"
    );
    let auth_after = read_json(&auth_path);
    assert_eq!(auth_after["tokens"]["access_token"], real_access);
}

/// aitp still refuses to take over editor-wide settings (or a foreign Codex
/// profile on `aitp vscode` / `init-codex --configure-vscode-editor`), before
/// it writes anything, and says how to proceed.
#[test]
fn aitp_does_not_take_over_another_programs_editor_or_vscode_codex_configuration() {
    let gateway = "http://127.0.0.1:9";

    // The editor: another program's live proxy marker.
    let sandbox = Sandbox::new();
    let editor = sandbox.root.join("vscode/user-data/User/settings.json");
    std::fs::create_dir_all(editor.parent().unwrap()).unwrap();
    std::fs::write(
        &editor,
        "{\n // OTHER managed VSCode proxy: http://127.0.0.1:4000\n \"http.proxy\": \"http://127.0.0.1:4000\"\n}\n",
    )
    .unwrap();
    let before = snapshot(&editor);
    let (success, text) = sandbox.output(
        sandbox
            .command(&["vscode"])
            .env("VSCODE_PORTABLE", sandbox.root.join("vscode")),
    );
    assert!(!success, "{text}");
    assert!(
        text.contains("is managed by another local proxy program"),
        "{text}"
    );
    assert_eq!(snapshot(&editor), before);

    // `aitp vscode` also refuses a foreign Codex profile before touching it.
    let sandbox = Sandbox::new();
    let env = sandbox.home.join(".codex").join(".env");
    std::fs::create_dir_all(env.parent().unwrap()).unwrap();
    std::fs::write(
        &env,
        "# BEGIN OTHER CODEX IDE (managed)\nHTTPS_PROXY=\"http://127.0.0.1:4000\"\nhttps_proxy=\"http://127.0.0.1:4000\"\n# END OTHER CODEX IDE (managed)\n",
    )
    .unwrap();
    let env_before = snapshot(&env);
    let (success, text) = sandbox.output(&mut sandbox.command(&["vscode"]));
    assert!(!success, "{text}");
    assert!(
        text.contains("is managed by another local proxy program"),
        "{text}"
    );
    assert_eq!(snapshot(&env), env_before);

    // `init-codex` that also asks for editor setup: a foreign editor refuses
    // the whole command before the (otherwise taken over) Codex settings move.
    let sandbox = Sandbox::new();
    let env = sandbox.home.join(".codex").join(".env");
    std::fs::create_dir_all(env.parent().unwrap()).unwrap();
    std::fs::write(
        &env,
        "# BEGIN OTHER CODEX IDE (managed)\nHTTPS_PROXY=\"http://127.0.0.1:4000\"\nhttps_proxy=\"http://127.0.0.1:4000\"\n# END OTHER CODEX IDE (managed)\n",
    )
    .unwrap();
    let editor = sandbox.root.join("vscode/user-data/User/settings.json");
    std::fs::create_dir_all(editor.parent().unwrap()).unwrap();
    std::fs::write(
        &editor,
        "{\n // OTHER managed VSCode proxy: http://127.0.0.1:4000\n \"http.proxy\": \"http://127.0.0.1:4000\"\n}\n",
    )
    .unwrap();
    let (env_before, editor_before) = (snapshot(&env), snapshot(&editor));
    let (success, text) = sandbox.output(
        sandbox
            .command(&[
                "init-codex",
                "--base-url",
                gateway,
                "--api-key",
                "TEST_ONLY_AITP",
                "--configure-vscode-editor",
            ])
            .env("VSCODE_PORTABLE", sandbox.root.join("vscode")),
    );
    assert!(!success, "{text}");
    assert!(
        text.contains("is managed by another local proxy program"),
        "{text}"
    );
    assert!(!text.contains("Took over"), "{text}");
    assert_eq!(snapshot(&env), env_before);
    assert_eq!(snapshot(&editor), editor_before);
    assert!(!sandbox.home.join(".aitp").join("config.json").exists());

    // `init` that also asks for editor setup: a foreign editor refuses the
    // whole command before the (otherwise taken over) Claude settings move.
    let sandbox = Sandbox::new();
    let ca = sandbox.home.join("other/other-ca.crt");
    other_installation_ca(&ca);
    let settings = sandbox.home.join(".claude").join("settings.json");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    std::fs::write(
        &settings,
        serde_json::to_vec(&serde_json::json!({"env": {
            "https_proxy": "http://127.0.0.1:4000",
            "NODE_EXTRA_CA_CERTS": ca,
        }}))
        .unwrap(),
    )
    .unwrap();
    let editor = sandbox.root.join("vscode/user-data/User/settings.json");
    std::fs::create_dir_all(editor.parent().unwrap()).unwrap();
    std::fs::write(
        &editor,
        "{\n // OTHER managed VSCode proxy: http://127.0.0.1:4000\n \"http.proxy\": \"http://127.0.0.1:4000\"\n}\n",
    )
    .unwrap();
    let (settings_before, editor_before) = (snapshot(&settings), snapshot(&editor));
    let mut flags = vec!["--configure-vscode-editor"];
    if cfg!(windows) {
        flags.push("--trust-vscode-ca");
    }
    for flag in flags {
        let (success, text) = sandbox.output(
            sandbox
                .command(&[
                    "init",
                    "--base-url",
                    gateway,
                    "--api-key",
                    "TEST_ONLY_AITP",
                    flag,
                ])
                .env("VSCODE_PORTABLE", sandbox.root.join("vscode")),
        );
        assert!(!success, "{text}");
        assert!(
            text.contains("is managed by another local proxy program"),
            "{text}"
        );
        assert!(!text.contains("Took over"), "{text}");
        assert_eq!(snapshot(&settings), settings_before);
        assert_eq!(snapshot(&editor), editor_before);
        assert_eq!(
            std::fs::read_dir(settings.parent().unwrap())
                .unwrap()
                .count(),
            1
        );
        assert!(!sandbox.home.join(".aitp").join("config.json").exists());
    }
}

/// aitp does not use another program's installation CA as its own, even
/// when its configuration names it.
#[test]
fn aitp_does_not_use_another_programs_ca() {
    let sandbox = Sandbox::new();
    let gateway = "http://127.0.0.1:9";
    sandbox.run(&["init", "--base-url", gateway, "--api-key", "TEST_ONLY_AITP"]);
    let config = read_json(&sandbox.home.join(".aitp/config.json"));
    let ca = PathBuf::from(config["ca_cert_path"].as_str().unwrap());
    let key = PathBuf::from(config["ca_key_path"].as_str().unwrap());
    other_installation_ca_with_key(&ca, Some(&key));
    let (success, text) = sandbox.output(&mut sandbox.command(&[
        "init",
        "--base-url",
        gateway,
        "--api-key",
        "TEST_ONLY_AITP",
    ]));
    assert!(!success, "{text}");
    assert!(
        text.contains("is the installation CA of \"OTHER\""),
        "{text}"
    );
    // The proxy itself (it reads the CA when it starts) refuses too.
    let (success, text) = sandbox.output(&mut sandbox.command(&[]));
    assert!(!success, "{text}");
    assert!(
        text.contains("is the installation CA of \"OTHER\""),
        "{text}"
    );
}

/// Without any other program's remains, initialization works as before.
#[test]
fn aitp_initializes_over_its_own_and_unrelated_settings() {
    let sandbox = Sandbox::new();
    let settings = sandbox.home.join(".claude").join("settings.json");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    // A corporate proxy and CA that are not an installation of this kernel.
    std::fs::write(
        &settings,
        r#"{"env": {"https_proxy": "http://10.0.0.1:3128", "NODE_EXTRA_CA_CERTS": "/etc/ssl/corporate.pem"}}"#,
    )
    .unwrap();
    let args = [
        "init",
        "--base-url",
        "http://127.0.0.1:9",
        "--api-key",
        "TEST_ONLY_AITP",
    ];
    sandbox.run(&args);
    sandbox.run(&args);
}

/// Holds the installation-directory lock of `bin` the way an update does
/// (Unix: the directory; Windows: its lock file, or the helper lock).
fn hold_installation_lock(bin: &Path, file: &str) -> std::fs::File {
    #[cfg(unix)]
    {
        let _ = file;
        let directory = std::fs::File::open(bin).unwrap();
        directory.try_lock().unwrap();
        directory
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .share_mode(0)
            .open(bin.join(file))
            .unwrap()
    }
}

/// While an update (or, on Windows, its replacement helper) holds the
/// installation directory, neither another update nor `uninstall` starts:
/// both fail before any request or change.
#[test]
fn update_and_uninstall_wait_for_a_held_installation() {
    let sandbox = Sandbox::new();
    sandbox.run(&[
        "init",
        "--base-url",
        "http://127.0.0.1:9",
        "--api-key",
        "TEST_ONLY_AITP",
    ]);
    let bin = sandbox.program.parent().unwrap().to_path_buf();
    let config = sandbox.home.join(".aitp").join("config.json");
    let config_before = snapshot(&config);
    let program_before = snapshot(&sandbox.program);
    // The program's directory is outside the sandbox home: it is this
    // run's installation directory only when named so.
    let uninstall = || {
        let mut command = sandbox.command(&["uninstall", "--yes"]);
        command.env("AITP_INSTALL_DIR", &bin);
        command
    };
    let mut held = vec![(
        ".aitp-update-lock",
        "another aitp update or uninstall is running",
    )];
    if cfg!(windows) {
        held.push((
            ".aitp-update-helper-lock",
            "a previous aitp update is still being installed",
        ));
    }
    for (file, expected) in held {
        let lock = hold_installation_lock(&bin, file);
        let (port, seen) = refusing_proxy();
        let (success, text) = sandbox.output(
            sandbox
                .command(&["update"])
                .env("AITP_UPSTREAM_PROXY", format!("http://127.0.0.1:{port}")),
        );
        assert!(!success, "{text}");
        assert!(text.contains(expected), "{file}: {text}");
        assert!(seen.lock().unwrap().is_empty(), "{file}: {text}");

        let (success, text) = sandbox.output(&mut uninstall());
        assert!(!success, "{text}");
        assert!(text.contains(expected), "{file}: {text}");
        assert!(
            text.contains(
                "uninstall stopped before changing any configuration, service or program file"
            ),
            "{text}"
        );
        assert_eq!(snapshot(&config), config_before, "{file}");
        assert_eq!(snapshot(&sandbox.program), program_before, "{file}");
        drop(lock);
    }
    // Released: uninstall removes the program and (Windows) the lock files
    // it held meanwhile.
    let (success, text) = sandbox.output(&mut uninstall());
    assert!(success, "{text}");
    let left: Vec<_> = std::fs::read_dir(&bin)
        .map(|entries| entries.map(|entry| entry.unwrap().file_name()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "{left:?}\n{text}");
    assert!(!config.exists(), "{text}");
    sandbox.assert_only_aitp_names();
}

/// Whether the uninstall plan in `text` has the entry `<marker> <path>`
/// (`- remove`, `= keep`), comparing paths by components: Windows output
/// mixes separators.
fn plan_lists(text: &str, marker: &str, path: &Path) -> bool {
    text.lines().any(|line| {
        line.trim_start()
            .strip_prefix(marker)
            .and_then(|rest| rest.strip_prefix(' '))
            .is_some_and(|rest| {
                let target = rest.split_once(": ").map_or(rest, |(target, _)| target);
                Path::new(target) == path
            })
    })
}

/// Uninstall cannot tell this run's home from the account's (here: no
/// passwd entry for the uid, as in some containers), so it removes nothing
/// it found implicitly.
const UNKNOWN_HOME: &str = "cannot resolve this run's home or the account's home";

/// An isolated run (its own HOME, with or without its own installation
/// directory) of a program that lives outside both removes the program in
/// that installation directory but not the running one, and says so, in the
/// dry run too.
#[test]
fn isolated_uninstall_keeps_the_running_program_outside_its_home() {
    for install_override in [true, false] {
        let sandbox = Sandbox::new();
        let name = sandbox.program.file_name().unwrap();
        let outside = sandbox.root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let running = outside.join(name);
        std::fs::copy(&sandbox.program, &running).unwrap();
        let install = if install_override {
            sandbox.home.join("bin")
        } else if cfg!(windows) {
            // As the program derives it from the sandbox LOCALAPPDATA.
            sandbox.home.join("AppData/Local").join("AITP").join("bin")
        } else {
            sandbox.home.join(".local").join("bin")
        };
        std::fs::create_dir_all(&install).unwrap();
        let installed = install.join(name);
        std::fs::copy(&sandbox.program, &installed).unwrap();
        let uninstall = |args: &[&str]| {
            let mut command = sandbox.command_with(&running, args);
            if install_override {
                command.env("AITP_INSTALL_DIR", &install);
            }
            sandbox.output(&mut command)
        };
        let unknown = |text: &str| !install_override && text.contains(UNKNOWN_HOME);

        let (success, text) = uninstall(&["uninstall", "--dry-run"]);
        assert!(success, "{text}");
        assert!(plan_lists(&text, "= keep", &running), "{text}");
        assert!(!plan_lists(&text, "- remove", &running), "{text}");
        if unknown(&text) {
            assert!(plan_lists(&text, "= keep", &install), "{text}");
        } else {
            assert!(plan_lists(&text, "- remove", &installed), "{text}");
        }

        let (success, text) = uninstall(&["uninstall", "--yes"]);
        assert!(success, "{text}");
        assert!(plan_lists(&text, "= keep", &running), "{text}");
        assert!(running.exists(), "{text}");
        assert_eq!(installed.exists(), unknown(&text), "{text}");
    }
}

/// macOS: the program reaches `launchctl` only through the sandbox's
/// stand-in (a debug build honors AITP_TEST_LAUNCHCTL), never the user's
/// real launchd domain.
#[cfg(all(target_os = "macos", debug_assertions))]
#[test]
fn macos_sandbox_reaches_only_the_launchctl_stand_in() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    let log = sandbox.root.join("launchctl.log");
    let shim = sandbox.root.join("shim").join("launchctl");
    std::fs::write(
        &shim,
        format!("#!/bin/sh\necho \"$*\" >> '{}'\nexit 1\n", log.display()),
    )
    .unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (_, text) = sandbox.output(&mut sandbox.command(&["status"]));
    assert!(text.contains("service active: no"), "{text}");
    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(logged.starts_with("print gui/"), "{logged}\n{text}");
}

/// An explicit installation directory that is relative or climbs with
/// `..` is refused before anything is planned or removed.
#[test]
fn uninstall_refuses_a_relative_or_parent_relative_install_dir() {
    let sandbox = Sandbox::new();
    let install = sandbox.root.join("bin");
    let dotdot = sandbox.home.join("..").join("bin");
    for value in [
        std::ffi::OsString::from("."),
        std::ffi::OsString::from("bin"),
        std::ffi::OsString::from("./bin"),
        dotdot.into_os_string(),
    ] {
        for args in [&["uninstall", "--dry-run"][..], &["uninstall", "--yes"]] {
            let mut command = sandbox.command(args);
            command.env("AITP_INSTALL_DIR", &value);
            let (success, text) = sandbox.output(&mut command);
            assert!(!success, "{value:?} {args:?}: {text}");
            assert!(
                text.contains("AITP_INSTALL_DIR must be an absolute path without `..`"),
                "{value:?}: {text}"
            );
            assert!(install.join(sandbox.program.file_name().unwrap()).exists());
        }
    }
    // Empty or whitespace only: unset, as before (no refusal).
    for value in ["", "   "] {
        let mut command = sandbox.command(&["uninstall", "--dry-run"]);
        command.env("AITP_INSTALL_DIR", value);
        let (success, text) = sandbox.output(&mut command);
        assert!(success, "{value:?}: {text}");
        assert!(
            !text.contains("must be an absolute path"),
            "{value:?}: {text}"
        );
    }
}

/// An isolated run's default installation directory that is a link to a
/// directory outside its home (the real one) is left alone.
#[cfg(unix)]
#[test]
fn isolated_uninstall_keeps_a_default_install_dir_linked_outside_its_home() {
    let sandbox = Sandbox::new();
    let real = sandbox.root.join("real-bin");
    std::fs::create_dir_all(&real).unwrap();
    let real_program = real.join(sandbox.program.file_name().unwrap());
    std::fs::copy(&sandbox.program, &real_program).unwrap();
    let local = sandbox.home.join(".local");
    std::fs::create_dir_all(&local).unwrap();
    std::os::unix::fs::symlink(&real, local.join("bin")).unwrap();
    let (success, text) = sandbox.output(&mut sandbox.command(&["uninstall", "--yes"]));
    assert!(success, "{text}");
    assert!(plan_lists(&text, "= keep", &local.join("bin")), "{text}");
    assert!(real_program.exists(), "{text}");
    assert!(sandbox.program.exists(), "{text}");
}

/// A HOME that does not resolve leaves the running program alone.
#[test]
fn uninstall_with_an_unresolvable_home_keeps_the_running_program() {
    let sandbox = Sandbox::new();
    let missing = sandbox.root.join("missing-home");
    let mut command = sandbox.command(&["uninstall", "--yes"]);
    command.env("HOME", &missing).env("USERPROFILE", &missing);
    let (_, text) = sandbox.output(&mut command);
    assert!(plan_lists(&text, "= keep", &sandbox.program), "{text}");
    assert!(text.contains(UNKNOWN_HOME), "{text}");
    assert!(sandbox.program.exists(), "{text}");
}

/// Only USERPROFILE changed: the default installation directory under an
/// inherited LOCALAPPDATA outside it (the real one) is left alone.
#[cfg(windows)]
#[test]
fn isolated_uninstall_keeps_an_inherited_local_app_data_install() {
    let sandbox = Sandbox::new();
    let local = sandbox.root.join("real-local");
    let install = local.join("AITP").join("bin");
    std::fs::create_dir_all(&install).unwrap();
    let installed = install.join(sandbox.program.file_name().unwrap());
    std::fs::copy(&sandbox.program, &installed).unwrap();
    let mut command = sandbox.command(&["uninstall", "--yes"]);
    command.env("LOCALAPPDATA", &local);
    let (success, text) = sandbox.output(&mut command);
    assert!(success, "{text}");
    assert!(plan_lists(&text, "= keep", &install), "{text}");
    assert!(installed.exists(), "{text}");
}

// ------------------------------------------------- Full update, no GitHub

/// A test CA (PEM) and a TLS server configuration for the release hosts,
/// signed by it. Only the program under test is told to trust the CA
/// (`SSL_CERT_FILE` in its own environment).
fn release_pki() -> (String, std::sync::Arc<rustls::ServerConfig>) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Release Test CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![
        "github.com".to_string(),
        "release-assets.githubusercontent.com".to_string(),
    ])
    .unwrap()
    .signed_by(&leaf_key, &ca, &ca_key)
    .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(leaf.der().to_vec())],
        rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    )
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    (ca.pem(), std::sync::Arc::new(config))
}

/// The program's upstream proxy: it accepts each CONNECT, plays the release
/// host itself (TLS with the test CA) and answers from `routes` (path ->
/// status, Location, body). Records `CONNECT <target>` and `<path>` lines.
fn release_proxy(
    config: std::sync::Arc<rustls::ServerConfig>,
    routes: std::collections::HashMap<String, (u16, String, Vec<u8>)>,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = loopback_listener();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let routes = Arc::new(routes);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let config = Arc::clone(&config);
            let routes = Arc::clone(&routes);
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let read_head = |stream: &mut dyn Read| {
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).is_ok() {
                        head.push(byte[0]);
                    }
                    String::from_utf8_lossy(&head).into_owned()
                };
                let connect = read_head(&mut stream);
                let target = connect.split_whitespace().nth(1).unwrap_or_default();
                log.lock().unwrap().push(format!("CONNECT {target}"));
                if !connect.starts_with("CONNECT ") || !target.ends_with(":443") {
                    let _ =
                        stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                    return;
                }
                if stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .is_err()
                {
                    return;
                }
                let Ok(connection) = rustls::ServerConnection::new(config) else {
                    return;
                };
                let mut tls = rustls::StreamOwned::new(connection, stream);
                let request = read_head(&mut tls);
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().unwrap().push(path.clone());
                let (status, location, body) =
                    routes
                        .get(&path)
                        .cloned()
                        .unwrap_or((404, String::new(), b"missing".to_vec()));
                let mut head = format!(
                    "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n",
                    body.len()
                );
                if !location.is_empty() {
                    head.push_str(&format!("Location: {location}\r\n"));
                }
                head.push_str("\r\n");
                let _ = tls.write_all(head.as_bytes());
                let _ = tls.write_all(&body);
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    (port, seen)
}

/// This platform's release asset name.
fn asset_name() -> String {
    let platform = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("macos", "x86_64") => "macos-x86_64",
        ("macos", "aarch64") => "macos-aarch64",
        ("windows", "x86_64") => "windows-x86_64.exe",
        ("windows", "aarch64") => "windows-aarch64.exe",
        (os, arch) => panic!("no release asset for {os} {arch}"),
    };
    format!("aitp-{platform}")
}

/// A minimal static Linux program that prints `message` and exits 0,
/// padded past the 1 MiB release minimum. (The debug build of the real
/// program is larger than the 64 MiB release maximum.)
#[cfg(target_os = "linux")]
fn tiny_linux_program(message: &str) -> Vec<u8> {
    let message = message.as_bytes();
    let length = u32::try_from(message.len()).unwrap();
    let (machine, code): (u16, Vec<u8>) = match std::env::consts::ARCH {
        "x86_64" => {
            let mut code = vec![0xb8, 1, 0, 0, 0]; // mov eax, 1 (write)
            code.extend([0xbf, 1, 0, 0, 0]); // mov edi, 1
            code.extend([0x48, 0x8d, 0x35, 16, 0, 0, 0]); // lea rsi, [rip + 16]
            code.push(0xba); // mov edx, length
            code.extend(length.to_le_bytes());
            code.extend([0x0f, 0x05]); // syscall
            code.extend([0xb8, 60, 0, 0, 0]); // mov eax, 60 (exit)
            code.extend([0x31, 0xff]); // xor edi, edi
            code.extend([0x0f, 0x05]); // syscall
            assert_eq!(code.len(), 33);
            (62, code)
        }
        "aarch64" => {
            let words: [u32; 8] = [
                0xd280_0020,                 // mov x0, #1
                0x1000_00e1,                 // adr x1, .+28 (the message)
                0xd280_0002 | (length << 5), // mov x2, #length
                0xd280_0808,                 // mov x8, #64 (write)
                0xd400_0001,                 // svc #0
                0xd280_0000,                 // mov x0, #0
                0xd280_0ba8,                 // mov x8, #93 (exit)
                0xd400_0001,                 // svc #0
            ];
            (
                183,
                words.iter().flat_map(|word| word.to_le_bytes()).collect(),
            )
        }
        arch => panic!("no test program for {arch}"),
    };
    const BASE: u64 = 0x40_0000;
    const CODE: u64 = 64 + 56;
    let end = CODE + (code.len() + message.len()) as u64;
    let mut program = Vec::new();
    program.extend(b"\x7fELF\x02\x01\x01\x00");
    program.extend([0; 8]);
    program.extend(2_u16.to_le_bytes()); // executable
    program.extend(machine.to_le_bytes());
    program.extend(1_u32.to_le_bytes());
    program.extend((BASE + CODE).to_le_bytes()); // entry
    program.extend(64_u64.to_le_bytes()); // program headers
    program.extend(0_u64.to_le_bytes()); // no section headers
    program.extend(0_u32.to_le_bytes());
    for value in [64_u16, 56, 1, 64, 0, 0] {
        program.extend(value.to_le_bytes());
    }
    program.extend(1_u32.to_le_bytes()); // PT_LOAD
    program.extend(5_u32.to_le_bytes()); // read + execute
    for value in [0, BASE, BASE, end, end, 0x1_0000] {
        program.extend(value.to_le_bytes());
    }
    assert_eq!(program.len() as u64, CODE);
    program.extend(code);
    program.extend(message);
    program.resize(1024 * 1024 + 4096, 0);
    program
}

/// A release signing key generated for one test (its private half stays in
/// the test process), signing as `minisign -S -l` does.
struct ReleaseKey {
    pair: ring::signature::Ed25519KeyPair,
    id: [u8; 8],
}

impl ReleaseKey {
    fn generate() -> Self {
        use ring::rand::SecureRandom;
        let random = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&random).unwrap();
        let mut id = [0_u8; 8];
        random.fill(&mut id).unwrap();
        Self {
            pair: ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
            id,
        }
    }

    /// The minisign public key line.
    fn public_text(&self) -> String {
        use base64::Engine;
        use ring::signature::KeyPair;
        let mut raw = b"Ed".to_vec();
        raw.extend(self.id);
        raw.extend(self.pair.public_key().as_ref());
        base64::engine::general_purpose::STANDARD.encode(raw)
    }

    /// A minisign signature file over `message`.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        use base64::Engine;
        let engine = &base64::engine::general_purpose::STANDARD;
        let comment = b"aitp-manifest test";
        let signature = self.pair.sign(message);
        let mut envelope = b"Ed".to_vec();
        envelope.extend(self.id);
        envelope.extend(signature.as_ref());
        let mut global = signature.as_ref().to_vec();
        global.extend(comment);
        let mut file = b"untrusted comment: signature from minisign secret key\n".to_vec();
        file.extend(engine.encode(envelope).bytes());
        file.extend(b"\ntrusted comment: ");
        file.extend(comment);
        file.push(b'\n');
        file.extend(engine.encode(self.pair.sign(&global)).bytes());
        file.push(b'\n');
        file
    }
}

/// The trusted update signing keys the AITP brand source declares, in
/// order (placeholders or real keys alike).
fn brand_signing_keys() -> Vec<String> {
    let source = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin/aitp/brand.rs"),
    )
    .unwrap();
    let keys = signing_keys_in(&source);
    assert!(
        !keys.is_empty() && keys.iter().all(|key| key.len() == 56),
        "{keys:?}"
    );
    keys
}

/// The string literals of the one `signing_keys: &[ ... ]` list before the
/// tests in a brand source.
fn signing_keys_in(source: &str) -> Vec<String> {
    let body = source.split("#[cfg(test)]").next().unwrap();
    let mut parts = body.split("signing_keys: &[");
    let rest = parts.nth(1).expect("the brand declares its signing keys");
    assert!(parts.next().is_none(), "one signing key list");
    // String literals, with line comments between them skipped (a base64
    // key may itself contain `//`).
    let mut keys = Vec::new();
    let mut rest = rest;
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\r', '\n', ',']);
        if let Some(comment) = rest.strip_prefix("//") {
            rest = comment.split_once('\n').map_or("", |(_, after)| after);
        } else if let Some(literal) = rest.strip_prefix('"') {
            let (key, after) = literal.split_once('"').expect("a closed string");
            keys.push(key.to_string());
            rest = after;
        } else {
            assert!(
                rest.starts_with(']'),
                "unexpected {:?}",
                &rest[..rest.len().min(20)]
            );
            break;
        }
    }
    keys
}

/// `program` with every occurrence of `from` replaced by `to` (same
/// length); exactly `expected` occurrences must be found.
fn replace_bytes(program: &mut [u8], from: &[u8], to: &[u8], expected: usize) {
    assert_eq!(from.len(), to.len());
    let mut found = 0;
    let mut at = 0;
    // First-byte scan, then compare (fast enough for a debug build of a
    // large program).
    while let Some(offset) = program[at..].iter().position(|byte| *byte == from[0]) {
        let start = at + offset;
        if program[start..].starts_with(from) {
            program[start..start + from.len()].copy_from_slice(to);
            found += 1;
            at = start + from.len();
        } else {
            at = start + 1;
        }
    }
    assert_eq!(found, expected, "{}", String::from_utf8_lossy(from));
}

/// Writes a changed program (executable) and (macOS) signs it ad hoc
/// again, as the change invalidated the linker's signature.
fn write_program(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(target_os = "macos")]
    for args in [
        &["--force", "--sign", "-"][..],
        &["--verify", "--strict"][..],
    ] {
        let status = Command::new("codesign")
            .args(args)
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success(), "codesign {args:?} {}", path.display());
    }
}

impl Sandbox {
    /// The sandbox's program trusting `keys` instead of the brand's keys:
    /// the brand's key texts in the copy are overwritten in place (each
    /// exactly once). Nothing else changes; the production program has no
    /// other way to trust a key.
    fn trust(&self, keys: &[&ReleaseKey]) -> Vec<u8> {
        let brand = brand_signing_keys();
        assert!(keys.len() <= brand.len());
        let mut program = std::fs::read(&self.program).unwrap();
        for (index, from) in brand.iter().enumerate() {
            // Unused brand slots get keys nobody holds.
            let replacement;
            let to = match keys.get(index) {
                Some(key) => key.public_text(),
                None => {
                    replacement = ReleaseKey::generate();
                    replacement.public_text()
                }
            };
            replace_bytes(&mut program, from.as_bytes(), to.as_bytes(), 1);
        }
        write_program(&self.program, &program);
        std::fs::read(&self.program).unwrap()
    }

    /// Installs a program `trust` produced for another sandbox.
    fn install(&self, program: &[u8]) {
        write_program(&self.program, program);
    }
}

/// A later version with as many characters (so it can replace this one in
/// a program): the last component that can grow without a longer number,
/// later components reset to the smallest number of their length.
fn next_version() -> String {
    next_version_after(env!("CARGO_PKG_VERSION"))
}

fn next_version_after(version: &str) -> String {
    let parts: Vec<&str> = version.split('.').collect();
    for index in (0..parts.len()).rev() {
        let grown = (parts[index].parse::<u64>().unwrap() + 1).to_string();
        if grown.len() != parts[index].len() {
            continue;
        }
        let mut next: Vec<String> = parts.iter().map(|part| part.to_string()).collect();
        next[index] = grown;
        for later in &mut next[index + 1..] {
            *later = if later.len() == 1 {
                "0".to_string()
            } else {
                format!("1{}", "0".repeat(later.len() - 1))
            };
        }
        let next = next.join(".");
        assert_eq!(next.len(), version.len());
        return next;
    }
    panic!("no later version as long as {version}")
}

/// Replaces `from` with `to` where it stands alone (no digit or dot right
/// before or after), as the program's version text does in an ELF or PE
/// file. Where no such occurrence exists (string data packed back to back,
/// as in some Mach-O builds), every occurrence is replaced and the contexts
/// are printed; the caller then proves the result by running it.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn replace_version(program: &mut [u8], from: &str, to: &str) {
    replace_version_in(program, from, to, false);
}

/// `replace_version`, or with `everywhere` every occurrence (packed or not).
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn replace_version_in(program: &mut [u8], from: &str, to: &str, everywhere: bool) {
    let (from, to) = (from.as_bytes(), to.as_bytes());
    assert_eq!(from.len(), to.len());
    let part_of_version = |byte: u8| byte.is_ascii_digit() || byte == b'.';
    let occurrences: Vec<usize> = (0..program.len().saturating_sub(from.len() - 1))
        .filter(|&at| program[at] == from[0] && program[at..].starts_with(from))
        .collect();
    let alone: Vec<usize> = occurrences
        .iter()
        .copied()
        .filter(|&at| {
            (at == 0 || !part_of_version(program[at - 1]))
                && program
                    .get(at + from.len())
                    .is_none_or(|byte| !part_of_version(*byte))
        })
        .collect();
    assert!(
        !occurrences.is_empty(),
        "the version text is not in the program"
    );
    let chosen = if alone.is_empty() || everywhere {
        for &at in &occurrences {
            let context =
                &program[at.saturating_sub(12)..(at + from.len() + 12).min(program.len())];
            eprintln!(
                "version text at {at}: {:?}",
                String::from_utf8_lossy(context)
            );
        }
        occurrences
    } else {
        alone
    };
    for at in chosen {
        program[at..at + from.len()].copy_from_slice(to);
    }
}

/// `--version` of `path`, within 60 s.
#[cfg(not(target_os = "linux"))]
fn version_output(path: &Path) -> String {
    let output = path.with_extension("version.txt");
    let file = std::fs::File::create(&output).unwrap();
    let mut child = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{} --version did not finish within 60 s", path.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let text = std::fs::read_to_string(&output).unwrap();
    assert!(status.success(), "{} --version: {status}", path.display());
    text.trim().to_string()
}

/// A program for this platform that reports `aitp <version>`: on Linux a
/// minimal one; elsewhere the real program with its version text replaced
/// (and checked by running it).
fn candidate_program(sandbox: &Sandbox, version: &str) -> Vec<u8> {
    #[cfg(target_os = "linux")]
    {
        let _ = sandbox;
        tiny_linux_program(&format!("aitp {version}\n"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let original = std::fs::read(BINARY).unwrap();
        let current = env!("CARGO_PKG_VERSION");
        // Checked outside the sandbox (which is scanned for names).
        let _ = sandbox;
        let check = tempfile::tempdir().unwrap();
        // Standalone occurrences first; if the program's own version text is
        // packed (Mach-O) while the same digits also stand alone elsewhere,
        // the result still reports `current`: then replace every occurrence.
        let attempt = |everywhere: bool| {
            // A fresh file each time: macOS caches the signature of a file
            // that already ran.
            let path = check.path().join(format!(
                "candidate-check-{}{}",
                u8::from(everywhere),
                std::env::consts::EXE_SUFFIX
            ));
            let mut program = original.clone();
            if version != current {
                replace_version_in(&mut program, current, version, everywhere);
            }
            write_program(&path, &program);
            let reported = version_output(&path);
            (path, reported)
        };
        let expected = format!("aitp {version}");
        let (mut path, mut reported) = attempt(false);
        if reported != expected {
            (path, reported) = attempt(true);
        }
        assert_eq!(reported, expected);
        let program = std::fs::read(&path).unwrap();
        // A scanner may still hold it briefly on Windows; then it stays.
        let _ = check.close();
        assert!(
            program.len() <= 64 * 1024 * 1024,
            "the test program ({} bytes) exceeds the 64 MiB release limit",
            program.len()
        );
        program
    }
}

const RELEASES: &str = "/2742zdz/AITP/releases";

fn sha256_text(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// An AITP manifest of `version` naming this platform's asset.
fn release_manifest(distribution: &str, version: &str, sha256: &str, size: usize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "manifest_schema": 1,
        "distribution": distribution,
        "version": version,
        "assets": { asset_name(): { "sha256": sha256, "size": size } },
    }))
    .unwrap()
}

/// The release of `version` with `asset` for this platform, published like
/// GitHub's (the versioned asset redirects to the asset host), its manifest
/// signed by `key`.
fn release_routes(
    version: &str,
    asset: &[u8],
    key: &ReleaseKey,
) -> std::collections::HashMap<String, (u16, String, Vec<u8>)> {
    let manifest = release_manifest("aitp", version, &sha256_text(asset), asset.len());
    let signature = key.sign(&manifest);
    let mut routes = published(manifest, Some(signature));
    let name = asset_name();
    routes.insert(
        format!("{RELEASES}/download/v{version}/{name}"),
        (
            302,
            "https://release-assets.githubusercontent.com/asset?sig=1".to_string(),
            Vec::new(),
        ),
    );
    routes.insert(
        "/asset?sig=1".to_string(),
        (200, String::new(), asset.to_vec()),
    );
    routes
}

/// `manifest` and `signature` (if any) as the latest release's.
fn published(
    manifest: Vec<u8>,
    signature: Option<Vec<u8>>,
) -> std::collections::HashMap<String, (u16, String, Vec<u8>)> {
    let mut routes = std::collections::HashMap::from([(
        format!("{RELEASES}/latest/download/aitp-manifest.json"),
        (200, String::new(), manifest),
    )]);
    if let Some(signature) = signature {
        routes.insert(
            format!("{RELEASES}/latest/download/aitp-manifest.json.minisig"),
            (200, String::new(), signature),
        );
    }
    routes
}

/// Runs `aitp update` against `routes` (no GitHub: the proxy plays it).
fn update_from(
    sandbox: &Sandbox,
    routes: std::collections::HashMap<String, (u16, String, Vec<u8>)>,
) -> (bool, String, Vec<String>) {
    let (ca_pem, config) = release_pki();
    let ca = sandbox.root.join("release-test-ca.pem");
    std::fs::write(&ca, ca_pem).unwrap();
    let (port, seen) = release_proxy(config, routes);
    let (success, text) = sandbox.output(
        sandbox
            .command(&["update"])
            .env("AITP_UPSTREAM_PROXY", format!("http://127.0.0.1:{port}"))
            .env("SSL_CERT_FILE", &ca),
    );
    let requests = seen.lock().unwrap().clone();
    (success, text, requests)
}

/// An installation-directory lock file (Windows), which stays.
fn is_lock_file(name: &str) -> bool {
    name.starts_with(".aitp-update-") && name.ends_with("lock")
}

/// Files the update left next to the program, other than the program.
fn left_beside(sandbox: &Sandbox) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(sandbox.program.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| Path::new(name) != sandbox.program.file_name().unwrap())
        .collect();
    names.sort();
    names
}

/// The whole `aitp update` over HTTPS: signed manifest, redirected asset,
/// sha256 and size checks, candidate probe, and replacement (on Windows by
/// the replacement helper, which reports through its status file).
#[test]
fn update_downloads_probes_and_replaces_the_program() {
    let sandbox = Sandbox::new();
    let key = ReleaseKey::generate();
    sandbox.trust(&[&key]);
    let before = snapshot(&sandbox.program);
    let next = next_version();
    let candidate = candidate_program(&sandbox, &next);
    let (success, text, requests) = update_from(&sandbox, release_routes(&next, &candidate, &key));
    assert!(success, "{text}\n{requests:?}");
    assert_eq!(
        requests,
        [
            "CONNECT github.com:443".to_string(),
            format!("{RELEASES}/latest/download/aitp-manifest.json"),
            "CONNECT github.com:443".to_string(),
            format!("{RELEASES}/latest/download/aitp-manifest.json.minisig"),
            "CONNECT github.com:443".to_string(),
            format!("{RELEASES}/download/v{next}/{}", asset_name()),
            "CONNECT release-assets.githubusercontent.com:443".to_string(),
            "/asset?sig=1".to_string(),
        ],
        "{text}"
    );
    assert!(
        text.contains(&format!("Signed by: key {}", key_id_text(&key))),
        "{text}"
    );
    #[cfg(not(windows))]
    {
        assert!(text.contains(&format!("Updated: aitp {next}")), "{text}");
        assert_eq!(snapshot(&sandbox.program), candidate);
    }
    #[cfg(windows)]
    {
        assert!(text.contains("Update staged"), "{text}");
        let status = sandbox
            .program
            .parent()
            .unwrap()
            .join(".aitp-update-status.txt");
        let deadline = Instant::now() + Duration::from_secs(120);
        let report = loop {
            let report = std::fs::read_to_string(&status).unwrap_or_default();
            let report = report.trim_start_matches('\u{feff}').trim().to_string();
            if report.starts_with("updated:") || report.starts_with("failed:") {
                break report;
            }
            assert!(Instant::now() < deadline, "helper still {report:?}");
            std::thread::sleep(Duration::from_millis(200));
        };
        assert!(report.starts_with("updated:"), "{report}");
        // The helper removes its script last; give it a moment.
        let deadline = Instant::now() + Duration::from_secs(30);
        while left_beside(&sandbox)
            .iter()
            .any(|name| name.ends_with(".ps1"))
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(snapshot(&sandbox.program), candidate);
    }
    // The previous program is kept as a backup; no candidate is left.
    let left = left_beside(&sandbox);
    let backups: Vec<_> = left
        .iter()
        .filter(|name| name.starts_with("aitp.bak-"))
        .collect();
    assert_eq!(backups.len(), 1, "{left:?}");
    let backup = sandbox.program.parent().unwrap().join(backups[0]);
    assert_eq!(snapshot(&backup), before);
    assert!(
        left.iter().all(|name| name.starts_with("aitp.bak-")
            || is_lock_file(name)
            || name == ".aitp-update-status.txt"),
        "{left:?}"
    );
    // (The backup is a copy of the test build, which may carry its build
    // path; only the output is checked here.)
    assert_eq!(
        foreign_name_in(&sandbox.outside_root(&text)),
        None,
        "{text}"
    );
}

/// minisign's key id text (upper-case hexadecimal, no leading zeros).
fn key_id_text(key: &ReleaseKey) -> String {
    format!("{:X}", u64::from_le_bytes(key.id))
}

/// A release whose program reports another version than its manifest is
/// not installed: the program is unchanged and the candidate removed.
#[test]
fn update_refuses_a_program_that_reports_another_version() {
    let sandbox = Sandbox::new();
    let key = ReleaseKey::generate();
    sandbox.trust(&[&key]);
    let before = snapshot(&sandbox.program);
    // The candidate reports this version; the manifest names the next.
    let candidate = candidate_program(&sandbox, env!("CARGO_PKG_VERSION"));
    let next = next_version();
    let (success, text, requests) = update_from(&sandbox, release_routes(&next, &candidate, &key));
    assert!(!success, "{text}");
    assert!(
        text.contains(&format!(
            "Downloading: https://github.com/2742zdz/AITP/releases/download/v{next}/"
        )),
        "{text}\n{requests:?}"
    );
    assert!(
        text.contains("downloaded binary did not report a AITP version"),
        "{text}"
    );
    assert_eq!(snapshot(&sandbox.program), before);
    let left = left_beside(&sandbox);
    assert!(left.iter().all(|name| is_lock_file(name)), "{left:?}");
    sandbox.assert_only_aitp_names();
}

/// Nothing is downloaded, staged or run unless the manifest carries a
/// valid signature by a key the program trusts: a missing signature, an
/// unknown key, a changed manifest, a manifest of another distribution
/// (correctly signed) and a release that republishes this version with
/// other content all stop after the manifest and its signature.
#[test]
fn update_installs_nothing_without_a_trusted_signature() {
    let key = ReleaseKey::generate();
    let stranger = ReleaseKey::generate();
    let next = next_version();
    let current = env!("CARGO_PKG_VERSION");
    let sha = "a".repeat(64);
    let size = 2 * 1024 * 1024;
    let manifest = release_manifest("aitp", &next, &sha, size);
    let mut changed = manifest.clone();
    let at = changed.len() - 4;
    changed[at] ^= 1;
    let other = release_manifest("other", &next, &sha, size);
    let same = release_manifest("aitp", current, &sha, size);
    let cases = [
        (
            "no signature",
            manifest.clone(),
            None,
            "has no signature (HTTP 404",
        ),
        (
            "unknown key",
            manifest.clone(),
            Some(stranger.sign(&manifest)),
            "which this program does not trust",
        ),
        (
            "changed manifest",
            changed,
            Some(key.sign(&manifest)),
            "does not verify with key",
        ),
        (
            "other distribution",
            other.clone(),
            Some(key.sign(&other)),
            "is for distribution \"other\", not \"aitp\"",
        ),
        (
            "same version, other content",
            same.clone(),
            Some(key.sign(&same)),
            "never replaced by other content of the same version",
        ),
    ];
    let mut trusting = None;
    for (name, manifest, signature, expected) in cases {
        let sandbox = Sandbox::new();
        match &trusting {
            None => trusting = Some(sandbox.trust(&[&key])),
            Some(program) => sandbox.install(program),
        }
        let before = snapshot(&sandbox.program);
        let mut routes = published(manifest, signature);
        // The asset exists: refusing it is the program's decision.
        let asset = asset_name();
        for version in [current, next.as_str()] {
            routes.insert(
                format!("{RELEASES}/download/v{version}/{asset}"),
                (200, String::new(), vec![0; size]),
            );
        }
        let (success, text, requests) = update_from(&sandbox, routes);
        assert!(!success, "{name}: {text}");
        assert!(text.contains(expected), "{name}: {text}");
        assert!(!text.contains("Downloading:"), "{name}: {text}");
        assert!(
            requests
                .iter()
                .all(|request| request.starts_with("CONNECT ") || request.contains("aitp-manifest")),
            "{name}: {requests:?}"
        );
        assert_eq!(snapshot(&sandbox.program), before, "{name}");
        let left = left_beside(&sandbox);
        assert!(
            left.iter().all(|name| is_lock_file(name)),
            "{name}: {left:?}"
        );
    }
}

/// The recovery key is trusted like the primary key: a release it signed
/// is read (here an older one, which is not installed).
#[test]
fn update_trusts_the_recovery_key() {
    let primary = ReleaseKey::generate();
    let recovery = ReleaseKey::generate();
    let sandbox = Sandbox::new();
    sandbox.trust(&[&primary, &recovery]);
    let manifest = release_manifest("aitp", "0.0.1", &"a".repeat(64), 2 * 1024 * 1024);
    let signature = recovery.sign(&manifest);
    let (success, text, requests) = update_from(&sandbox, published(manifest, Some(signature)));
    assert!(success, "{text}\n{requests:?}");
    assert!(
        text.contains(&format!("Signed by: key {}", key_id_text(&recovery))),
        "{text}"
    );
    assert!(text.contains("(remote aitp 0.0.1)"), "{text}");
    assert!(!text.contains("Downloading:"), "{text}");
}

/// The test helpers that read the brand source and edit program copies.
#[test]
fn test_helpers_read_keys_and_versions_exactly() {
    let source = r#"
        signing_keys: &[
            // primary // with "quotes" ] and brackets
            "RWT//////////+a", // trailing
            "RWQb",
        ],
        #[cfg(test)]
        signing_keys: &["ignored"]
    "#;
    assert_eq!(signing_keys_in(source), ["RWT//////////+a", "RWQb"]);
    for (version, next) in [
        ("0.1.0", "0.1.1"),
        ("0.1.9", "0.2.0"),
        ("1.9.9", "2.0.0"),
        ("0.10.99", "0.11.10"),
        ("3.4.5", "3.4.6"),
    ] {
        assert_eq!(next_version_after(version), next, "{version}");
    }
    let mut program = b"0.1.0 x10.1.0 0.1.00 a0.1.0b 0.1.0".to_vec();
    replace_version(&mut program, "0.1.0", "0.1.1");
    assert_eq!(program, b"0.1.1 x10.1.0 0.1.00 a0.1.1b 0.1.1");
    // Only packed occurrences: all of them.
    let mut program = b"x10.1.0 0.1.00".to_vec();
    replace_version(&mut program, "0.1.0", "0.1.1");
    assert_eq!(program, b"x10.1.1 0.1.10");
    // Everywhere: standalone and packed occurrences alike.
    let mut program = b"0.1.0 x10.1.0".to_vec();
    replace_version_in(&mut program, "0.1.0", "0.1.1", true);
    assert_eq!(program, b"0.1.1 x10.1.1");
    let mut program = b"aaa KEYKEY bbb".to_vec();
    replace_bytes(&mut program, b"KEYKEY", b"NEWKEY", 1);
    assert_eq!(program, b"aaa NEWKEY bbb");
}

/// A sandbox whose shell selects a separate Claude and a separate Codex
/// environment (`CLAUDE_CONFIG_DIR` and `CODEX_HOME` both set), both
/// initialized and not started.
struct BothEnvironments {
    sandbox: Sandbox,
    claude_dir: PathBuf,
    codex_dir: PathBuf,
}

impl BothEnvironments {
    fn new() -> Self {
        let sandbox = Sandbox::new();
        let claude_dir = sandbox.root.join("claude-config");
        let codex_dir = sandbox.root.join("codex-home");
        std::fs::create_dir_all(&claude_dir).unwrap();
        std::fs::create_dir_all(&codex_dir).unwrap();
        let both = Self {
            sandbox,
            claude_dir,
            codex_dir,
        };
        let gateway = "http://127.0.0.1:9";
        for (command, key) in [
            ("init", "TEST_ONLY_AITP_CLAUDE_KEY"),
            ("init-codex", "TEST_ONLY_AITP_CODEX_KEY"),
        ] {
            let (success, text) = both.output(&[command, "--base-url", gateway, "--api-key", key]);
            assert!(success, "aitp {command} failed:\n{text}");
        }
        both
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = self.sandbox.command(args);
        command
            .env("CLAUDE_CONFIG_DIR", &self.claude_dir)
            .env("CODEX_HOME", &self.codex_dir);
        command
    }

    fn output(&self, args: &[&str]) -> (bool, String) {
        self.sandbox.output(&mut self.command(args))
    }

    /// The isolated environment directory created for `product`.
    fn environment(&self, product: &str) -> PathBuf {
        let environments = self.sandbox.home.join(".aitp/environments");
        let mut found = std::fs::read_dir(&environments)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(&format!("{product}-")))
            })
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1, "{found:?}");
        found.remove(0)
    }
}

/// Status and stop are run once in each selected environment instead of
/// failing as ambiguous; commands that cannot run twice still ask for a
/// choice and name the variables and copyable selectors.
#[test]
fn both_selected_environments_run_service_commands_in_each() {
    let both = BothEnvironments::new();
    let claude = both.environment("claude");
    let codex = both.environment("codex");

    let (success, status) = both.output(&["status"]);
    assert!(success, "{status}");
    let claude_header = status
        .find("== Claude environment: aitp --environment claude status ==")
        .expect(&status);
    let codex_header = status
        .find("== Codex environment: aitp --environment codex status ==")
        .expect(&status);
    assert!(claude_header < codex_header, "{status}");
    let configs = status
        .lines()
        .filter_map(|line| line.strip_prefix("config: "))
        .map(|path| canonical(Path::new(path)))
        .collect::<Vec<_>>();
    assert_eq!(
        configs,
        [claude.join("config.json"), codex.join("config.json")],
        "{status}"
    );

    let (success, stop) = both.output(&["stop"]);
    assert!(success, "{stop}");
    assert!(
        stop.contains("== Codex environment: aitp --environment codex stop =="),
        "{stop}"
    );

    let (success, logs) = both.output(&["logs"]);
    assert!(!success, "{logs}");
    for expected in [
        "both Claude and Codex environments are selected",
        "CLAUDE_CONFIG_DIR=",
        "CODEX_HOME=",
        "aitp --environment claude logs\n",
        "aitp --environment codex logs\n",
    ] {
        assert!(logs.contains(expected), "{expected}: {logs}");
    }
    assert!(!logs.contains("== Claude environment"), "{logs}");
    both.sandbox.assert_only_aitp_names();
}

/// Kills the long-running foreground proxy when the test ends.
struct RunningProxy(std::process::Child);

impl Drop for RunningProxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Typing the foreground command while this environment's proxy already
/// serves its address reports that and succeeds; a pinned instance (as a
/// service manager starts it) still fails so the manager notices.
#[test]
fn foreground_proxy_reports_this_environments_running_proxy() {
    let both = BothEnvironments::new();
    let codex = both.environment("codex");
    let listen = read_json(&codex.join("config.json"))["listen"]
        .as_str()
        .unwrap()
        .to_string();
    let log = both.sandbox.root.join("foreground.log");
    let file = std::fs::File::create(&log).unwrap();
    let mut first = both.command(&["--environment", "codex"]);
    first.stdout(file.try_clone().unwrap()).stderr(file);
    let mut running = RunningProxy(first.spawn().unwrap());
    let address = listen.parse::<std::net::SocketAddr>().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err() {
        if let Some(status) = running.0.try_wait().unwrap() {
            panic!(
                "foreground proxy exited with {status}:\n{}",
                std::fs::read_to_string(&log).unwrap_or_default()
            );
        }
        assert!(
            Instant::now() < deadline,
            "proxy did not listen on {listen}:\n{}",
            std::fs::read_to_string(&log).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    for args in [
        &["--environment", "codex"][..],
        &["--environment", "codex", "-v"],
    ] {
        let (success, text) = both.output(args);
        assert!(success, "{args:?}: {text}");
        assert!(
            text.contains(&format!("already running at http://{listen}")),
            "{text}"
        );
        // Not started by `start`: show status, never suggest the service stop.
        assert!(
            text.contains("Status: aitp --environment codex status"),
            "{text}"
        );
        assert!(!text.contains("aitp --environment codex stop"), "{text}");
        assert_eq!(
            text.contains("This invocation did not change request logging."),
            args.contains(&"-v"),
            "{text}"
        );
    }

    let codex_text = codex.to_str().unwrap();
    let (success, text) = both.output(&["--instance-dir", codex_text]);
    assert!(!success, "{text}");
    assert!(
        text.contains(&format!("{listen} is already in use")),
        "{text}"
    );
    // Never a bare command: with both environments selected it acts on both.
    assert!(!text.contains("`aitp stop`"), "{text}");
    assert!(!text.contains("`aitp status`"), "{text}");
    assert!(text.contains("`aitp --instance-dir '"), "{text}");
    both.sandbox.assert_only_aitp_names();
}

/// A non-loopback address is refused before anything connects to it, even
/// when typed by a user (where a running proxy would be accepted).
#[test]
fn foreground_proxy_refuses_non_loopback_before_probing() {
    let both = BothEnvironments::new();
    let config_path = both.environment("codex").join("config.json");
    let mut config = read_json(&config_path);
    config["listen"] = serde_json::Value::from("192.0.2.1:9");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let (success, text) = both.output(&["--environment", "codex"]);
    assert!(!success, "{text}");
    assert!(text.contains("loopback-only"), "{text}");
    both.sandbox.assert_only_aitp_names();
}

/// Provider profiles through the real program: `init` dedupe by one-click
/// slot, `provider` / `profile` commands, the projection into config.json,
/// locked writers, private files, and (Linux, background process) a switch
/// applied by restarting the proxy, checked on the wire.
mod profiles {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::io::BufRead;

    const URL_A: &str = "http://127.0.0.1:9/a";
    const URL_B: &str = "http://127.0.0.1:9/b";

    impl Sandbox {
        /// Exit code and all output.
        fn exit(&self, args: &[&str]) -> (Option<i32>, String) {
            let log = self.root.join(format!("exit-{}.log", std::process::id()));
            let file = std::fs::File::create(&log).unwrap();
            let mut command = self.command(args);
            command.stdout(file.try_clone().unwrap()).stderr(file);
            let status = wait_bounded(&mut command);
            let text = String::from_utf8_lossy(&std::fs::read(&log).unwrap()).into_owned();
            std::fs::remove_file(&log).unwrap();
            self.printed.lock().unwrap().push(text.clone());
            (status.code(), text)
        }

        fn aitp_dir(&self) -> PathBuf {
            self.home.join(".aitp")
        }

        fn config(&self) -> serde_json::Value {
            read_json(&self.aitp_dir().join("config.json"))
        }

        fn store(&self) -> serde_json::Value {
            read_json(&self.aitp_dir().join("providers.json"))
        }

        fn token(&self) -> String {
            read_json(&self.home.join(".claude/settings.json"))["env"]["CLAUDE_CODE_OAUTH_TOKEN"]
                .as_str()
                .unwrap()
                .to_string()
        }

        fn init(&self, url: &str, key: &str) -> String {
            self.run(&["init", "--base-url", url, "--api-key", key])
        }
    }

    /// config.json's Claude route is exactly the store's active provider.
    fn assert_projection(sandbox: &Sandbox) {
        let store = sandbox.store();
        let config = sandbox.config();
        let active = store["active"]["claude"].as_str().unwrap();
        let profile = store["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|profile| profile["id"] == active)
            .unwrap();
        let provider = store["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["id"] == profile["tiers"]["default"]["provider"])
            .unwrap();
        assert_eq!(
            config["providers"]["claude"]["base_url"],
            provider["base_url"]
        );
        assert_eq!(
            config["providers"]["claude"]["api_key"],
            provider["credential"]
        );
        assert_eq!(
            store["last_projection"]["claude"],
            config["providers"]["claude"]
        );
        assert!(!sandbox.aitp_dir().join("providers.journal.json").exists());
    }

    #[test]
    fn init_rerun_same_slot_switches_back_and_prints_name() {
        let sandbox = Sandbox::new();
        let text = sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        assert!(
            text.contains("已在磁盘选中 127.0.0.1:9（revision 1）；代理未运行"),
            "{text}"
        );
        // The management hint exists only with the `ui` feature.
        assert_eq!(
            text.contains("管理服务商：运行 aitp ui"),
            cfg!(feature = "ui"),
            "{text}"
        );
        if !cfg!(feature = "ui") {
            assert!(!text.contains("管理服务商"), "{text}");
        }
        let secret = sandbox.token();
        assert!(secret.starts_with("aitp-local-"), "{secret}");
        sandbox.init(URL_B, "TEST_ONLY_KEY_B1");
        let text = sandbox.run(&[
            "init",
            "--base-url",
            URL_A,
            "--api-key",
            "TEST_ONLY_KEY_A2",
            "--brief",
        ]);
        // The result line also with --brief; the hint only without it.
        assert!(
            text.contains("已在磁盘选中 127.0.0.1:9（revision 3）"),
            "{text}"
        );
        assert!(!text.contains("管理服务商"), "{text}");
        let store = sandbox.store();
        let providers = store["providers"].as_array().unwrap();
        assert_eq!(providers.len(), 2, "{store}");
        assert_eq!(providers[0]["credential"], "TEST_ONLY_KEY_A2");
        assert_eq!(providers[0]["source"]["slot"], URL_A);
        assert_eq!(providers[1]["name"], "127.0.0.1:9 (2)");
        // The local secret never changes.
        assert_eq!(sandbox.token(), secret);
        assert_projection(&sandbox);
        let list = sandbox.run(&["profile", "list"]);
        assert!(list.contains("* c_"), "{list}");
        assert!(!list.contains("TEST_ONLY_KEY"), "{list}");
        let list = sandbox.run(&["provider", "list", "--json"]);
        assert!(!list.contains("TEST_ONLY_KEY_A2"), "{list}");
        assert!(list.contains("****Y_A2"), "{list}");
        // A short key is masked completely.
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "kq7z",
            "--name",
            "short",
        ]);
        let list = sandbox.run(&["provider", "list"]);
        assert!(!list.contains("kq7z"), "{list}");
        // The local secret is never accepted as a provider key.
        let (code, text) = sandbox.exit(&["init", "--base-url", URL_A, "--api-key", &secret]);
        assert_eq!(code, Some(2), "{text}");
        // Nor another local proxy program's, nor any as the Codex key; the
        // value is never repeated.
        let other = format!("other-local-{}", "A".repeat(43));
        let (code, text) = sandbox.exit(&["init", "--base-url", URL_A, "--api-key", &other]);
        assert_eq!(code, Some(2), "{text}");
        assert!(text.contains("the local secret of other"), "{text}");
        assert!(!text.contains(&other), "{text}");
        for key in [&secret, &other] {
            let (code, text) = sandbox.exit(&["init-codex", URL_A, key]);
            assert_eq!(code, Some(1), "{text}");
            assert!(text.contains("local secret"), "{text}");
            assert!(!text.contains(key.as_str()), "{text}");
        }
        assert_eq!(sandbox.token(), secret);
        sandbox.assert_only_aitp_names();
    }

    #[test]
    fn official_requires_egress_and_rejects_auth_override() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let add = |extra: &[&str]| {
            let mut args = vec!["provider", "add", "--api-key", "TEST_ONLY_SETUP_TOKEN"];
            args.extend_from_slice(extra);
            sandbox.exit(&args)
        };
        for extra in [
            &["--template", "official"][..],
            &[
                "--template",
                "official",
                "--egress",
                "direct",
                "--auth",
                "bearer",
            ],
            &[
                "--template",
                "official",
                "--egress",
                "direct",
                "--base-url",
                URL_B,
            ],
            &["--base-url", URL_B, "--auth", "setup-token"],
            &["--base-url", URL_B, "--egress", "socks5://127.0.0.1:1"],
            &["--base-url", URL_B, "--name", "127.0.0.1:9"],
        ] {
            let (code, text) = add(extra);
            assert_eq!(code, Some(2), "{extra:?}: {text}");
        }
        let listen = sandbox.config()["listen"].as_str().unwrap().to_string();
        let (code, text) = add(&["--base-url", URL_B, "--egress", &format!("http://{listen}")]);
        assert_eq!(code, Some(2), "{text}");
        // A mistyped option never echoes its value.
        let (code, text) = add(&["--api-key=TEST_ONLY_ECHOED_KEY"]);
        assert_eq!(code, Some(1), "{text}");
        assert!(!text.contains("ECHOED"), "{text}");
        let (code, text) = add(&["--template", "official", "--egress", "direct"]);
        assert_eq!(code, Some(0), "{text}");
        let store = sandbox.store();
        let official = &store["providers"][1];
        assert_eq!(official["template"], "official");
        assert_eq!(official["auth_style"], "setup_token");
        assert_eq!(official["base_url"], "https://api.anthropic.com");
        assert_eq!(official["egress"]["mode"], "direct");
        // A hand-edited store breaking the rule is refused by every reader.
        let path = sandbox.aitp_dir().join("providers.json");
        let mut edited = store.clone();
        edited["providers"][1]["auth_style"] = "bearer".into();
        std::fs::write(&path, serde_json::to_vec_pretty(&edited).unwrap()).unwrap();
        let (code, text) = sandbox.exit(&["provider", "list"]);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("corrupt"), "{text}");
    }

    #[test]
    fn projection_never_touches_top_level_or_codex() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        sandbox.run(&[
            "init-codex",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_CODEX",
        ]);
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        let before = sandbox.config();
        let text = sandbox.run(&["profile", "use", "B"]);
        assert!(text.contains("已在磁盘选中 B"), "{text}");
        let after = sandbox.config();
        let (mut before_rest, mut after_rest) = (before.clone(), after.clone());
        before_rest["providers"]["claude"] = serde_json::Value::Null;
        after_rest["providers"]["claude"] = serde_json::Value::Null;
        assert_eq!(before_rest, after_rest);
        assert_eq!(after["providers"]["claude"]["api_key"], "TEST_ONLY_KEY_B1");
        assert_projection(&sandbox);
        // Already active: no commit.
        let revision = sandbox.store()["revision"].clone();
        let text = sandbox.run(&["profile", "use", "b"]);
        assert!(text.contains("B 已在磁盘选中"), "{text}");
        assert_eq!(sandbox.store()["revision"], revision);
        // provider rm refuses the active provider, then removes another.
        let (code, text) = sandbox.exit(&["provider", "rm", "B"]);
        assert_eq!(code, Some(2), "{text}");
        sandbox.run(&["profile", "use", "127.0.0.1:9"]);
        sandbox.run(&["provider", "rm", "B"]);
        assert_eq!(sandbox.store()["providers"].as_array().unwrap().len(), 1);
        assert_projection(&sandbox);
    }

    /// Stage 3 model mapping on the command line, without a proxy: `profile
    /// edit` saves (schema 2, "saved only"), `--reset` goes back to the
    /// schema 1 bytes, validation exits 2, lists and doctor show the tiers;
    /// a profile with a tier on another provider (hand-edited) is enabled
    /// only with `--yes`, never by a non-interactive `init`.
    #[test]
    fn profile_edit_and_cross_provider_confirmation() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let a = "127.0.0.1:9";
        let schema1 = std::fs::read(sandbox.aitp_dir().join("providers.json")).unwrap();
        let text = sandbox.run(&["profile", "edit", a, "--opus", "glm-5"]);
        assert!(text.contains("仅保存"), "{text}");
        let store = sandbox.store();
        assert_eq!(store["schema"], 2, "{store}");
        assert_eq!(store["profiles"][0]["passthrough"], true);
        assert_eq!(store["profiles"][0]["tiers"]["opus"]["model"], "glm-5");
        let text = sandbox.run(&["profile", "edit", a, "--opus", "glm-5"]);
        assert!(text.contains("未改变"), "{text}");
        let (code, text) = sandbox.exit(&["profile", "edit", a, "--opus", " glm-5"]);
        assert_eq!(code, Some(2), "{text}");
        let (code, text) = sandbox.exit(&["profile", "edit", a, "--default", "inherit"]);
        assert_eq!(code, Some(2), "{text}");
        let (code, text) = sandbox.exit(&["profile", "edit", "nobody", "--opus", "x"]);
        assert_eq!(code, Some(2), "{text}");
        let profiles: serde_json::Value =
            serde_json::from_str(&sandbox.run(&["profile", "list", "--json"])).unwrap();
        let row = &profiles["profiles"][0];
        assert_eq!(row["passthrough"], true);
        assert_eq!(row["tiers"]["opus"]["model"], "glm-5");
        assert_eq!(row["tiers"]["opus"]["override"], true);
        assert_eq!(row["tiers"]["sonnet"]["model"], serde_json::Value::Null);
        assert_eq!(row["preview"][0]["model"], "claude-opus-5-5");
        assert_eq!(row["preview"][0]["sent"], "glm-5");
        assert_eq!(row["preview"][1]["sent"], "claude-sonnet-5-5");
        let providers: serde_json::Value =
            serde_json::from_str(&sandbox.run(&["provider", "list", "--json"])).unwrap();
        assert_eq!(
            providers["providers"][0]["tiers"].as_array().unwrap().len(),
            5
        );
        let text = sandbox.run(&["profile", "list"]);
        assert!(text.contains("Opus: 127.0.0.1:9"), "{text}");
        let (_, text) = sandbox.exit(&["doctor"]);
        assert!(text.contains("schema 2 on disk"), "{text}");
        assert!(
            text.contains("schema 2 is needed by: 127.0.0.1:9"),
            "{text}"
        );
        sandbox.run(&["profile", "edit", a, "--passthrough", "off"]);
        assert_eq!(sandbox.store()["profiles"][0]["passthrough"], false);
        let text = sandbox.run(&["profile", "edit", a, "--reset"]);
        assert!(text.contains("仅保存"), "{text}");
        let store = sandbox.store();
        assert_eq!(store["schema"], 1);
        assert!(store["profiles"][0].get("passthrough").is_none());
        // The same layout as before the edits (only the revision moved).
        let reset = std::fs::read(sandbox.aitp_dir().join("providers.json")).unwrap();
        let strip = |bytes: &[u8]| {
            let mut value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            value["revision"] = 0.into();
            value
        };
        assert_eq!(strip(&reset), strip(&schema1));

        // A tier on another provider (only a hand-edited store has one).
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        let path = sandbox.aitp_dir().join("providers.json");
        let mut store = sandbox.store();
        let b_id = store["providers"][1]["id"].as_str().unwrap().to_string();
        store["schema"] = 2.into();
        for profile in store["profiles"].as_array_mut().unwrap() {
            profile["passthrough"] = true.into();
        }
        store["profiles"][0]["tiers"]["haiku"] =
            serde_json::json!({"provider": b_id, "model": "kimi-x"});
        std::fs::write(&path, serde_json::to_vec_pretty(&store).unwrap()).unwrap();
        // Enabling it needs a confirmation; without a terminal the choice
        // stays and the command is printed.
        sandbox.run(&["profile", "use", "B"]);
        let (code, text) = sandbox.exit(&["profile", "use", a]);
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("保持当前选择"), "{text}");
        assert!(text.contains("--yes"), "{text}");
        assert!(text.contains("Haiku: B"), "{text}");
        let b_profile = sandbox.store()["profiles"][1]["id"].clone();
        assert_eq!(sandbox.store()["active"]["claude"], b_profile);
        // A non-interactive init of A's slot keeps the choice too (the key
        // is still updated).
        let text = sandbox.init(URL_A, "TEST_ONLY_KEY_A2");
        assert!(text.contains("init 不会启用它"), "{text}");
        let store = sandbox.store();
        assert_eq!(store["active"]["claude"], b_profile);
        assert_eq!(store["providers"][0]["credential"], "TEST_ONLY_KEY_A2");
        // config.json follows the kept choice (B), not the init arguments.
        let config = sandbox.config();
        assert_eq!(config["providers"]["claude"]["base_url"], URL_B);
        assert_eq!(config["providers"]["claude"]["api_key"], "TEST_ONLY_KEY_B1");
        // The default route stays (neither the skipped slot's new key nor B).
        assert_eq!(config["base_url"], URL_A);
        assert_eq!(config["api_key"], "TEST_ONLY_KEY_A1");
        assert_projection(&sandbox);
        let (_, text) = sandbox.exit(&["doctor"]);
        assert!(!text.contains("检测到本版本之外的修改"), "{text}");
        let text = sandbox.run(&["profile", "use", a, "--yes"]);
        assert!(text.contains(&format!("已在磁盘选中 {a}")), "{text}");
        // A restored store (another local secret than the settings hold)
        // whose active profile is the cross one: adopting it enables that
        // profile, so it needs the confirmation too.
        let mut restored = sandbox.store();
        restored["local_secret"] = format!("aitp-local-{}", "R".repeat(43)).into();
        std::fs::write(&path, serde_json::to_vec_pretty(&restored).unwrap()).unwrap();
        let (code, text) = sandbox.exit(&["profile", "use", a, "--adopt-restored"]);
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("--adopt-restored --yes"), "{text}");
        let text = sandbox.run(&["profile", "use", a, "--adopt-restored", "--yes"]);
        assert!(
            text.contains("adopted the restored providers.json"),
            "{text}"
        );
        // Its tier on B is never removed by inherit, B is in use, and a
        // reset moves Haiku back to A (confirmed).
        let (code, text) = sandbox.exit(&["profile", "edit", a, "--haiku", "inherit"]);
        assert_eq!(code, Some(2), "{text}");
        let (code, text) = sandbox.exit(&["provider", "rm", "B"]);
        assert_eq!(code, Some(2), "{text}");
        let (code, text) = sandbox.exit(&["profile", "edit", a, "--reset"]);
        assert_eq!(code, Some(3), "{text}");
        assert_eq!(sandbox.store()["schema"], 2);
        sandbox.run(&["profile", "edit", a, "--reset", "--yes"]);
        assert_eq!(sandbox.store()["schema"], 1);
        sandbox.run(&["provider", "rm", "B"]);
        sandbox.assert_only_aitp_names();
    }

    /// Writes `change`d providers.json (a hand edit; no proxy, so no floor).
    fn hand_edit(sandbox: &Sandbox, change: impl FnOnce(&mut serde_json::Value)) {
        let mut store = sandbox.store();
        change(&mut store);
        std::fs::write(
            sandbox.aitp_dir().join("providers.json"),
            serde_json::to_vec_pretty(&store).unwrap(),
        )
        .unwrap();
    }

    /// A one-click A whose profile also sends Haiku to B (hand-edited:
    /// nothing creates such a profile), and B.
    fn cross_slot(sandbox: &Sandbox, haiku_model: serde_json::Value, passthrough: bool) {
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        hand_edit(sandbox, |store| {
            let b = store["providers"][1]["id"].clone();
            store["schema"] = 2.into();
            for profile in store["profiles"].as_array_mut().unwrap() {
                profile["passthrough"] = true.into();
            }
            store["profiles"][0]["passthrough"] = passthrough.into();
            store["profiles"][0]["tiers"]["haiku"] =
                serde_json::json!({"provider": b, "model": haiku_model});
        });
    }

    /// Review of 3b-1 (B1): in strict mode a tier without a model is refused
    /// locally; making it forward (`--passthrough on`, or a model, even a
    /// family name) sends that traffic to B, so it needs `--yes`; without
    /// it nothing is committed.
    #[test]
    fn strict_refused_tier_starting_to_forward_needs_yes() {
        let sandbox = Sandbox::new();
        cross_slot(&sandbox, serde_json::Value::Null, false);
        let a = "127.0.0.1:9";
        let path = sandbox.aitp_dir().join("providers.json");
        for args in [
            &["profile", "edit", a, "--passthrough", "on"][..],
            &["profile", "edit", a, "--haiku", "claude-sonnet-5-5"],
        ] {
            let before = std::fs::read(&path).unwrap();
            let (code, text) = sandbox.exit(args);
            assert_eq!(code, Some(3), "{args:?}: {text}");
            assert!(text.contains("保持当前选择"), "{text}");
            assert_eq!(std::fs::read(&path).unwrap(), before, "{args:?}");
        }
        let text = sandbox.run(&["profile", "edit", a, "--passthrough", "on", "--yes"]);
        assert!(text.contains("仅保存"), "{text}");
        assert_eq!(sandbox.store()["profiles"][0]["passthrough"], true);
    }

    /// Review of 3b-1 (B2): the official provider is active; `init` for a
    /// slot whose profile is cross-provider keeps that choice. config.json
    /// keeps its default route (never the setup token, never the skipped
    /// slot's new key) and names the official provider as the Claude route.
    #[test]
    fn init_that_keeps_an_official_choice_never_moves_the_default_route() {
        let sandbox = Sandbox::new();
        cross_slot(&sandbox, "kimi-x".into(), true);
        sandbox.run(&[
            "provider",
            "add",
            "--template",
            "official",
            "--egress",
            "direct",
            "--api-key",
            "TEST_ONLY_SETUP_TOKEN",
            "--use",
        ]);
        let before = sandbox.config();
        let text = sandbox.init(URL_A, "TEST_ONLY_KEY_A2");
        assert!(text.contains("init 不会启用它"), "{text}");
        let config = sandbox.config();
        assert_eq!(config["base_url"], before["base_url"]);
        assert_eq!(config["api_key"], before["api_key"]);
        assert_eq!(config["api_key"], "TEST_ONLY_KEY_A1");
        assert_eq!(
            config["providers"]["claude"]["api_key"],
            "TEST_ONLY_SETUP_TOKEN"
        );
        assert_eq!(
            config["providers"]["claude"]["base_url"],
            "https://api.anthropic.com"
        );
        assert!(config["providers"]["codex"].is_null());
        assert_projection(&sandbox);
        // The slot's key still moved.
        assert_eq!(
            sandbox.store()["providers"][0]["credential"],
            "TEST_ONLY_KEY_A2"
        );
    }

    /// Review of 3b-1 (S4): every argument error of `profile edit` exits 2
    /// and changes nothing.
    #[test]
    fn profile_edit_argument_errors_exit_2() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let a = "127.0.0.1:9";
        let path = sandbox.aitp_dir().join("providers.json");
        let before = std::fs::read(&path).unwrap();
        for args in [
            &["profile", "edit", a, "--passthrough", "invalid"][..],
            &["profile", "edit", a, "--reset", "--opus", "x"],
            &["profile", "edit", a, "--opus"],
            &["profile", "edit", a, "--opus", "--reset"],
            &["profile", "edit", a, "--opus", "x", "--opus", "y"],
            &["profile", "edit", a],
            &["profile", "edit", a, "--default", "inherit"],
            &["profile", "edit", a, "--opus", " x"],
        ] {
            let (code, text) = sandbox.exit(args);
            assert_eq!(code, Some(2), "{args:?}: {text}");
            assert_eq!(std::fs::read(&path).unwrap(), before, "{args:?}");
        }
        // Other commands keep their parse errors.
        let (code, _) = sandbox.exit(&["profile", "use"]);
        assert_eq!(code, Some(1));
    }

    /// Review of 3b-1 (S5): adopting a restored store whose active profile
    /// is cross-provider needs `--yes` first; a refused run leaves the
    /// pending journal where it is, and the confirmed one sets it aside.
    #[test]
    fn a_refused_adoption_keeps_the_journal() {
        let sandbox = Sandbox::new();
        cross_slot(&sandbox, "kimi-x".into(), true);
        let a = "127.0.0.1:9";
        hand_edit(&sandbox, |store| {
            store["local_secret"] = format!("aitp-local-{}", "R".repeat(43)).into();
        });
        let journal = sandbox.aitp_dir().join("providers.journal.json");
        std::fs::write(&journal, b"{\"schema\":1}").unwrap();
        let (code, text) = sandbox.exit(&["profile", "use", a, "--adopt-restored"]);
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("未知"), "{text}");
        assert!(journal.exists());
        let text = sandbox.run(&["profile", "use", a, "--adopt-restored", "--yes"]);
        assert!(text.contains("set aside the journal"), "{text}");
        assert!(!journal.exists());
    }

    #[test]
    fn init_top_level_change_matches_017_and_is_never_official() {
        let sandbox = Sandbox::new();
        // Codex relies on the default route: init rewrites the top level
        // exactly as before (the selected Claude route).
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        assert_eq!(sandbox.config()["base_url"], URL_A);
        sandbox.init(URL_B, "TEST_ONLY_KEY_B1");
        assert_eq!(sandbox.config()["base_url"], URL_B);
        assert_eq!(sandbox.config()["api_key"], "TEST_ONLY_KEY_B1");
        sandbox.init(URL_B, "TEST_ONLY_KEY_B2");
        assert_eq!(sandbox.config()["api_key"], "TEST_ONLY_KEY_B2");
        // An official provider in use never reaches the top level.
        sandbox.run(&[
            "provider",
            "add",
            "--template",
            "official",
            "--egress",
            "direct",
            "--api-key",
            "TEST_ONLY_SETUP_TOKEN",
            "--use",
        ]);
        let config = sandbox.config();
        assert_eq!(config["api_key"], "TEST_ONLY_KEY_B2", "{config}");
        assert_eq!(
            config["providers"]["claude"]["api_key"],
            "TEST_ONLY_SETUP_TOKEN"
        );
        sandbox.init(URL_A, "TEST_ONLY_KEY_A3");
        let config = sandbox.config();
        assert_eq!(config["api_key"], "TEST_ONLY_KEY_A3");
        assert_ne!(config["base_url"], "https://api.anthropic.com");
        assert!(
            !config.to_string().contains("TEST_ONLY_SETUP_TOKEN")
                || config["providers"]["claude"]["api_key"] == "TEST_ONLY_SETUP_TOKEN"
        );
        assert_projection(&sandbox);
    }

    /// A Codex-only setup gets its first Claude provider from `provider
    /// add`, which also points Claude Code at the proxy with a new secret.
    #[test]
    fn codex_only_setup_adds_its_first_claude_provider() {
        let sandbox = Sandbox::new();
        sandbox.run(&[
            "init-codex",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_CODEX",
        ]);
        let codex = sandbox.config()["providers"]["codex"].clone();
        let text = sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_A,
            "--api-key",
            "TEST_ONLY_KEY_A1",
            "--name",
            "A",
            "--use",
        ]);
        assert!(text.contains("已在磁盘选中 A"), "{text}");
        assert!(sandbox.token().starts_with("aitp-local-"));
        assert_eq!(sandbox.config()["providers"]["codex"], codex);
        assert_projection(&sandbox);
    }

    /// Review round 2, item 10: adding a provider without `--use` never
    /// touches a Claude Code configuration that points elsewhere.
    #[test]
    fn adding_without_use_leaves_the_claude_settings_alone() {
        let sandbox = Sandbox::new();
        sandbox.run(&[
            "init-codex",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_CODEX",
        ]);
        let claude = sandbox.home.join(".claude");
        std::fs::create_dir_all(&claude).unwrap();
        let settings = br#"{"env":{"ANTHROPIC_BASE_URL":"https://other.example","ANTHROPIC_AUTH_TOKEN":"TEST_ONLY_OTHER"}}"#;
        std::fs::write(claude.join("settings.json"), settings).unwrap();
        std::fs::write(sandbox.home.join(".claude.json"), b"{}").unwrap();
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_A,
            "--api-key",
            "TEST_ONLY_KEY_A1",
            "--name",
            "A",
        ]);
        assert_eq!(
            std::fs::read(claude.join("settings.json")).unwrap(),
            settings
        );
        assert_eq!(
            std::fs::read(sandbox.home.join(".claude.json")).unwrap(),
            b"{}"
        );
        let store = sandbox.store();
        assert!(
            store["local_secret"]
                .as_str()
                .unwrap()
                .starts_with("aitp-local-")
        );
        assert!(store["active"]["claude"].is_null());
    }

    /// Review round 3, item 2: the managed start (`aitp start`) also
    /// recovers the store before it reads config.json.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_managed_start_recovers_before_reading_the_config() {
        let gateway = gateway("A");
        let sandbox = Sandbox::new();
        sandbox.init(&gateway.url, "TEST_ONLY_KEY_A1");
        let config_path = sandbox.aitp_dir().join("config.json");
        let config_bytes = std::fs::read(&config_path).unwrap();
        interrupt_first_init(&sandbox);
        let _background = Background(&sandbox);
        sandbox.run_managed(&["start"]);
        assert_eq!(std::fs::read(&config_path).unwrap(), config_bytes);
        assert!(!sandbox.aitp_dir().join("providers.journal.json").exists());
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
    }

    /// The state of a first init interrupted after the store write: the
    /// journal names the config.json it was about to write, which is gone.
    #[cfg(target_os = "linux")]
    fn interrupt_first_init(sandbox: &Sandbox) {
        use sha2::Digest;
        let dir = sandbox.aitp_dir();
        let config_path = dir.join("config.json");
        let config_bytes = std::fs::read(&config_path).unwrap();
        let store_bytes = std::fs::read(dir.join("providers.json")).unwrap();
        let store = sandbox.store();
        let hex = |bytes: &[u8]| {
            sha2::Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let journal = serde_json::json!({
            "schema": 1, "op": "init", "store_id": store["store_id"],
            "from_revision": 0, "target_revision": store["revision"],
            "from_store_sha256": null, "target_store_sha256": hex(&store_bytes),
            "config_prev_sha256": null,
            "config_target": serde_json::from_slice::<serde_json::Value>(&config_bytes).unwrap(),
            "settings_step": "none", "started_at": "t", "pid": 1,
        });
        std::fs::write(
            dir.join("providers.journal.json"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        std::fs::remove_file(&config_path).unwrap();
    }

    /// Review round 2, item 5: a first init interrupted after the store
    /// write (config.json not written yet) is finished by the proxy start,
    /// which recovers before it reads the configuration.
    #[test]
    fn the_proxy_start_recovers_before_reading_the_config() {
        use sha2::Digest;
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let dir = sandbox.aitp_dir();
        let config_path = dir.join("config.json");
        let config_bytes = std::fs::read(&config_path).unwrap();
        let store_bytes = std::fs::read(dir.join("providers.json")).unwrap();
        let store = sandbox.store();
        let hex = |bytes: &[u8]| {
            sha2::Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let journal = serde_json::json!({
            "schema": 1, "op": "init", "store_id": store["store_id"],
            "from_revision": 0, "target_revision": store["revision"],
            "from_store_sha256": null, "target_store_sha256": hex(&store_bytes),
            "config_prev_sha256": null,
            "config_target": serde_json::from_slice::<serde_json::Value>(&config_bytes).unwrap(),
            "settings_step": "none", "started_at": "t", "pid": 1,
        });
        std::fs::write(
            dir.join("providers.journal.json"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        std::fs::remove_file(&config_path).unwrap();
        let mut proxy = sandbox.command(&[]);
        proxy.stdout(Stdio::null()).stderr(Stdio::null());
        let mut proxy = proxy.spawn().unwrap();
        // Recovery writes config.json, then removes the journal: the proxy
        // is stopped only once both are done (or at the deadline).
        let journal_path = dir.join("providers.journal.json");
        let deadline = Instant::now() + Duration::from_secs(20);
        while (!config_path.exists() || journal_path.exists()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = proxy.kill();
        let _ = proxy.wait();
        assert_eq!(std::fs::read(&config_path).unwrap(), config_bytes);
        assert!(!dir.join("providers.journal.json").exists());
    }

    /// Review round 2, item 6: a pending reconcile refuses the config
    /// writers (exit 3), and an explicit init repairs it even when
    /// config.json is truncated.
    #[test]
    fn init_repairs_a_pending_reconcile_with_a_truncated_config() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let dir = sandbox.aitp_dir();
        std::fs::write(dir.join("providers.journal.json.reconcile"), b"").unwrap();
        for args in [&["upstream-proxy", "direct"][..], &["profile", "list"][..]] {
            let (code, text) = sandbox.exit(args);
            if args[0] == "profile" {
                assert_eq!(code, Some(0), "read-only: {text}");
            } else {
                assert_eq!(code, Some(3), "{args:?}: {text}");
                assert!(text.contains("init"), "{text}");
            }
        }
        let config = dir.join("config.json");
        let bytes = std::fs::read(&config).unwrap();
        std::fs::write(&config, &bytes[..bytes.len() / 2]).unwrap();
        let text = sandbox.init(URL_A, "TEST_ONLY_KEY_A2");
        assert!(text.contains("已在磁盘选中"), "{text}");
        assert!(!dir.join("providers.journal.json.reconcile").exists());
        assert_eq!(
            sandbox.config()["providers"]["claude"]["api_key"],
            "TEST_ONLY_KEY_A2"
        );
        sandbox.run(&["upstream-proxy", "direct"]);
    }

    /// Review round 2, item 7: an operation recovery cannot finish yet (its
    /// settings are not reachable) is never overwritten by another writer.
    #[test]
    fn writers_refuse_while_a_journal_is_pending() {
        use sha2::Digest;
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let dir = sandbox.aitp_dir();
        let config_bytes = std::fs::read(dir.join("config.json")).unwrap();
        let store_bytes = std::fs::read(dir.join("providers.json")).unwrap();
        let store = sandbox.store();
        let hex = |bytes: &[u8]| {
            sha2::Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let journal = serde_json::json!({
            "schema": 1, "op": "init", "store_id": store["store_id"],
            "from_revision": 0, "target_revision": store["revision"],
            "from_store_sha256": null, "target_store_sha256": hex(&store_bytes),
            "config_prev_sha256": hex(&config_bytes),
            "config_target": serde_json::from_slice::<serde_json::Value>(&config_bytes).unwrap(),
            "settings_step": "write_local_secret",
            "settings_path": sandbox.root.join("unreachable/settings.json").to_string_lossy(),
            "started_at": "t", "pid": 1,
        });
        let journal_path = dir.join("providers.journal.json");
        let journal_bytes = serde_json::to_vec(&journal).unwrap();
        std::fs::write(&journal_path, &journal_bytes).unwrap();
        for args in [
            &["upstream-proxy", "direct"][..],
            &[
                "init-codex",
                "--base-url",
                URL_B,
                "--api-key",
                "TEST_ONLY_CODEX",
            ][..],
            &[
                "provider",
                "add",
                "--base-url",
                URL_B,
                "--api-key",
                "TEST_ONLY_KEY_B1",
            ][..],
            &["init", "--base-url", URL_A, "--api-key", "TEST_ONLY_KEY_A1"][..],
        ] {
            let (code, text) = sandbox.exit(args);
            assert_eq!(code, Some(3), "{args:?}: {text}");
            // The message names the target and the way out.
            assert!(text.contains("unreachable"), "{text}");
            assert!(
                text.contains("delete") && text.contains("providers.journal.json"),
                "{text}"
            );
            assert_eq!(
                std::fs::read(&journal_path).unwrap(),
                journal_bytes,
                "{args:?}"
            );
        }
    }

    /// Review round 3, item 3: on a Codex-only setup, `add A` then
    /// `add B --use` writes the Claude settings (the first activation).
    #[test]
    fn the_first_activation_writes_the_settings() {
        let sandbox = Sandbox::new();
        sandbox.run(&[
            "init-codex",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_CODEX",
        ]);
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_A,
            "--api-key",
            "TEST_ONLY_KEY_A1",
            "--name",
            "A",
        ]);
        assert!(!sandbox.home.join(".claude/settings.json").exists());
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
            "--use",
        ]);
        let secret = sandbox.store()["local_secret"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(sandbox.token(), secret);
        let settings = read_json(&sandbox.home.join(".claude/settings.json"));
        let listen = sandbox.config()["listen"].as_str().unwrap().to_string();
        assert_eq!(settings["env"]["https_proxy"], format!("http://{listen}"));
        assert_projection(&sandbox);
    }

    #[test]
    fn init_codex_and_upstream_proxy_preserve_projection_under_lock() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
            "--use",
        ]);
        let claude = sandbox.config()["providers"]["claude"].clone();
        sandbox.run(&[
            "init-codex",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_CODEX",
        ]);
        sandbox.run(&["upstream-proxy", "direct"]);
        let config = sandbox.config();
        assert_eq!(config["providers"]["claude"], claude);
        assert_eq!(config["upstream_proxy"], "direct");
        assert_projection(&sandbox);
    }

    #[test]
    fn concurrent_writers_lock_order() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        for round in 0..3 {
            let commands: Vec<Vec<&str>> = vec![
                vec![
                    "init-codex",
                    "--base-url",
                    URL_B,
                    "--api-key",
                    "TEST_ONLY_CODEX",
                ],
                vec![
                    "upstream-proxy",
                    if round % 2 == 0 { "direct" } else { "system" },
                ],
                vec!["profile", "use", "B"],
                vec!["profile", "use", "127.0.0.1:9"],
                vec!["init", "--base-url", URL_A, "--api-key", "TEST_ONLY_KEY_A1"],
            ];
            let mut children: Vec<_> = commands
                .iter()
                .map(|args| {
                    let mut command = sandbox.command(args);
                    command.stdout(Stdio::null()).stderr(Stdio::null());
                    (args.clone(), command.spawn().unwrap())
                })
                .collect();
            // The proxy startup takes the same locks (bounded); it runs in
            // the foreground and is stopped once the writers are done.
            let mut proxy = sandbox.command(&[]);
            proxy.stdout(Stdio::null()).stderr(Stdio::null());
            let mut proxy = proxy.spawn().unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            for (args, child) in &mut children {
                loop {
                    if let Some(status) = child.try_wait().unwrap() {
                        // `profile use` reports 3 when the foreground proxy
                        // (not the managed service) already listens.
                        let applied_elsewhere = args[0] == "profile" && status.code() == Some(3);
                        assert!(status.success() || applied_elsewhere, "{args:?}: {status}");
                        break;
                    }
                    assert!(Instant::now() < deadline, "{args:?} deadlocked");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            let _ = proxy.kill();
            let _ = proxy.wait();
            assert_projection(&sandbox);
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_files_and_unreadable_store() {
        use std::os::unix::fs::PermissionsExt;
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        sandbox.init(URL_B, "TEST_ONLY_KEY_B1");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let claude = sandbox.home.join(".claude");
        for path in [
            sandbox.aitp_dir().join("providers.json"),
            sandbox.aitp_dir().join("config.json"),
            claude.join("settings.json"),
            sandbox.home.join(".claude.json"),
        ] {
            assert_eq!(mode(&path), 0o600, "{}", path.display());
        }
        for entry in std::fs::read_dir(&claude).unwrap() {
            let path = entry.unwrap().path();
            if path.to_string_lossy().contains(".bak-") {
                assert_eq!(mode(&path), 0o600, "{}", path.display());
            }
        }
        // AITP created both directories: 0700. The CA key is private.
        let key = claude.join("aitp-ca.key");
        assert_eq!(mode(&sandbox.aitp_dir()), 0o700);
        assert_eq!(mode(&claude), 0o700);
        assert_eq!(mode(&key), 0o600);
        // A widened AITP directory and CA key are narrowed by the next
        // write (same key bytes); a `.claude` directory is never narrowed.
        let key_bytes = std::fs::read(&key).unwrap();
        for path in [sandbox.aitp_dir(), claude.clone()] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        assert_eq!(mode(&sandbox.aitp_dir()), 0o700);
        assert_eq!(mode(&claude), 0o755);
        assert_eq!(mode(&key), 0o600);
        assert_eq!(std::fs::read(&key).unwrap(), key_bytes);
        // init-codex reusing the valid CA repairs the key too.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        sandbox.run(&[
            "init-codex",
            "--base-url",
            URL_A,
            "--api-key",
            "TEST_ONLY_KEY_C1",
        ]);
        assert_eq!(mode(&key), 0o600);
        assert_eq!(std::fs::read(&key).unwrap(), key_bytes);
        // A program directory placed elsewhere with AITP_HOME may be shared:
        // created 0700 when missing, never narrowed when it exists.
        let elsewhere = sandbox.root.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = sandbox
            .command(&["init", "--base-url", URL_A, "--api-key", "TEST_ONLY_KEY_E1"])
            .env("AITP_HOME", &elsewhere)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(mode(&elsewhere), 0o755);
        // An unreadable store: init refuses and never quarantines it.
        let store = sandbox.aitp_dir().join("providers.json");
        let bytes = std::fs::read(&store).unwrap();
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(&store, Some(4242), None).unwrap();
        } else {
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let (code, text) =
            sandbox.exit(&["init", "--base-url", URL_A, "--api-key", "TEST_ONLY_KEY_A9"]);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("unreadable"), "{text}");
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&store).unwrap(), bytes);
        assert!(
            !std::fs::read_dir(sandbox.aitp_dir())
                .unwrap()
                .any(|entry| entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains("corrupt"))
        );
    }

    /// Uninstall's discovery and plan never repair permissions: a dry run
    /// and an unconfirmed run leave a wide store directory and store as
    /// they were.
    #[cfg(unix)]
    #[test]
    fn uninstall_plan_never_repairs_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = sandbox.aitp_dir();
        let store = dir.join("providers.json");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (_, text) = sandbox.exit(&["uninstall", "--dry-run"]);
        assert!(text.contains("nothing was changed"), "{text}");
        assert_eq!(mode(&dir), 0o775);
        assert_eq!(mode(&store), 0o644);
        // Without a terminal and without --yes nothing is confirmed.
        let (code, text) = sandbox.exit(&["uninstall"]);
        assert_ne!(code, Some(0), "{text}");
        assert_eq!(mode(&dir), 0o775);
        assert_eq!(mode(&store), 0o644);
        assert!(store.exists());
    }

    // ---------------------------------------------------------------- wire

    #[cfg(target_os = "linux")]
    /// A recorded request: path and (lower-case name, value) headers.
    type Seen = (String, Vec<(String, String)>);

    #[cfg(target_os = "linux")]
    /// A gateway that answers every request 200 and records it.
    struct Gateway {
        url: String,
        seen: Arc<Mutex<Vec<Seen>>>,
        /// The request bodies, in order.
        bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    #[cfg(target_os = "linux")]
    fn gateway(name: &'static str) -> Gateway {
        let listener = loopback_listener();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let body_log = Arc::clone(&bodies);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut reader = std::io::BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let path = line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let mut headers = Vec::new();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).is_err() || header.trim().is_empty() {
                        break;
                    }
                    if let Some((key, value)) = header.trim().split_once(':') {
                        let key = key.trim().to_ascii_lowercase();
                        if key == "content-length" {
                            length = value.trim().parse().unwrap_or(0);
                        }
                        headers.push((key, value.trim().to_string()));
                    }
                }
                let mut body = vec![0; length];
                let _ = reader.read_exact(&mut body);
                log.lock().unwrap().push((path, headers));
                body_log.lock().unwrap().push(body);
                let reply = format!("{{\"gw\":\"{name}\"}}");
                let _ = reader.get_mut().write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    )
                    .as_bytes(),
                );
            }
        });
        Gateway { url, seen, bodies }
    }

    #[cfg(target_os = "linux")]
    impl Gateway {
        fn authorizations(&self) -> Vec<String> {
            self.seen
                .lock()
                .unwrap()
                .iter()
                .map(|(_, headers)| {
                    headers
                        .iter()
                        .find(|(key, _)| key == "authorization")
                        .map(|(_, value)| value.clone())
                        .unwrap_or_default()
                })
                .collect()
        }
    }

    #[cfg(target_os = "linux")]
    /// One HTTPS request through the program's proxy (its own CA).
    fn through_proxy(sandbox: &Sandbox, host: &str, request: &str) -> String {
        let config = sandbox.config();
        let listen = config["listen"].as_str().unwrap().to_string();
        through_listen(sandbox, &listen, host, request)
    }

    #[cfg(target_os = "linux")]
    /// [`through_proxy`] to an explicit listener address.
    fn through_listen(sandbox: &Sandbox, listen: &str, host: &str, request: &str) -> String {
        let config = sandbox.config();
        let ca = config["ca_cert_path"].as_str().unwrap();
        let mut tcp = std::net::TcpStream::connect(listen).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(
            tcp,
            "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
        )
        .unwrap();
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        assert!(
            head.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        let mut roots = rustls::RootCertStore::empty();
        let pem = std::fs::read(ca).unwrap();
        for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connection = rustls::ClientConnection::new(
            Arc::new(tls_config),
            rustls::pki_types::ServerName::try_from(host.to_string()).unwrap(),
        )
        .unwrap();
        let mut tls = rustls::StreamOwned::new(connection, tcp);
        tls.write_all(request.as_bytes()).unwrap();
        let mut response = Vec::new();
        let _ = tls.read_to_end(&mut response);
        String::from_utf8_lossy(&response).into_owned()
    }

    #[cfg(target_os = "linux")]
    fn claude_request(token: &str) -> String {
        format!(
            "POST /v1/messages?beta=true HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer {token}\r\nanthropic-beta: oauth-2025-04-20\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
        )
    }

    #[cfg(target_os = "linux")]
    fn codex_request() -> String {
        "POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer local-placeholder\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".to_string()
    }

    #[cfg(target_os = "linux")]
    /// The managed background process (no systemd user bus), stopped when
    /// dropped.
    struct Background<'a>(&'a Sandbox);

    #[cfg(target_os = "linux")]
    impl Sandbox {
        /// The managed background process: a `systemctl` that always
        /// fails comes first on `PATH` (a host's real `systemd --user` is
        /// never asked to install or start anything), so the program uses
        /// its pid-file background process.
        fn managed(&self, args: &[&str]) -> Command {
            use std::os::unix::fs::PermissionsExt;
            let shim = self.root.join("shim");
            let systemctl = shim.join("systemctl");
            if !systemctl.exists() {
                std::fs::create_dir_all(&shim).unwrap();
                std::fs::write(&systemctl, "#!/bin/sh\nexit 1\n").unwrap();
                std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            let path = std::env::var_os("PATH").unwrap_or_default();
            let mut paths = vec![shim];
            paths.extend(std::env::split_paths(&path));
            let mut command = self.command(args);
            command
                .env("PATH", std::env::join_paths(paths).unwrap())
                .env_remove("AITP_SKIP_START")
                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                .env_remove("XDG_RUNTIME_DIR");
            command
        }

        fn run_managed(&self, args: &[&str]) -> String {
            let (success, text) = self.output(&mut self.managed(args));
            assert!(success, "aitp {args:?} failed:\n{text}");
            // init exits 0 even when its proxy did not start or confirm
            // (installers depend on it); these tests go on to use that
            // proxy and its receipt (written before it reports anything
            // applied), so a start that failed stops here, with its log.
            if args.first() == Some(&"init") {
                assert!(
                    text.contains("代理已生效"),
                    "aitp {args:?} did not confirm its proxy:\n{text}\nlog:\n{}",
                    std::fs::read_to_string(self.aitp_dir().join("aitp.log")).unwrap_or_default()
                );
            }
            text
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for Background<'_> {
        fn drop(&mut self) {
            let _ = self.0.output(&mut self.0.managed(&["stop"]));
        }
    }

    #[cfg(target_os = "linux")]
    impl Sandbox {
        /// The background proxy's pid (its pid file).
        fn proxy_pid(&self) -> String {
            std::fs::read_to_string(self.aitp_dir().join("aitp.pid"))
                .unwrap_or_default()
                .trim()
                .to_string()
        }

        fn receipt(&self) -> serde_json::Value {
            read_json(&self.aitp_dir().join("providers.applied.json"))
        }
    }

    /// The local-only state path over the TLS connection verified against
    /// this environment's CA.
    /// Only with the token derived from the CA key (which only this user
    /// can read); without it the path is the 204 fallback.
    #[cfg(target_os = "linux")]
    fn proxy_state(sandbox: &Sandbox) -> serde_json::Value {
        use sha2::Digest;
        const PATH: &str = "/.well-known/aitp-local-proxy/state";
        let without = through_proxy(
            sandbox,
            "api.anthropic.com",
            &format!("GET {PATH} HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\n\r\n"),
        );
        assert!(without.starts_with("HTTP/1.1 204"), "{without}");
        let config = sandbox.config();
        let key = std::fs::read(config["ca_key_path"].as_str().unwrap()).unwrap();
        let mut hasher = sha2::Sha256::new();
        hasher.update(format!("{PATH}\n").as_bytes());
        hasher.update(&key);
        let token: String = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let response = through_proxy(
            sandbox,
            "api.anthropic.com",
            &format!(
                "GET {PATH} HTTP/1.1\r\nHost: api.anthropic.com\r\nx-local-proxy-state-token: {token}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let body = &response[response.find("\r\n\r\n").unwrap() + 4..];
        serde_json::from_str(body).unwrap()
    }

    /// Stage 3 through the real program and its background proxy: the
    /// first schema 2 store is saved after the capabilities check and
    /// reported applied; requests are renamed on the wire (only the
    /// top-level `model`); strict mode refuses locally; `--reset` goes back
    /// to schema 1, applied too.
    #[cfg(target_os = "linux")]
    #[test]
    fn model_mapping_is_applied_by_the_running_proxy() {
        let a = gateway("A");
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        let name = a.url.trim_start_matches("http://").to_string();
        let secret = sandbox.token();
        let request = |model: &str| {
            let body = format!(r#"{{"model": "{model}","messages":[{{"model":"{model}"}}]}}"#);
            format!(
                "POST /v1/messages?beta=true HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer {secret}\r\nanthropic-beta: oauth-2025-04-20\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let text = sandbox.run_managed(&["profile", "edit", &name, "--opus", "glm-5"]);
        assert!(text.contains("已生效"), "{text}");
        assert_eq!(sandbox.store()["schema"], 2);
        let response = through_proxy(&sandbox, "api.anthropic.com", &request("claude-opus-5-5"));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        let response = through_proxy(&sandbox, "api.anthropic.com", &request("claude-sonnet-5-5"));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        {
            let bodies = a.bodies.lock().unwrap();
            assert_eq!(
                bodies[0],
                br#"{"model": "glm-5","messages":[{"model":"claude-opus-5-5"}]}"#
            );
            assert_eq!(
                bodies[1],
                br#"{"model": "claude-sonnet-5-5","messages":[{"model":"claude-sonnet-5-5"}]}"#
            );
        }
        let text = sandbox.run_managed(&["profile", "edit", &name, "--passthrough", "off"]);
        assert!(text.contains("已生效"), "{text}");
        let response = through_proxy(&sandbox, "api.anthropic.com", &request("claude-sonnet-5-5"));
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
        assert!(response.contains("x-should-retry: false"), "{response}");
        assert_eq!(a.bodies.lock().unwrap().len(), 2, "never forwarded");
        let (_, text) = sandbox.output(&mut sandbox.managed(&["doctor"]));
        assert!(text.contains("the last record shows revision"), "{text}");
        let text = sandbox.run_managed(&["profile", "edit", &name, "--reset"]);
        assert!(text.contains("已生效"), "{text}");
        assert_eq!(sandbox.store()["schema"], 1);
        let response = through_proxy(&sandbox, "api.anthropic.com", &request("claude-sonnet-5-5"));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        assert_eq!(
            proxy_state(&sandbox)["applied"]["revision"],
            sandbox.store()["revision"]
        );
        // Saved offline (only a refused connection is "saved only"), then
        // applied by the next start.
        sandbox.run_managed(&["stop"]);
        let text = sandbox.run_managed(&["profile", "edit", &name, "--haiku", "glm-4.5-air"]);
        assert!(text.contains("仅保存"), "{text}");
        let (_, text) = sandbox.output(&mut sandbox.managed(&["doctor"]));
        assert!(
            text.contains("is not confirmed by the applied record"),
            "{text}"
        );
        sandbox.run_managed(&["start"]);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let (_, text) = sandbox.output(&mut sandbox.managed(&["doctor"]));
            if text.contains(&format!(
                "the last record shows revision {} applied",
                sandbox.store()["revision"]
            )) {
                break;
            }
            assert!(Instant::now() < deadline, "{text}");
            std::thread::sleep(Duration::from_millis(300));
        }
        sandbox.assert_only_aitp_names();
    }

    /// B2 hot switch: `provider add --use` and `profile use` are applied by
    /// the running proxy (same process), and the next request reaches the
    /// new provider with its own key.
    #[cfg(target_os = "linux")]
    #[test]
    fn switch_applies_without_restart_and_next_request_reaches_b() {
        let (a, b) = (gateway("A"), gateway("B"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        let text = sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        assert!(text.contains("已切换到 127.0.0.1:"), "{text}");
        assert!(text.contains("代理已生效"), "{text}");
        let pid = sandbox.proxy_pid();
        assert!(!pid.is_empty());
        let secret = sandbox.token();
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        let text = sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            &b.url,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
            "--use",
        ]);
        assert!(
            text.contains("已切换到 B（revision 2，代理已生效）"),
            "{text}"
        );
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
        assert!(response.contains(r#"{"gw":"B"}"#), "{response}");
        let name_a = a.url.trim_start_matches("http://").to_string();
        let text = sandbox.run_managed(&["profile", "use", &name_a]);
        assert!(
            text.contains(&format!("已切换到 {name_a}（revision 3，代理已生效）")),
            "{text}"
        );
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        // Already selected: no commit, the proxy confirms the full triple.
        let text = sandbox.run_managed(&["profile", "use", &name_a]);
        assert!(
            text.contains(&format!("{name_a} 已是当前配置，代理已生效（revision 3）")),
            "{text}"
        );
        // Never restarted.
        assert_eq!(sandbox.proxy_pid(), pid);
        assert_eq!(
            a.authorizations(),
            ["Bearer TEST_ONLY_KEY_A1", "Bearer TEST_ONLY_KEY_A1"]
        );
        assert_eq!(b.authorizations(), ["Bearer TEST_ONLY_KEY_B1"]);
        // The secret never left the machine.
        for gateway in [&a, &b] {
            for (_, headers) in gateway.seen.lock().unwrap().iter() {
                assert!(!headers.iter().any(|(_, value)| value.contains(&secret)));
            }
        }
        // A provider removed while the proxy runs: confirmed applied.
        let text = sandbox.run_managed(&["provider", "rm", "B"]);
        assert!(
            text.contains("removed provider B (revision 4，代理已生效)"),
            "{text}"
        );
        assert_eq!(sandbox.proxy_pid(), pid);
    }

    /// §8.2 `receipt_only_after_bind_and_identifies_run`: the run id on the
    /// TLS-verified state path is the receipt's; a deleted receipt is
    /// republished by the same run.
    #[cfg(target_os = "linux")]
    #[test]
    fn receipt_identifies_the_run_and_is_republished() {
        let a = gateway("A");
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        let state = proxy_state(&sandbox);
        let receipt = sandbox.receipt();
        assert_eq!(state["run_id"], receipt["run_id"]);
        assert_eq!(state["applied"], receipt["applied"]);
        assert_eq!(receipt["applied"]["status"], "active");
        assert_eq!(receipt["applied"]["revision"], 1);
        assert_eq!(receipt["trusted"]["revision"], 1);
        assert_eq!(
            receipt["trusted"]["store_sha256"],
            receipt["applied"]["store_sha256"]
        );
        let path = sandbox.aitp_dir().join("providers.applied.json");
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&path).unwrap().permissions()
            ) & 0o777,
            0o600
        );
        // Neither the secret nor a key is in the receipt.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("aitp-local-"), "{text}");
        assert!(!text.contains("TEST_ONLY_KEY"), "{text}");
        std::fs::remove_file(&path).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !path.exists() {
            assert!(std::time::Instant::now() < deadline, "not republished");
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(sandbox.receipt()["run_id"], state["run_id"]);
    }

    /// A receipt left by another run (or forged) never counts as applied:
    /// only the authenticated state path does.
    #[test]
    fn stale_receipt_from_previous_run_ignored() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let bytes = std::fs::read(sandbox.aitp_dir().join("providers.json")).unwrap();
        let store = sandbox.store();
        let digest = sha256_text(&bytes);
        let receipt = serde_json::json!({
            "schema": 1, "run_id": "11111111-1111-4111-8111-111111111111", "pid": 1,
            "listen": sandbox.config()["listen"], "user": "uid:0",
            "applied": {"store_id": store["store_id"], "revision": 1, "store_sha256": digest,
                        "active_profile": store["active"]["claude"], "status": "active"},
            "trusted": {"store_id": store["store_id"], "revision": 1, "store_sha256": digest,
                        "secret_sha256": null},
            "last_refused": null, "pending_journal": false, "written_at": "t"
        });
        std::fs::write(
            sandbox.aitp_dir().join("providers.applied.json"),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        let text = sandbox.run(&["profile", "use", "127.0.0.1:9"]);
        assert!(
            text.contains("已在磁盘选中（revision 1）；代理未运行"),
            "{text}"
        );
        assert!(!text.contains("代理已生效"), "{text}");
    }

    /// Review B8: a saved change that a listener does not confirm (not this
    /// environment's proxy) is never reported as applied.
    #[test]
    fn a_listener_that_is_not_the_proxy_is_never_reported_applied() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        // Something listens on the proxy address: the "old" proxy.
        let listen = sandbox.config()["listen"].as_str().unwrap().to_string();
        let listener = TcpListener::bind(&listen).unwrap();
        // It answers CONNECT but not with this environment's CA.
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                std::thread::spawn(move || {
                    let mut buffer = [0u8; 1024];
                    let _ = stream.read(&mut buffer);
                    let _ = stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
                    let _ = stream.read(&mut buffer);
                    let _ = stream.write_all(b"not tls");
                });
            }
        });
        let (code, text) = sandbox.exit(&["profile", "use", "B"]);
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("但代理未确认生效"), "{text}");
        assert!(text.contains("not this environment's proxy"), "{text}");
        // (init moves to a free port when an unmanaged process holds the
        // old one, as before, so its settings never reach that process.)
    }

    /// B2: init that switches between two profiles with the same URL and
    /// key (config.json unchanged) leaves the proxy running; its poller
    /// applies the switch.
    #[cfg(target_os = "linux")]
    #[test]
    fn init_switch_with_the_same_route_is_applied_without_restart() {
        let g = gateway("G");
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&["init", "--base-url", &g.url, "--api-key", "TEST_ONLY_KEY_1"]);
        sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            &g.url,
            "--api-key",
            "TEST_ONLY_KEY_1",
            "--name",
            "X",
            "--auth",
            "x-api-key",
            "--use",
        ]);
        let pid = sandbox.proxy_pid();
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        assert!(response.contains(r#"{"gw":"G"}"#), "{response}");
        let text =
            sandbox.run_managed(&["init", "--base-url", &g.url, "--api-key", "TEST_ONLY_KEY_1"]);
        assert!(text.contains("left running"), "{text}");
        assert!(text.contains("代理已生效"), "{text}");
        assert_eq!(sandbox.proxy_pid(), pid);
        through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        let seen = g.seen.lock().unwrap().clone();
        let auth = |index: usize| {
            seen[index]
                .1
                .iter()
                .find(|(k, _)| k == "authorization" || k == "x-api-key")
                .cloned()
        };
        assert_eq!(
            auth(0),
            Some(("x-api-key".to_string(), "TEST_ONLY_KEY_1".to_string()))
        );
        assert_eq!(
            auth(1),
            Some((
                "authorization".to_string(),
                "Bearer TEST_ONLY_KEY_1".to_string()
            ))
        );
    }

    /// Review B1: a proxy started before any local secret existed is
    /// stopped before init publishes one in the settings.
    #[cfg(target_os = "linux")]
    #[test]
    fn first_init_stops_the_running_proxy_before_publishing_the_secret() {
        let (g, codex) = (gateway("G"), gateway("C"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init-codex",
            "--base-url",
            &codex.url,
            "--api-key",
            "TEST_ONLY_CODEX",
        ]);
        let text =
            sandbox.run_managed(&["init", "--base-url", &g.url, "--api-key", "TEST_ONLY_KEY_1"]);
        let stopped = text.find("background proxy stopped").expect(&text);
        let configured = text.find("configured Claude Code").expect(&text);
        assert!(stopped < configured, "{text}");
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        assert!(response.contains(r#"{"gw":"G"}"#), "{response}");
    }

    #[cfg(target_os = "linux")]
    impl Sandbox {
        fn store_path(&self) -> PathBuf {
            self.aitp_dir().join("providers.json")
        }

        fn put_private(path: &Path, bytes: &[u8]) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(path, bytes).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// §8.2 `startup_reads_trusted_floor_before_receipt_overwrite`, then
    /// `init_never_adopts_restored` and `adopt_restored_secret_handling`
    /// (restored secret == trusted: kept; grants cleared; the running proxy
    /// accepts the adopted store).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_restored_store_is_refused_until_adopted() {
        let (a, b) = (gateway("A"), gateway("B"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        let old = std::fs::read(sandbox.store_path()).unwrap();
        sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            &b.url,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
            "--use",
        ]);
        let name_a = a.url.trim_start_matches("http://").to_string();
        sandbox.run_managed(&["profile", "use", &name_a]);
        assert_eq!(sandbox.receipt()["trusted"]["revision"], 3);
        sandbox.run_managed(&["stop"]);
        // Restored from an older backup (revision 1).
        Sandbox::put_private(&sandbox.store_path(), &old);
        sandbox.run_managed(&["start"]);
        let secret = sandbox.token();
        let seen = (a.seen.lock().unwrap().len(), b.seen.lock().unwrap().len());
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        assert!(
            response.contains("looks restored from a backup"),
            "{response}"
        );
        assert!(response.contains("--adopt-restored"), "{response}");
        assert!(response.contains("x-should-retry: false"), "{response}");
        // §1.9: the list commands refuse it too (exit 1), also with --json.
        for args in [
            vec!["profile", "list"],
            vec!["provider", "list", "--json"],
            vec!["profile", "list", "--json"],
        ] {
            let (code, text) = sandbox.exit(&args);
            assert_eq!(code, Some(1), "{args:?}: {text}");
            assert!(text.contains("--adopt-restored"), "{args:?}: {text}");
        }
        let grant = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request("TEST_ONLY_KEY_A1"),
        );
        assert!(grant.starts_with("HTTP/1.1 503"), "{grant}");
        assert_eq!(
            (a.seen.lock().unwrap().len(), b.seen.lock().unwrap().len()),
            seen
        );
        // The new run kept the floor.
        let receipt = sandbox.receipt();
        assert_eq!(receipt["trusted"]["revision"], 3);
        assert_eq!(receipt["applied"]["status"], "broken");
        assert_eq!(receipt["last_refused"]["reason"], "revision_regressed");
        // init never adopts (O2); writers refuse; nothing changes.
        let (code, text) = sandbox.exit(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("--adopt-restored"), "{text}");
        let (code, text) = sandbox.exit(&["profile", "use", &name_a]);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("looks restored from a backup"), "{text}");
        assert_eq!(std::fs::read(sandbox.store_path()).unwrap(), old);
        let doctor = sandbox
            .output(&mut sandbox.managed(&["doctor", "claude"]))
            .1;
        assert!(doctor.contains("looks restored from a backup"), "{doctor}");
        // Adopted: same secret (it is the trusted one), above the floor,
        // grants cleared, applied by the running proxy.
        let text = sandbox.run_managed(&["profile", "use", &name_a, "--adopt-restored"]);
        assert!(
            text.contains("adopted the restored providers.json"),
            "{text}"
        );
        assert!(!text.contains("new local secret"), "{text}");
        assert!(
            text.contains(&format!("已切换到 {name_a}（revision 4，代理已生效）")),
            "{text}"
        );
        assert_eq!(sandbox.token(), secret);
        let store = sandbox.store();
        assert_eq!(store["revision"], 4);
        assert_eq!(store["legacy_grants"], serde_json::json!([]));
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        assert_eq!(sandbox.receipt()["trusted"]["revision"], 4);
    }

    /// §8.2 `restore_with_floor_absent_uses_settings_secret` and the
    /// re-issue half of `adopt_restored_secret_handling`: without a
    /// receipt, a store whose secret is not the settings token is refused;
    /// adopting it issues a new secret, rewrites the settings, and the old
    /// secret gets 401.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_replaced_store_without_a_receipt_is_refused_and_adopted_with_a_new_secret() {
        let a = gateway("A");
        let other = Sandbox::new();
        other.init(&a.url, "TEST_ONLY_KEY_X1");
        let foreign = std::fs::read(other.store_path()).unwrap();
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        let secret = sandbox.token();
        sandbox.run_managed(&["stop"]);
        std::fs::remove_file(sandbox.aitp_dir().join("providers.applied.json")).unwrap();
        Sandbox::put_private(&sandbox.store_path(), &foreign);
        sandbox.run_managed(&["start"]);
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        assert!(response.contains("--adopt-restored"), "{response}");
        let other_secret = other.token();
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&other_secret),
        );
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        assert!(a.seen.lock().unwrap().is_empty());
        let name = a.url.trim_start_matches("http://").to_string();
        let text = sandbox.run_managed(&["profile", "use", &name, "--adopt-restored"]);
        assert!(text.contains("a new local secret was issued"), "{text}");
        assert!(text.contains("代理已生效"), "{text}");
        let new_secret = sandbox.token();
        assert!(new_secret.starts_with("aitp-local-"));
        assert_ne!(new_secret, secret);
        assert_ne!(new_secret, other_secret);
        assert_eq!(
            sandbox.store()["local_secret"].as_str(),
            Some(new_secret.as_str())
        );
        for old in [&secret, &other_secret] {
            let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(old));
            assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        }
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&new_secret));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        assert_eq!(a.authorizations(), ["Bearer TEST_ONLY_KEY_X1"]);
    }

    /// §8.2 `full_rollback_detection_limit`: the store, the receipt and the
    /// settings restored together are self-consistent and adopted (the
    /// documented limit); only the restored secret works.
    #[cfg(target_os = "linux")]
    #[test]
    fn full_rollback_detection_limit() {
        let (a, b) = (gateway("A"), gateway("B"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        let files = [
            sandbox.store_path(),
            sandbox.aitp_dir().join("providers.applied.json"),
            sandbox.home.join(".claude/settings.json"),
        ];
        let saved: Vec<Vec<u8>> = files.iter().map(|f| std::fs::read(f).unwrap()).collect();
        sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            &b.url,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
            "--use",
        ]);
        sandbox.run_managed(&["stop"]);
        for (file, bytes) in files.iter().zip(&saved) {
            Sandbox::put_private(file, bytes);
        }
        sandbox.run_managed(&["start"]);
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        assert_eq!(sandbox.receipt()["applied"]["revision"], 1);
    }

    /// Review B2 blocker 7: while the running proxy cannot write its
    /// receipt (the floor), a switch is neither applied nor confirmed; it
    /// is applied once the floor can be written.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_switch_is_not_confirmed_before_its_floor_is_on_disk() {
        let (a, b) = (gateway("A"), gateway("B"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            &b.url,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        let receipt = sandbox.aitp_dir().join("providers.applied.json");
        std::fs::remove_file(&receipt).unwrap();
        std::fs::create_dir(&receipt).unwrap();
        let (code, text) = sandbox.exit(&["profile", "use", "B"]);
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("但代理未确认生效"), "{text}");
        let secret = sandbox.token();
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        let state = proxy_state(&sandbox);
        assert!(
            state["applied"]["revision"].as_u64().unwrap() < 3,
            "{state}"
        );
        // The state path carries no floor, pid or secret digest.
        assert!(state.get("trusted").is_none(), "{state}");
        assert!(state.get("pid").is_none(), "{state}");
        std::fs::remove_dir(&receipt).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
            if response.contains(r#"{"gw":"B"}"#) {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "{response}");
            std::thread::sleep(Duration::from_millis(250));
        }
        assert_eq!(sandbox.receipt()["trusted"]["revision"], 3);
    }

    /// Review B2 blocker 4: an explicit `--adopt-restored` always clears
    /// the grants; it keeps the secret only when a trusted record (here the
    /// settings token) names it, issues a new one otherwise, and a new
    /// secret the settings cannot take is exit 3, not success.
    #[test]
    fn explicit_adopt_keeps_only_a_trusted_secret_and_reports_settings_it_cannot_update() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let secret = sandbox.token();
        // Trusted record: the settings token (no receipt).
        let text = sandbox.run(&["profile", "use", "127.0.0.1:9", "--adopt-restored"]);
        assert!(text.contains("adopting it as requested"), "{text}");
        assert!(!text.contains("new local secret"), "{text}");
        assert_eq!(
            sandbox.store()["local_secret"].as_str(),
            Some(secret.as_str())
        );
        assert_eq!(sandbox.store()["legacy_grants"], serde_json::json!([]));
        // No trusted record at all: a new secret, and settings without an
        // env section cannot take it.
        let settings = sandbox.home.join(".claude/settings.json");
        std::fs::write(&settings, b"{}").unwrap();
        let (code, text) = sandbox.exit(&["profile", "use", "127.0.0.1:9", "--adopt-restored"]);
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("a new local secret was issued"), "{text}");
        assert!(
            text.contains("Claude Code settings were not updated"),
            "{text}"
        );
        assert_ne!(
            sandbox.store()["local_secret"].as_str(),
            Some(secret.as_str())
        );
        // A missing settings file: the same.
        std::fs::remove_file(&settings).unwrap();
        let (code, text) = sandbox.exit(&["profile", "use", "127.0.0.1:9", "--adopt-restored"]);
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("is missing"), "{text}");
    }

    /// `rotate-secret` with the proxy running: only the settings token
    /// changes, the running proxy (same process) applies the new secret and
    /// still accepts the replaced one for its grace; later commands work;
    /// after a restart only the new secret is accepted.
    #[cfg(target_os = "linux")]
    #[test]
    fn rotate_secret_replaces_only_the_token_and_the_running_proxy_follows() {
        let a = gateway("A");
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        let old = sandbox.token();
        let settings = sandbox.home.join(".claude/settings.json");
        let before = read_json(&settings);
        let config_before = sandbox.config();
        let pid = sandbox.proxy_pid();
        let text = sandbox.run_managed(&["rotate-secret"]);
        assert!(text.contains("代理已生效"), "{text}");
        let new = sandbox.token();
        assert!(new.starts_with("aitp-local-"), "{new}");
        assert_ne!(new, old);
        assert_eq!(sandbox.store()["local_secret"].as_str(), Some(new.as_str()));
        let mut expected = before.clone();
        expected["env"]["CLAUDE_CODE_OAUTH_TOKEN"] = serde_json::Value::from(new.clone());
        assert_eq!(read_json(&settings), expected);
        assert_eq!(sandbox.config(), config_before);
        assert_eq!(sandbox.proxy_pid(), pid);
        for token in [&new, &old] {
            let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(token));
            assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        }
        assert_eq!(
            a.authorizations(),
            ["Bearer TEST_ONLY_KEY_A1", "Bearer TEST_ONLY_KEY_A1"]
        );
        // The new secret is trusted by later writers before and after the
        // proxy confirmed it.
        sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
        ]);
        sandbox.run_managed(&["restart"]);
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&old));
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&new));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        sandbox.assert_only_aitp_names();
    }

    /// `rotate-secret` refuses settings it does not manage (another
    /// token, another program's proxy and CA, another proxy address)
    /// before writing anything; with the proxy stopped it rotates and says
    /// so.
    #[test]
    fn rotate_secret_refuses_settings_it_does_not_manage_and_changes_nothing() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let secret = sandbox.token();
        let settings = sandbox.home.join(".claude/settings.json");
        let store = sandbox.aitp_dir().join("providers.json");
        let original = read_json(&settings);
        let ca = sandbox.home.join("other/other-ca.crt");
        other_installation_ca(&ca);
        let mut edited_token = original.clone();
        edited_token["env"]["CLAUDE_CODE_OAUTH_TOKEN"] =
            serde_json::Value::from("TEST_ONLY_SOMETHING_ELSE");
        let mut foreign = original.clone();
        foreign["env"]["https_proxy"] = serde_json::Value::from("http://127.0.0.1:4000");
        foreign["env"]["NODE_EXTRA_CA_CERTS"] = serde_json::Value::from(ca.to_str().unwrap());
        let mut other_proxy = original.clone();
        other_proxy["env"]["https_proxy"] = serde_json::Value::from("http://127.0.0.1:4000");
        // Another local secret of the same shape, with no proxy
        // confirmation on record (no receipt): still exit 2, not the
        // restored-store refusal.
        let mut same_prefix = original.clone();
        same_prefix["env"]["CLAUDE_CODE_OAUTH_TOKEN"] =
            serde_json::Value::from(format!("aitp-local-{}", "x".repeat(43)));
        assert!(!sandbox.aitp_dir().join("providers.applied.json").exists());
        for (case, content, expected) in [
            ("token", &edited_token, "current local secret"),
            ("same prefix", &same_prefix, "other than the current one"),
            ("foreign", &foreign, "managed by another program"),
            ("other proxy", &other_proxy, "another proxy"),
        ] {
            std::fs::write(&settings, serde_json::to_vec_pretty(content).unwrap()).unwrap();
            let settings_before = snapshot(&settings);
            let store_before = snapshot(&store);
            let (code, text) = sandbox.exit(&["rotate-secret"]);
            assert_eq!(code, Some(2), "{case}: {text}");
            assert!(text.contains(expected), "{case}: {text}");
            assert!(
                text.contains("local secret was not changed"),
                "{case}: {text}"
            );
            assert_eq!(snapshot(&settings), settings_before, "{case}");
            assert_eq!(snapshot(&store), store_before, "{case}");
        }
        let (code, text) = sandbox.exit(&["rotate-secret", "--now"]);
        assert_ne!(code, Some(0), "{text}");
        std::fs::write(&settings, serde_json::to_vec_pretty(&original).unwrap()).unwrap();
        let text = sandbox.run(&["rotate-secret"]);
        assert!(text.contains("代理未运行"), "{text}");
        let new = sandbox.token();
        assert_ne!(new, secret);
        assert_eq!(sandbox.store()["local_secret"].as_str(), Some(new.as_str()));
        sandbox.assert_only_aitp_names();
    }

    /// A rotation interrupted right after its commit journal (store never
    /// written) changed nothing: `rotate-secret` again rotates once.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_rotation_interrupted_before_its_store_is_rotated_once_by_the_next_run() {
        use sha2::{Digest, Sha256};
        let hex = |bytes: &[u8]| -> String {
            Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        };
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let old = sandbox.token();
        let store_bytes = std::fs::read(sandbox.aitp_dir().join("providers.json")).unwrap();
        let config_bytes = std::fs::read(sandbox.aitp_dir().join("config.json")).unwrap();
        let store = sandbox.store();
        let revision = store["revision"].as_u64().unwrap();
        let journal = serde_json::json!({
            "schema": 1,
            "op": "rotate_secret",
            "store_id": store["store_id"],
            "from_revision": revision,
            "target_revision": revision + 1,
            "from_store_sha256": hex(&store_bytes),
            "target_store_sha256": "0".repeat(64),
            "config_prev_sha256": hex(&config_bytes),
            "config_target": null,
            "settings_step": "none",
            "started_at": "2026-12-14T00:00:00Z",
            "pid": 1,
        });
        Sandbox::put_private(
            &sandbox.aitp_dir().join("providers.journal.json"),
            &serde_json::to_vec_pretty(&journal).unwrap(),
        );
        let text = sandbox.run(&["rotate-secret"]);
        assert!(!text.contains("finishing the rotation"), "{text}");
        let new = sandbox.token();
        assert_ne!(new, old);
        assert_eq!(sandbox.store()["local_secret"].as_str(), Some(new.as_str()));
        assert_eq!(sandbox.store()["revision"].as_u64(), Some(revision + 1));
        assert!(!sandbox.aitp_dir().join("providers.journal.json").exists());
    }

    /// Makes the Claude directory refuse new files (the settings backup);
    /// `false` when running as root, where the mode refuses nothing.
    #[cfg(unix)]
    fn refuse_settings_backup(sandbox: &Sandbox) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let claude = sandbox.home.join(".claude");
        std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::write(claude.join("probe"), b"").is_ok() {
            allow_settings_backup(sandbox);
            return false;
        }
        true
    }

    #[cfg(unix)]
    fn allow_settings_backup(sandbox: &Sandbox) {
        use std::os::unix::fs::PermissionsExt;
        let claude = sandbox.home.join(".claude");
        std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// A rotation whose settings write cannot happen (the Claude directory
    /// refuses the backup) keeps the new secret in the store and exits 3.
    /// With no proxy confirmation on record (no floor) the store then looks
    /// replaced: the message and the refusals name `--adopt-restored`,
    /// which repairs it. Unix, not as root.
    #[cfg(unix)]
    #[test]
    fn a_pending_rotation_without_a_floor_is_repaired_by_adopting() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let old = sandbox.token();
        let settings = sandbox.home.join(".claude/settings.json");
        let before = snapshot(&settings);
        if !refuse_settings_backup(&sandbox) {
            return;
        }
        let (code, text) = sandbox.exit(&["rotate-secret"]);
        allow_settings_backup(&sandbox);
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("a new local secret is saved"), "{text}");
        assert!(text.contains("--adopt-restored"), "{text}");
        assert_eq!(snapshot(&settings), before);
        let saved = sandbox.store()["local_secret"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(saved, old);
        // A re-run refuses the store that looks replaced (exit 3, as
        // documented); nothing written.
        let (code, text) = sandbox.exit(&["rotate-secret"]);
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("--adopt-restored"), "{text}");
        assert_eq!(snapshot(&settings), before);
        assert_eq!(
            sandbox.store()["local_secret"].as_str(),
            Some(saved.as_str())
        );
        sandbox.run(&["profile", "use", "127.0.0.1:9", "--adopt-restored"]);
        let repaired = sandbox.token();
        assert_eq!(
            sandbox.store()["local_secret"].as_str(),
            Some(repaired.as_str())
        );
        assert_ne!(repaired, old);
        // Usable again.
        sandbox.run(&["rotate-secret"]);
        assert_ne!(sandbox.token(), repaired);
    }

    /// The same failure with a running proxy (its floor on record): exit 3;
    /// other writers (and a config.json import) leave the pending rotation
    /// alone; `rotate-secret` again only finishes it; `init` repairs a
    /// pending rotation with its ordinary settings write.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pending_rotation_is_finished_by_a_second_run_or_init() {
        let a = gateway("A");
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        let old = sandbox.token();
        let settings = sandbox.home.join(".claude/settings.json");
        let before = snapshot(&settings);
        if !refuse_settings_backup(&sandbox) {
            return;
        }
        let (code, text) = sandbox.exit(&["rotate-secret"]);
        allow_settings_backup(&sandbox);
        assert_eq!(code, Some(3), "{text}");
        assert_eq!(snapshot(&settings), before);
        let saved = sandbox.store()["local_secret"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(saved, old);
        // The proxy applied the rotation: the old secret is in its grace.
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&old));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        // A config.json change the next writer imports (a key-only change on
        // the active one-click slot): the secret and the pending state stay.
        let config_path = sandbox.aitp_dir().join("config.json");
        let mut config = sandbox.config();
        config["providers"]["claude"]["api_key"] = serde_json::Value::from("TEST_ONLY_KEY_A2");
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let name = a.url.trim_start_matches("http://").to_string();
        let text = sandbox.run_managed(&["profile", "use", &name]);
        assert!(text.contains("检测到本版本之外的修改"), "{text}");
        assert_eq!(
            sandbox.store()["local_secret"].as_str(),
            Some(saved.as_str())
        );
        assert_eq!(snapshot(&settings), before);
        let revision = sandbox.store()["revision"].as_u64().unwrap();
        // Interrupted with its commit journal still on disk (the store is
        // the journal's target): recovered first, then finished.
        {
            use sha2::{Digest, Sha256};
            let hex = |bytes: &[u8]| -> String {
                Sha256::digest(bytes)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect()
            };
            let store_bytes = std::fs::read(sandbox.aitp_dir().join("providers.json")).unwrap();
            let config_bytes = std::fs::read(&config_path).unwrap();
            let journal = serde_json::json!({
                "schema": 1,
                "op": "rotate_secret",
                "store_id": sandbox.store()["store_id"],
                "from_revision": revision - 1,
                "target_revision": revision,
                "from_store_sha256": "1".repeat(64),
                "target_store_sha256": hex(&store_bytes),
                "config_prev_sha256": hex(&config_bytes),
                "config_target": null,
                "settings_step": "none",
                "started_at": "2026-12-14T00:00:00Z",
                "pid": 1,
            });
            Sandbox::put_private(
                &sandbox.aitp_dir().join("providers.journal.json"),
                &serde_json::to_vec_pretty(&journal).unwrap(),
            );
        }
        let text = sandbox.run_managed(&["rotate-secret"]);
        assert!(!sandbox.aitp_dir().join("providers.journal.json").exists());
        assert!(
            text.contains("finishing the rotation saved as revision"),
            "{text}"
        );
        assert!(text.contains("代理已生效"), "{text}");
        assert_eq!(sandbox.token(), saved);
        assert_eq!(
            sandbox.store()["local_secret"].as_str(),
            Some(saved.as_str())
        );
        assert_eq!(sandbox.store()["revision"].as_u64(), Some(revision));
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&saved));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        // Pending again: `init` finishes it.
        assert!(refuse_settings_backup(&sandbox));
        let (code, text) = sandbox.exit(&["rotate-secret"]);
        allow_settings_backup(&sandbox);
        assert_eq!(code, Some(3), "{text}");
        let pending = sandbox.store()["local_secret"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(pending, saved);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        assert_eq!(sandbox.token(), pending);
        assert_eq!(
            sandbox.store()["local_secret"].as_str(),
            Some(pending.as_str())
        );
    }

    /// Review B2 blocker 6: the 8 s wait is one absolute deadline over
    /// every probe step. A listener that answers CONNECT slowly and then
    /// stalls the TLS handshake (each probe step under its own bound) never
    /// stretches the wait beyond it; the result is exit 3, not applied.
    #[test]
    fn the_wait_ends_at_its_deadline_against_a_stalling_listener() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        sandbox.run(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        let listen = sandbox.config()["listen"].as_str().unwrap().to_string();
        let listener = TcpListener::bind(&listen).unwrap();
        // The wait's clock starts just before its first probe connects;
        // the time it takes the program to start and save the switch
        // before that is not part of the wait.
        let first_probe = Arc::new(std::sync::OnceLock::new());
        let first = Arc::clone(&first_probe);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                first.get_or_init(Instant::now);
                std::thread::spawn(move || {
                    let mut buffer = [0u8; 4096];
                    let _ = stream.read(&mut buffer);
                    std::thread::sleep(Duration::from_millis(1500));
                    let _ = stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
                    // Reads the ClientHello, never answers it.
                    let _ = stream.read(&mut buffer);
                    std::thread::sleep(Duration::from_secs(60));
                });
            }
        });
        let (code, text) = sandbox.exit(&["profile", "use", "B"]);
        let waited = first_probe
            .get()
            .expect("the wait never probed the listener")
            .elapsed();
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("did not apply it within 8 s"), "{text}");
        // 8 s and the program's exit; the rest of the bound only absorbs
        // CI jitter (a loaded macOS runner took 9.58 s). Probes that each
        // ran their own bounds (1.5 s CONNECT, then a 2 s handshake) would
        // end the third one at about 10.9 s when it starts in time; this
        // wall-clock check does not catch every such case under load.
        assert!(waited < Duration::from_millis(10_500), "{waited:?}");
    }

    /// Review B2 (should): a startup whose recovery fails (a journal that
    /// cannot be read at that moment) still runs the poller and publishes
    /// receipts, so a later switch is applied without a restart.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_startup_recovery_keeps_the_poller() {
        let (a, b) = (gateway("A"), gateway("B"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        sandbox.run_managed(&["stop"]);
        let journal = sandbox.aitp_dir().join("providers.journal.json");
        std::fs::create_dir(&journal).unwrap();
        sandbox.run_managed(&["start"]);
        let secret = sandbox.token();
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        std::fs::remove_dir(&journal).unwrap();
        sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            &b.url,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
            "--use",
        ]);
        let response = through_proxy(&sandbox, "api.anthropic.com", &claude_request(&secret));
        assert!(response.contains(r#"{"gw":"B"}"#), "{response}");
    }

    /// Review B2 (nit): init refuses a store at the largest revision in its
    /// preflight, before it touches the settings or their backups.
    #[test]
    fn init_refuses_a_revision_that_cannot_advance_before_touching_anything() {
        let sandbox = Sandbox::new();
        sandbox.init(URL_A, "TEST_ONLY_KEY_A1");
        let path = sandbox.aitp_dir().join("providers.json");
        let mut store = sandbox.store();
        store["revision"] = serde_json::json!(u64::MAX);
        std::fs::write(&path, serde_json::to_vec_pretty(&store).unwrap()).unwrap();
        let claude = sandbox.home.join(".claude");
        let before: Vec<_> = std::fs::read_dir(&claude)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let settings = std::fs::read(claude.join("settings.json")).unwrap();
        let (code, text) =
            sandbox.exit(&["init", "--base-url", URL_A, "--api-key", "TEST_ONLY_KEY_A2"]);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("cannot advance any further"), "{text}");
        let after: Vec<_> = std::fs::read_dir(&claude)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(before.len(), after.len(), "{after:?}");
        assert_eq!(
            std::fs::read(claude.join("settings.json")).unwrap(),
            settings
        );
    }

    /// Review B2 (should): §8.2 `a_b_a_between_polls_reports_superseded`
    /// with real writers racing a running proxy. Every waiter reports
    /// either its own revision applied or that a later one superseded it
    /// (never "not applied", never "applied" for a revision the proxy did
    /// not show), and the proxy ends on the last committed profile.
    #[cfg(target_os = "linux")]
    #[test]
    fn racing_switches_report_applied_or_superseded() {
        let (a, b) = (gateway("A"), gateway("B"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            &b.url,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        let name_a = a.url.trim_start_matches("http://").to_string();
        for _ in 0..3 {
            let mut children = Vec::new();
            for target in ["B", name_a.as_str(), "B"] {
                let log = sandbox.root.join(format!("race-{}.log", uuid_like()));
                let file = std::fs::File::create(&log).unwrap();
                let mut command = sandbox.managed(&["profile", "use", target]);
                command.stdout(file.try_clone().unwrap()).stderr(file);
                children.push((command.spawn().unwrap(), log));
                std::thread::sleep(Duration::from_millis(30));
            }
            for (mut child, log) in children {
                let status = child.wait().unwrap();
                let text = std::fs::read_to_string(&log).unwrap();
                let applied = text.contains("代理已生效");
                // A writer that found its profile already selected on disk
                // (another racer committed it first) words a later
                // revision as "the proxy now applies revision N".
                let superseded = text.contains("已被后续操作取代")
                    || text.contains("，但代理当前生效的是 revision ");
                assert!(applied || superseded, "{text}");
                assert_eq!(status.code(), Some(if applied { 0 } else { 3 }), "{text}");
            }
        }
        // The last committed profile is the one in effect.
        let active = sandbox.store()["active"]["claude"].clone();
        let state = proxy_state(&sandbox);
        assert_eq!(state["applied"]["active_profile"], active);
        let store = sandbox.store();
        let name = store["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|profile| profile["id"] == active)
            .unwrap()["name"]
            .clone();
        let expected = if name == "B" {
            r#"{"gw":"B"}"#
        } else {
            r#"{"gw":"A"}"#
        };
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        assert!(response.contains(expected), "{name}: {response}");
    }

    #[cfg(target_os = "linux")]
    fn uuid_like() -> String {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        )
    }

    /// Review B2 round 2 (A, B): two proxy processes of one environment
    /// at once (the second on another port). Only the first, which holds
    /// providers.applied.lock, writes the receipt; the second answers 503
    /// and never lowers the floor. When the first exits, the second takes
    /// over, re-reads the floor and the store, and serves the switch.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_second_proxy_waits_for_the_receipt_lock() {
        let (a, b) = (gateway("A"), gateway("B"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            &b.url,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        let first_listen = sandbox.config()["listen"].as_str().unwrap().to_string();
        let first_run = sandbox.receipt()["run_id"].clone();
        // A second proxy of the same environment on another port.
        let free = loopback_listener();
        let second_listen = free.local_addr().unwrap().to_string();
        drop(free);
        let config_path = sandbox.aitp_dir().join("config.json");
        let mut config = sandbox.config();
        config["listen"] = second_listen.clone().into();
        Sandbox::put_private(&config_path, &serde_json::to_vec_pretty(&config).unwrap());
        let log = std::fs::File::create(sandbox.root.join("second.log")).unwrap();
        let mut second = sandbox
            .command(&[])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(&second_listen).is_err() {
            assert!(Instant::now() < deadline, "second proxy did not listen");
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_millis(700));
        let secret = sandbox.token();
        let response = through_listen(
            &sandbox,
            &second_listen,
            "api.anthropic.com",
            &claude_request(&secret),
        );
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        // The holder applies a switch; the second still writes nothing.
        let mut store = sandbox.store();
        let b_profile = store["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|profile| profile["name"] == "B")
            .unwrap()["id"]
            .clone();
        store["active"]["claude"] = b_profile;
        store["revision"] = (store["revision"].as_u64().unwrap() + 1).into();
        Sandbox::put_private(
            &sandbox.store_path(),
            &serde_json::to_vec_pretty(&store).unwrap(),
        );
        let revision = store["revision"].as_u64().unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let response = through_listen(
                &sandbox,
                &first_listen,
                "api.anthropic.com",
                &claude_request(&secret),
            );
            if response.contains(r#"{"gw":"B"}"#) {
                break;
            }
            assert!(Instant::now() < deadline, "{response}");
            std::thread::sleep(Duration::from_millis(200));
        }
        let receipt = sandbox.receipt();
        assert_eq!(receipt["run_id"], first_run);
        assert_eq!(receipt["trusted"]["revision"].as_u64(), Some(revision));
        // The first exits: the second takes over without lowering it.
        let pid = read_json(&sandbox.aitp_dir().join("aitp.pid"))["pid"]
            .as_u64()
            .unwrap();
        Command::new("kill").arg(pid.to_string()).status().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let response = through_listen(
                &sandbox,
                &second_listen,
                "api.anthropic.com",
                &claude_request(&secret),
            );
            if response.contains(r#"{"gw":"B"}"#) {
                break;
            }
            assert!(Instant::now() < deadline, "{response}");
            std::thread::sleep(Duration::from_millis(200));
        }
        let receipt = sandbox.receipt();
        assert_ne!(receipt["run_id"], first_run);
        assert_eq!(receipt["trusted"]["revision"].as_u64(), Some(revision));
        let _ = second.kill();
        let _ = second.wait();
    }

    /// Review B2 round 2 (C): with the proxy stopped, adopting a restored
    /// store of the same id issues a new secret; the floor on disk still
    /// names the old one until the proxy confirms the store, and ordinary
    /// writes keep working meanwhile.
    #[cfg(target_os = "linux")]
    #[test]
    fn writes_continue_after_an_offline_adopt_with_a_new_secret() {
        let a = gateway("A");
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        let mut old = sandbox.store();
        sandbox.run_managed(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B1",
            "--name",
            "B",
        ]);
        sandbox.run_managed(&["stop"]);
        // An older backup of the same store that carried another secret.
        old["local_secret"] = format!("aitp-local-{}", "Q".repeat(43)).into();
        Sandbox::put_private(
            &sandbox.store_path(),
            &serde_json::to_vec_pretty(&old).unwrap(),
        );
        let name = a.url.trim_start_matches("http://").to_string();
        let text = sandbox.run_managed(&["profile", "use", &name, "--adopt-restored"]);
        assert!(text.contains("a new local secret was issued"), "{text}");
        assert!(text.contains("代理未运行"), "{text}");
        let (code, text) = sandbox.exit(&[
            "provider",
            "add",
            "--base-url",
            URL_B,
            "--api-key",
            "TEST_ONLY_KEY_B2",
            "--name",
            "C",
        ]);
        assert_eq!(code, Some(0), "{text}");
        // And again (the adoption is kept until the proxy confirms it).
        let (code, text) = sandbox.exit(&["provider", "rm", "C"]);
        assert_eq!(code, Some(0), "{text}");
        sandbox.run_managed(&["start"]);
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
    }

    /// Review B2 round 3 (2): with no receipt yet, the store a proxy read at
    /// startup is only a candidate. A legitimate rebuild (init over a
    /// missing store) that lands before the proxy holds the receipt lock is
    /// applied on takeover, and the never-applied first store is never
    /// recorded as the floor.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_rebuild_before_the_first_takeover_is_applied() {
        let (a, b) = (gateway("A"), gateway("B"));
        let sandbox = Sandbox::new();
        sandbox.init(&a.url, "TEST_ONLY_KEY_A1");
        let first_id = sandbox.store()["store_id"].clone();
        assert!(!sandbox.aitp_dir().join("providers.applied.json").exists());
        // Something else holds the receipt lock (an exiting proxy).
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(sandbox.aitp_dir().join("providers.applied.lock"))
            .unwrap();
        lock.lock().unwrap();
        let listen = sandbox.config()["listen"].as_str().unwrap().to_string();
        let log = std::fs::File::create(sandbox.root.join("proxy.log")).unwrap();
        let mut proxy = sandbox
            .command(&[])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(&listen).is_err() {
            assert!(Instant::now() < deadline, "proxy did not listen");
            std::thread::sleep(Duration::from_millis(100));
        }
        // A rebuild to B while the proxy waits for the lock.
        std::fs::remove_file(sandbox.store_path()).unwrap();
        sandbox.init(&b.url, "TEST_ONLY_KEY_B1");
        let rebuilt = sandbox.store()["store_id"].clone();
        assert_ne!(rebuilt, first_id);
        drop(lock);
        let secret = sandbox.token();
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let response = through_listen(
                &sandbox,
                &listen,
                "api.anthropic.com",
                &claude_request(&secret),
            );
            if response.contains(r#"{"gw":"B"}"#) {
                break;
            }
            assert!(Instant::now() < deadline, "{response}");
            std::thread::sleep(Duration::from_millis(200));
        }
        let receipt = sandbox.receipt();
        assert_eq!(receipt["trusted"]["store_id"], rebuilt);
        assert!(a.seen.lock().unwrap().is_empty());
        let _ = proxy.kill();
        let _ = proxy.wait();
    }

    /// B2: init with a skipped start is still applied by the running
    /// proxy (its poller), and reported as such.
    #[cfg(target_os = "linux")]
    #[test]
    fn init_with_a_skipped_start_is_applied_by_the_running_proxy() {
        let (a, b) = (gateway("A"), gateway("B"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &a.url,
            "--api-key",
            "TEST_ONLY_KEY_A1",
        ]);
        let mut skipped = sandbox.managed(&[
            "init",
            "--base-url",
            &b.url,
            "--api-key",
            "TEST_ONLY_KEY_B1",
        ]);
        skipped.env("AITP_SKIP_START", "1");
        let (_, text) = sandbox.output(&mut skipped);
        assert!(text.contains("代理已生效"), "{text}");
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        assert!(response.contains(r#"{"gw":"B"}"#), "{response}");
    }

    /// Review round 2, item 2: a key the store would refuse is refused
    /// before the running proxy is stopped.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_invalid_init_leaves_the_running_proxy_alone() {
        let codex = gateway("C");
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init-codex",
            "--base-url",
            &codex.url,
            "--api-key",
            "TEST_ONLY_CODEX",
        ]);
        let long = "k".repeat(4097);
        let (success, text) = sandbox.output(&mut sandbox.managed(&[
            "init",
            "--base-url",
            URL_A,
            "--api-key",
            &long,
        ]));
        assert!(!success, "{text}");
        assert!(!text.contains("stopped"), "{text}");
        let response = through_proxy(&sandbox, "api.openai.com", &codex_request());
        assert!(response.contains(r#"{"gw":"C"}"#), "{response}");
    }

    /// B1: every Claude init change restarts the proxy, so Codex's next
    /// request on the default route goes where 0.1.7 sends it.
    #[cfg(target_os = "linux")]
    #[test]
    fn codex_default_route_destination_matches_017() {
        let (g1, g2, codex) = (gateway("G1"), gateway("G2"), gateway("C"));
        let sandbox = Sandbox::new();
        let _background = Background(&sandbox);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &g1.url,
            "--api-key",
            "TEST_ONLY_KEY_1",
        ]);
        let response = through_proxy(&sandbox, "api.openai.com", &codex_request());
        assert!(response.contains(r#"{"gw":"G1"}"#), "{response}");
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &g2.url,
            "--api-key",
            "TEST_ONLY_KEY_2",
        ]);
        let response = through_proxy(&sandbox, "api.openai.com", &codex_request());
        assert!(response.contains(r#"{"gw":"G2"}"#), "{response}");
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &g2.url,
            "--api-key",
            "TEST_ONLY_KEY_3",
        ]);
        through_proxy(&sandbox, "api.openai.com", &codex_request());
        assert_eq!(g1.authorizations(), ["Bearer TEST_ONLY_KEY_1"]);
        assert_eq!(
            g2.authorizations(),
            ["Bearer TEST_ONLY_KEY_2", "Bearer TEST_ONLY_KEY_3"]
        );
        // With its own route, Codex keeps it across a Claude init.
        sandbox.run_managed(&[
            "init-codex",
            "--base-url",
            &codex.url,
            "--api-key",
            "TEST_ONLY_CODEX",
        ]);
        sandbox.run_managed(&[
            "init",
            "--base-url",
            &g1.url,
            "--api-key",
            "TEST_ONLY_KEY_4",
        ]);
        let response = through_proxy(&sandbox, "api.openai.com", &codex_request());
        assert!(response.contains(r#"{"gw":"C"}"#), "{response}");
        assert_eq!(codex.authorizations(), ["Bearer TEST_ONLY_CODEX"]);
    }

    /// Upgrade from what 0.1.x writes (a fixture of its files), then the
    /// rollback round trip: a key-only change made by the old version is
    /// imported; another URL is not.
    #[cfg(target_os = "linux")]
    #[test]
    fn rollback_and_reupgrade() {
        let (a, other) = (gateway("A"), gateway("O"));
        let sandbox = Sandbox::new();
        // Installed by the new version, then "rolled back": 0.1.x init with
        // the same URL and a new key rewrites config.json and the settings.
        sandbox.init(&a.url, "TEST_ONLY_KEY_A1");
        sandbox.run(&[
            "init-codex",
            "--base-url",
            &other.url,
            "--api-key",
            "TEST_ONLY_CODEX",
        ]);
        let codex_before = sandbox.config()["providers"]["codex"].clone();
        let old_init = |url: &str, key: &str| {
            let path = sandbox.aitp_dir().join("config.json");
            let mut config = sandbox.config();
            config["providers"]["claude"] = serde_json::json!({"base_url": url, "api_key": key});
            config["base_url"] = url.into();
            config["api_key"] = key.into();
            std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
            let settings_path = sandbox.home.join(".claude/settings.json");
            let mut settings = read_json(&settings_path);
            settings["env"]["CLAUDE_CODE_OAUTH_TOKEN"] = key.into();
            std::fs::write(
                &settings_path,
                serde_json::to_vec_pretty(&settings).unwrap(),
            )
            .unwrap();
        };
        old_init(&a.url, "TEST_ONLY_KEY_A2");
        // Re-upgrade: the proxy start imports the key, grants it to the
        // session that holds it, and moves the settings to the secret.
        let _background = Background(&sandbox);
        sandbox.run_managed(&["start"]);
        let store = sandbox.store();
        assert_eq!(store["providers"][0]["credential"], "TEST_ONLY_KEY_A2");
        assert_eq!(store["legacy_grants"][0]["reason"], "import");
        assert!(sandbox.token().starts_with("aitp-local-"));
        assert_eq!(sandbox.config()["providers"]["codex"], codex_before);
        // The session started under the old version still reaches A.
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request("TEST_ONLY_KEY_A2"),
        );
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
        // 0.1.x init with another URL: not imported, a notice, and its
        // session gets 401 with the init hint; nothing reaches either side.
        sandbox.run_managed(&["stop"]);
        old_init(&other.url, "TEST_ONLY_KEY_O1");
        let text = sandbox.run_managed(&["profile", "list"]);
        assert!(text.contains("检测到本版本之外的修改"), "{text}");
        sandbox.run_managed(&["start"]);
        let seen = (
            a.seen.lock().unwrap().len(),
            other.seen.lock().unwrap().len(),
        );
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request("TEST_ONLY_KEY_O1"),
        );
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        assert!(response.contains("init"), "{response}");
        assert_eq!(
            (
                a.seen.lock().unwrap().len(),
                other.seen.lock().unwrap().len()
            ),
            seen
        );
        assert_eq!(sandbox.store()["providers"].as_array().unwrap().len(), 1);
        // The hint followed: init with the other URL is applied by the
        // running proxy (no restart); the secret now reaches it.
        let pid = sandbox.proxy_pid();
        let text = sandbox.run_managed(&[
            "init",
            "--base-url",
            &other.url,
            "--api-key",
            "TEST_ONLY_KEY_O1",
        ]);
        assert!(text.contains("代理已生效"), "{text}");
        assert_eq!(sandbox.proxy_pid(), pid);
        let response = through_proxy(
            &sandbox,
            "api.anthropic.com",
            &claude_request(&sandbox.token()),
        );
        assert!(response.contains(r#"{"gw":"O"}"#), "{response}");
        assert_eq!(sandbox.config()["providers"]["codex"], codex_before);
    }

    #[test]
    fn help_lists_the_profile_commands_after_the_usage() {
        let sandbox = Sandbox::new();
        let text = sandbox.run(&["--help"]);
        let usage_end = text
            .find("use it only after consenting to this user-wide trust.")
            .unwrap();
        let tail = text.find("aitp provider list").unwrap();
        assert!(tail > usage_end, "{text}");
        assert!(text.contains("aitp profile use <id|name>"), "{text}");
        assert!(text.contains("aitp profile edit <id|name>"), "{text}");
        // Indented like the other usage lines.
        assert!(text.contains("\n  aitp rotate-secret "), "{text}");
        assert_eq!(
            text.contains("aitp ui [--no-open]"),
            cfg!(feature = "ui"),
            "{text}"
        );
    }

    /// Without the `ui` feature the command does not exist.
    #[cfg(not(feature = "ui"))]
    #[test]
    fn ui_is_an_unknown_command_without_the_feature() {
        let sandbox = Sandbox::new();
        for args in [&["ui"][..], &["ui", "--no-open"][..]] {
            let (code, text) = sandbox.exit(args);
            assert_ne!(code, Some(0), "{text}");
            assert!(text.contains("Unknown command: ui"), "{text}");
        }
    }

    /// What 0.1.x leaves behind (config.json route, its key in the Claude
    /// settings, no provider store), made here from a fresh init.
    fn legacy_files(sandbox: &Sandbox, url: &str, key: &str) {
        sandbox.init(URL_A, "TEST_ONLY_KEY_INIT");
        for entry in std::fs::read_dir(sandbox.aitp_dir()).unwrap() {
            let entry = entry.unwrap();
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("providers.")
            {
                std::fs::remove_file(entry.path()).unwrap();
            }
        }
        let path = sandbox.aitp_dir().join("config.json");
        let mut config = sandbox.config();
        config["providers"]["claude"] = serde_json::json!({"base_url": url, "api_key": key});
        config["base_url"] = url.into();
        config["api_key"] = key.into();
        std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let settings_path = sandbox.home.join(".claude/settings.json");
        let mut settings = read_json(&settings_path);
        settings["env"]["CLAUDE_CODE_OAUTH_TOKEN"] = key.into();
        std::fs::write(
            &settings_path,
            serde_json::to_vec_pretty(&settings).unwrap(),
        )
        .unwrap();
    }

    /// Names and bytes of the files in `dir`.
    fn dir_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                (name, std::fs::read(entry.path()).unwrap_or_default())
            })
            .collect();
        files.sort();
        files
    }

    /// After an update from 0.1.x, before the proxy started: the list
    /// commands show the route the next start migrates (no "run init"),
    /// write nothing, and --json still lists only what is saved.
    #[test]
    fn lists_show_a_pending_migration_without_writing() {
        let sandbox = Sandbox::new();
        legacy_files(&sandbox, URL_B, "TEST_ONLY_KEY_LEGACY1");
        let settings_path = sandbox.home.join(".claude/settings.json");
        let (files, settings) = (dir_files(&sandbox.aitp_dir()), snapshot(&settings_path));
        for args in [&["profile", "list"][..], &["provider", "list"][..]] {
            let (code, text) = sandbox.exit(args);
            assert_eq!(code, Some(0), "{text}");
            assert!(text.contains("(pending)"), "{text}");
            assert!(text.contains(URL_B), "{text}");
            assert!(text.contains("not saved yet:"), "{text}");
            assert!(text.contains("`aitp start`"), "{text}");
            assert!(!text.contains("init` first"), "{text}");
            assert!(!text.contains("TEST_ONLY_KEY_LEGACY1"), "{text}");
        }
        for args in [
            &["profile", "list", "--json"][..],
            &["provider", "list", "--json"][..],
        ] {
            let (success, stdout, stderr) = sandbox.output_split(&mut sandbox.command(args));
            assert!(!success, "{stdout}{stderr}");
            assert!(stdout.is_empty(), "{stdout}");
            assert!(
                stderr.contains("--json lists saved providers only"),
                "{stderr}"
            );
            assert!(stderr.contains("`aitp start`"), "{stderr}");
            assert_eq!(sandbox.exit(args).0, Some(1));
        }
        // With Codex in its own environment a bare `start` would select it:
        // the hint names the environment that was listed.
        let codex_home = sandbox.home.join("codex-elsewhere");
        std::fs::create_dir_all(&codex_home).unwrap();
        let mut command = sandbox.command(&["profile", "list"]);
        command.env("CODEX_HOME", &codex_home);
        let (success, text) = sandbox.output(&mut command);
        assert!(success, "{text}");
        assert!(text.contains("(pending)"), "{text}");
        assert!(
            text.contains("`aitp --environment default start`"),
            "{text}"
        );
        assert!(!sandbox.aitp_dir().join("providers.json").exists());
        assert_eq!(dir_files(&sandbox.aitp_dir()), files);
        assert_eq!(snapshot(&settings_path), settings);
        // The next provider/profile change migrates it, as announced.
        let (code, text) = sandbox.exit(&["profile", "use", "127.0.0.1:9"]);
        assert_eq!(code, Some(0), "{text}");
        let store = sandbox.store();
        assert_eq!(store["providers"][0]["base_url"], URL_B);
        let text = sandbox.run(&["profile", "list"]);
        assert!(!text.contains("(pending)"), "{text}");
        assert!(text.contains("saved: revision"), "{text}");
        sandbox.assert_only_aitp_names();
    }

    /// A route the migration refuses (user information in the URL) is not
    /// shown as pending: init is still the way.
    #[test]
    fn lists_do_not_show_a_route_the_migration_refuses() {
        let sandbox = Sandbox::new();
        legacy_files(
            &sandbox,
            "http://user:pw@127.0.0.1:9/b",
            "TEST_ONLY_KEY_LEGACY2",
        );
        let (code, text) = sandbox.exit(&["profile", "list"]);
        assert_eq!(code, Some(1), "{text}");
        assert!(
            text.contains("no providers are saved yet; run `aitp init` first"),
            "{text}"
        );
        assert!(!text.contains("(pending)"), "{text}");
        assert!(!sandbox.aitp_dir().join("providers.json").exists());
    }
}

/// `aitp agy`: listed in the help, always on the program root's default
/// environment (no selector, whatever CLAUDE_CONFIG_DIR says), and the
/// `agy` entry keeps sign-in for `aitp agy login`.
#[test]
fn agy_commands_use_the_default_environment() {
    let sandbox = Sandbox::new();
    let help = sandbox.run(&["--help"]);
    assert!(help.contains("aitp agy login"), "{help}");
    let (success, text) =
        sandbox.output(&mut sandbox.command(&["--environment", "claude", "agy", "status"]));
    assert!(!success, "{text}");
    assert!(text.contains("default environment"), "{text}");
    let elsewhere = sandbox.root.join("claude-config");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let (success, text) = sandbox.output(
        sandbox
            .command(&["agy", "status"])
            .env("CLAUDE_CONFIG_DIR", &elsewhere),
    );
    assert!(success, "{text}");
    let shims = canonical(&sandbox.home).join(".aitp").join("shims");
    assert!(text.contains(&shims.display().to_string()), "{text}");
    assert!(text.contains("sign-in: none"), "{text}");
    assert!(!text.contains("environment:"), "{text}");
    // The launcher needs a configuration first.
    let (success, text) = sandbox.output(&mut sandbox.command(&["agy", "-p", "hi"]));
    assert!(!success, "{text}");
    assert!(text.contains("not set up yet"), "{text}");
    // Started as `agy`: sign-in belongs to `aitp agy login`.
    #[cfg(unix)]
    {
        let entry = sandbox.root.join("entry").join("agy");
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&sandbox.program, &entry).unwrap();
        for args in [&["login"][..], &["logout"][..]] {
            let (success, text) = sandbox.output(&mut sandbox.command_with(&entry, args));
            assert!(!success, "{text}");
            assert!(text.contains("aitp agy"), "{text}");
        }
    }
    for text in sandbox.printed.lock().unwrap().iter() {
        assert_eq!(foreign_name_in(text), None, "{text}");
    }
}

/// `aitp codex-provider`: help text, `init-codex` integration, multi-account
/// on the same `base_url`, masked `list --json`, `edit`, `use` projection to
/// `config.json`, active-removal refusal, `rm`, and `uninstall --yes` cleanup.
#[test]
fn codex_provider_cli_lifecycle_and_uninstall_cleanup() {
    let sandbox = Sandbox::new();
    let help = sandbox.run(&["--help"]);
    assert!(help.contains("aitp codex-provider list"), "{help}");
    assert!(help.contains("aitp codex-provider use"), "{help}");

    // Initialize Codex via init-codex (with trailing /v1 normalized away).
    sandbox.run(&[
        "init-codex",
        "--base-url",
        "http://127.0.0.1:9/codex-a/v1",
        "--api-key",
        "TEST_ONLY_CODEX_KEY_A1",
    ]);
    let aitp_dir = sandbox.home.join(".aitp");
    let store_path = aitp_dir.join("codex-providers.json");
    assert!(
        store_path.exists(),
        "init-codex must create codex-providers.json"
    );
    let store = read_json(&store_path);
    assert_eq!(store["schema_version"], 1);
    assert_eq!(store["providers"].as_array().unwrap().len(), 1);
    assert_eq!(
        store["providers"][0]["base_url"],
        "http://127.0.0.1:9/codex-a"
    );
    let first_id = store["providers"][0]["id"].as_str().unwrap().to_string();
    assert!(first_id.starts_with("cx_"), "{first_id}");

    // Add a second account on the SAME base_url with custom egress.
    sandbox.run(&[
        "codex-provider",
        "add",
        "--base-url",
        "http://127.0.0.1:9/codex-a",
        "--api-key",
        "TEST_ONLY_CODEX_KEY_A2",
        "--name",
        "Account 2",
        "--egress",
        "direct",
    ]);

    // `list --json` masks keys and never echoes plaintext secrets.
    let list_json = sandbox.run(&["codex-provider", "list", "--json"]);
    assert!(!list_json.contains("TEST_ONLY_CODEX_KEY_A1"), "{list_json}");
    assert!(!list_json.contains("TEST_ONLY_CODEX_KEY_A2"), "{list_json}");
    let listed: serde_json::Value = serde_json::from_str(&list_json).unwrap();
    let providers = listed["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 2);
    assert_eq!(providers[0]["key"], "****Y_A1");
    assert_eq!(providers[0]["active"], true);
    assert_eq!(providers[1]["name"], "Account 2");
    assert_eq!(providers[1]["egress"], "direct");
    assert_eq!(providers[1]["key"], "****Y_A2");
    assert_eq!(providers[1]["active"], false);

    // Edit Account 2's name and egress.
    sandbox.run(&[
        "codex-provider",
        "edit",
        "Account 2",
        "--name",
        "Account Two",
        "--egress",
        "http://127.0.0.1:7890",
    ]);

    // Switch active to Account Two and verify compatibility projection in config.json.
    sandbox.run(&["codex-provider", "use", "Account Two"]);
    let config = read_json(&aitp_dir.join("config.json"));
    assert_eq!(
        config["providers"]["codex"]["base_url"],
        "http://127.0.0.1:9/codex-a"
    );
    assert_eq!(
        config["providers"]["codex"]["api_key"],
        "TEST_ONLY_CODEX_KEY_A2"
    );

    // Removing the active provider must fail.
    let (ok, err_text) =
        sandbox.output(&mut sandbox.command(&["codex-provider", "rm", "Account Two"]));
    assert!(!ok, "{err_text}");
    assert!(err_text.contains("cannot remove the active"), "{err_text}");

    // Removing the inactive first provider succeeds.
    sandbox.run(&["codex-provider", "rm", &first_id]);
    let store_after = read_json(&store_path);
    assert_eq!(store_after["providers"].as_array().unwrap().len(), 1);
    assert_eq!(store_after["providers"][0]["name"], "Account Two");

    // Uninstall cleans up codex-providers.* files completely.
    sandbox.run(&["uninstall", "--yes"]);
    assert!(
        !store_path.exists(),
        "uninstall must remove codex-providers.json"
    );
    assert!(
        !aitp_dir.join("codex-providers.lock").exists(),
        "uninstall must remove codex-providers.lock"
    );
}

/// `aitp agy-provider`: help text, default-only environment enforcement,
/// `init-antigravity` integration, multi-account on same `base_url`, masked
/// `list --json`, `edit`, `use` in-place projection preserving placeholders
/// AND client token files byte-for-byte, active-removal refusal, `rm`,
/// `agy logout` preserving `agy-providers.json`, and `uninstall --yes` cleanup.
/// Serializes tests that mutate the shared Windows user `PATH` registry entry
/// (`HKCU\Environment\Path`) via `init-antigravity` / `init-grok` and
/// `uninstall --yes`, preventing concurrent uninstall plan-confirmation races.
static USER_PATH_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn agy_provider_cli_lifecycle_logout_and_uninstall_cleanup() {
    let _path_guard = USER_PATH_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let sandbox = Sandbox::new();
    let help = sandbox.run(&["--help"]);
    assert!(help.contains("aitp agy-provider list"), "{help}");
    assert!(help.contains("aitp agy-provider use"), "{help}");

    // `--environment` selector is rejected (default environment only).
    let (ok, err_text) =
        sandbox.output(&mut sandbox.command(&["--environment", "codex", "agy-provider", "list"]));
    assert!(!ok, "{err_text}");
    assert!(err_text.contains("default environment"), "{err_text}");

    // Install a dummy official `agy` CLI in `$HOME/.local/bin` so
    // `init-antigravity` passes preflight without touching the host.
    let local_bin = sandbox.home.join(".local").join("bin");
    std::fs::create_dir_all(&local_bin).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_agy = local_bin.join("agy");
        std::fs::write(&fake_agy, "#!/bin/sh\necho '1.5.32'\n").unwrap();
        std::fs::set_permissions(&fake_agy, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    {
        let fake_agy = local_bin.join("agy.exe");
        std::fs::write(&fake_agy, b"MZ").unwrap();
    }

    // Initialize Antigravity Gateway via init-antigravity.
    sandbox.run(&[
        "init-antigravity",
        "--base-url",
        "http://127.0.0.1:9/",
        "--api-key",
        "TEST_ONLY_AGY_KEY_A1",
    ]);
    let aitp_dir = sandbox.home.join(".aitp");
    let store_path = aitp_dir.join("agy-providers.json");
    assert!(
        store_path.exists(),
        "init-antigravity must create agy-providers.json"
    );
    let store = read_json(&store_path);
    assert_eq!(store["schema_version"], 1);
    assert_eq!(store["providers"].as_array().unwrap().len(), 1);
    assert_eq!(store["providers"][0]["base_url"], "http://127.0.0.1:9");
    let first_id = store["providers"][0]["id"].as_str().unwrap().to_string();
    assert!(first_id.starts_with("ag_"), "{first_id}");

    // Snapshot placeholders and client token files BEFORE hot-switch.
    let gw_before = read_json(&aitp_dir.join("agy-gateway.json"));
    let orig_refresh = gw_before["active"]["placeholder_refresh"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_access = gw_before["active"]["placeholder_access"]
        .as_str()
        .unwrap()
        .to_string();
    let cli_token_path = sandbox
        .home
        .join(".gemini")
        .join("antigravity-cli")
        .join("antigravity-oauth-token-unified");
    let standalone_token_path = sandbox
        .home
        .join(".gemini")
        .join("jetski-standalone-oauth-token-unified");
    let cli_token_before = std::fs::read(&cli_token_path).unwrap();
    let standalone_token_before = std::fs::read(&standalone_token_path).unwrap();

    // Add a second account on the SAME base_url with custom egress, even while
    // CODEX_HOME is set (agy-provider must ignore CODEX_HOME/CLAUDE_CONFIG_DIR).
    let mut add_cmd = sandbox.command(&[
        "agy-provider",
        "add",
        "--base-url",
        "http://127.0.0.1:9",
        "--api-key",
        "TEST_ONLY_AGY_KEY_A2",
        "--name",
        "Account 2",
        "--egress",
        "direct",
    ]);
    add_cmd.env("CODEX_HOME", sandbox.root.join("other-codex"));
    let (ok, add_out) = sandbox.output(&mut add_cmd);
    assert!(ok, "{add_out}");

    // `list --json` masks keys and never echoes plaintext secrets.
    let list_json = sandbox.run(&["agy-provider", "list", "--json"]);
    assert!(!list_json.contains("TEST_ONLY_AGY_KEY_A1"), "{list_json}");
    assert!(!list_json.contains("TEST_ONLY_AGY_KEY_A2"), "{list_json}");
    let listed: serde_json::Value = serde_json::from_str(&list_json).unwrap();
    let providers = listed["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 2);
    assert_eq!(providers[0]["key"], "****Y_A1");
    assert_eq!(providers[0]["active"], true);
    assert_eq!(providers[1]["name"], "Account 2");
    assert_eq!(providers[1]["egress"], "direct");
    assert_eq!(providers[1]["key"], "****Y_A2");
    assert_eq!(providers[1]["active"], false);

    // Edit Account 2's name and egress.
    sandbox.run(&[
        "agy-provider",
        "edit",
        "Account 2",
        "--name",
        "Account Two",
        "--egress",
        "http://127.0.0.1:7890",
    ]);

    // Switch active to Account Two and verify in-place projection into
    // agy-gateway.json preserves placeholders AND leaves client token files untouched!
    sandbox.run(&["agy-provider", "use", "Account Two"]);
    let gw_after = read_json(&aitp_dir.join("agy-gateway.json"));
    assert_eq!(gw_after["active"]["base_url"], "http://127.0.0.1:9");
    assert_eq!(gw_after["active"]["api_key"], "TEST_ONLY_AGY_KEY_A2");
    assert_eq!(gw_after["active"]["placeholder_refresh"], orig_refresh);
    assert_eq!(gw_after["active"]["placeholder_access"], orig_access);
    assert_eq!(gw_after["last_generation"], 2);
    assert_eq!(std::fs::read(&cli_token_path).unwrap(), cli_token_before);
    assert_eq!(
        std::fs::read(&standalone_token_path).unwrap(),
        standalone_token_before
    );

    // Removing the active provider must fail.
    let (ok, err_text) =
        sandbox.output(&mut sandbox.command(&["agy-provider", "rm", "Account Two"]));
    assert!(!ok, "{err_text}");
    assert!(err_text.contains("cannot remove the active"), "{err_text}");

    // Removing the inactive first provider succeeds.
    sandbox.run(&["agy-provider", "rm", &first_id]);
    let store_after = read_json(&store_path);
    assert_eq!(store_after["providers"].as_array().unwrap().len(), 1);
    assert_eq!(store_after["providers"][0]["name"], "Account Two");

    // `aitp agy logout` signs out of Gateway mode while PRESERVING agy-providers.json!
    sandbox.run(&["agy", "logout"]);
    assert!(
        store_path.exists(),
        "agy logout must preserve saved agy-providers.json list"
    );

    // Uninstall cleans up agy-providers.* files completely.
    sandbox.run(&["uninstall", "--yes"]);
    assert!(
        !store_path.exists(),
        "uninstall must remove agy-providers.json"
    );
    assert!(
        !aitp_dir.join("agy-providers.lock").exists(),
        "uninstall must remove agy-providers.lock"
    );
}

/// `aitp grok-provider`: help text, default-only environment enforcement,
/// `init-grok` integration, multi-account on same `base_url`, masked
/// `list --json`, `edit`, `use` in-place projection preserving placeholders
/// AND `~/.grok/auth.json` byte-for-byte, active-removal refusal, `rm`,
/// `grok logout` preserving `grok-providers.json`, and `uninstall --yes` cleanup.
#[test]
fn grok_provider_cli_lifecycle_logout_and_uninstall_cleanup() {
    let _path_guard = USER_PATH_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let sandbox = Sandbox::new();
    let help = sandbox.run(&["--help"]);
    assert!(help.contains("aitp grok-provider list"), "{help}");
    assert!(help.contains("aitp grok-provider use"), "{help}");

    // `--environment` selector is rejected (default environment only).
    let (ok, err_text) =
        sandbox.output(&mut sandbox.command(&["--environment", "codex", "grok-provider", "list"]));
    assert!(!ok, "{err_text}");
    assert!(err_text.contains("default environment"), "{err_text}");

    // Initialize Grok transparent proxy mode via init-grok.
    sandbox.run(&[
        "init-grok",
        "--base-url",
        "http://127.0.0.1:9/",
        "--api-key",
        "TEST_ONLY_GROK_KEY_G1",
    ]);
    let aitp_dir = sandbox.home.join(".aitp");
    let store_path = aitp_dir.join("grok-providers.json");
    assert!(
        store_path.exists(),
        "init-grok must create grok-providers.json"
    );
    let store = read_json(&store_path);
    assert_eq!(store["schema_version"], 1);
    assert_eq!(store["providers"].as_array().unwrap().len(), 1);
    assert_eq!(store["providers"][0]["base_url"], "http://127.0.0.1:9");
    let first_id = store["providers"][0]["id"].as_str().unwrap().to_string();
    assert!(first_id.starts_with("gk_"), "{first_id}");

    // Snapshot placeholders and ~/.grok/auth.json BEFORE hot-switch.
    let gw_before = read_json(&aitp_dir.join("grok-gateway.json"));
    let orig_refresh = gw_before["active"]["placeholder_refresh"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_access = gw_before["active"]["placeholder_access"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_path = sandbox.home.join(".grok").join("auth.json");
    let auth_before = std::fs::read(&auth_path).unwrap();

    // Add a second account on the SAME base_url with custom egress, even while
    // CODEX_HOME is set (grok-provider must ignore CODEX_HOME/CLAUDE_CONFIG_DIR).
    let mut add_cmd = sandbox.command(&[
        "grok-provider",
        "add",
        "--base-url",
        "http://127.0.0.1:9",
        "--api-key",
        "TEST_ONLY_GROK_KEY_G2",
        "--name",
        "Grok Account 2",
        "--egress",
        "direct",
    ]);
    add_cmd.env("CODEX_HOME", sandbox.root.join("other-codex"));
    let (ok, add_out) = sandbox.output(&mut add_cmd);
    assert!(ok, "{add_out}");

    // `list --json` masks keys and never echoes plaintext secrets.
    let list_json = sandbox.run(&["grok-provider", "list", "--json"]);
    assert!(!list_json.contains("TEST_ONLY_GROK_KEY_G1"), "{list_json}");
    assert!(!list_json.contains("TEST_ONLY_GROK_KEY_G2"), "{list_json}");
    let listed: serde_json::Value = serde_json::from_str(&list_json).unwrap();
    let providers = listed["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 2);
    assert_eq!(providers[0]["key"], "****Y_G1");
    assert_eq!(providers[0]["active"], true);
    assert_eq!(providers[1]["name"], "Grok Account 2");
    assert_eq!(providers[1]["egress"], "direct");
    assert_eq!(providers[1]["key"], "****Y_G2");
    assert_eq!(providers[1]["active"], false);

    // Edit Grok Account 2's name and egress.
    sandbox.run(&[
        "grok-provider",
        "edit",
        "Grok Account 2",
        "--name",
        "Grok Two",
        "--egress",
        "http://127.0.0.1:7890",
    ]);

    // Changing the gateway origin via CLI edit WITHOUT --api-key MUST be refused
    // (prevents forwarding the old API key to a different host).
    let (ok, origin_err) = sandbox.output(&mut sandbox.command(&[
        "grok-provider",
        "edit",
        "Grok Two",
        "--base-url",
        "https://other-host.example",
    ]));
    assert!(!ok, "{origin_err}");
    assert!(origin_err.contains("--api-key"), "{origin_err}");

    // Changing the gateway origin WITH an explicit --api-key succeeds, and
    // editing back to http://127.0.0.1:9 with TEST_ONLY_GROK_KEY_G2 also succeeds.
    sandbox.run(&[
        "grok-provider",
        "edit",
        "Grok Two",
        "--base-url",
        "https://other-host.example",
        "--api-key",
        "TEST_ONLY_GROK_KEY_OTHER",
    ]);
    sandbox.run(&[
        "grok-provider",
        "edit",
        "Grok Two",
        "--base-url",
        "http://127.0.0.1:9",
        "--api-key",
        "TEST_ONLY_GROK_KEY_G2",
    ]);

    // Switch active to Grok Two and verify in-place projection into
    // grok-gateway.json preserves placeholders AND leaves ~/.grok/auth.json untouched!
    sandbox.run(&["grok-provider", "use", "Grok Two"]);
    let gw_after = read_json(&aitp_dir.join("grok-gateway.json"));
    assert_eq!(gw_after["active"]["base_url"], "http://127.0.0.1:9");
    assert_eq!(gw_after["active"]["api_key"], "TEST_ONLY_GROK_KEY_G2");
    assert_eq!(gw_after["active"]["placeholder_refresh"], orig_refresh);
    assert_eq!(gw_after["active"]["placeholder_access"], orig_access);
    assert_eq!(gw_after["last_generation"], 2);
    assert_eq!(std::fs::read(&auth_path).unwrap(), auth_before);

    // Removing the active provider must fail.
    let (ok, err_text) = sandbox.output(&mut sandbox.command(&["grok-provider", "rm", "Grok Two"]));
    assert!(!ok, "{err_text}");
    assert!(err_text.contains("cannot remove the active"), "{err_text}");

    // Removing the inactive first provider succeeds.
    sandbox.run(&["grok-provider", "rm", &first_id]);
    let store_after = read_json(&store_path);
    assert_eq!(store_after["providers"].as_array().unwrap().len(), 1);
    assert_eq!(store_after["providers"][0]["name"], "Grok Two");

    // `aitp grok logout` signs out of Gateway mode while PRESERVING grok-providers.json!
    sandbox.run(&["grok", "logout"]);
    assert!(
        store_path.exists(),
        "grok logout must preserve saved grok-providers.json list"
    );

    // Uninstall cleans up grok-providers.* files completely.
    sandbox.run(&["uninstall", "--yes"]);
    assert!(
        !store_path.exists(),
        "uninstall must remove grok-providers.json"
    );
    assert!(
        !aitp_dir.join("grok-providers.lock").exists(),
        "uninstall must remove grok-providers.lock"
    );
}
