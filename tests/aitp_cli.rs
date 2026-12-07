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

fn parse_foreign_names(value: Option<&str>) -> Vec<String> {
    let mut names = vec!["ktest".to_string()];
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
    assert_eq!(parse_foreign_names(None), ["ktest"]);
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
    assert!(names.contains(&"ktest".to_string()));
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
        Self {
            _temporary: temporary,
            root,
            home,
            program,
            printed: Mutex::new(Vec::new()),
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.program);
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
            .stdin(Stdio::null());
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
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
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
        let unexplained = unexplained_occurrences(&view, other.as_bytes(), &paths);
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

/// aitp refuses to take over a Codex or editor configuration another local
/// proxy program manages, before it writes anything, and says how to
/// proceed.
#[test]
fn aitp_does_not_take_over_another_programs_codex_or_editor_configuration() {
    let gateway = "http://127.0.0.1:9";
    let refused = |sandbox: &Sandbox, args: &[&str]| {
        let (success, text) = sandbox.output(&mut sandbox.command(args));
        assert!(!success, "aitp {args:?} succeeded:\n{text}");
        assert!(
            text.contains("is managed by another local proxy program")
                || text.contains("another local proxy program; AITP does not use it"),
            "{text}"
        );
        assert!(
            text.contains("CLAUDE_CONFIG_DIR or CODEX_HOME") || text.contains("separate AITP home"),
            "{text}"
        );
        assert!(!sandbox.home.join(".aitp").join("config.json").exists());
        text
    };

    // Codex: another program's managed block.
    let sandbox = Sandbox::new();
    let env = sandbox.home.join(".codex").join(".env");
    std::fs::create_dir_all(env.parent().unwrap()).unwrap();
    std::fs::write(
        &env,
        "# BEGIN OTHER CODEX IDE (managed)\nHTTPS_PROXY=\"http://127.0.0.1:4000\"\nhttps_proxy=\"http://127.0.0.1:4000\"\n# END OTHER CODEX IDE (managed)\n",
    )
    .unwrap();
    let before = snapshot(&env);
    refused(
        &sandbox,
        &[
            "init-codex",
            "--base-url",
            gateway,
            "--api-key",
            "TEST_ONLY_AITP",
        ],
    );
    assert_eq!(snapshot(&env), before);
    assert!(!sandbox.home.join(".codex/auth.json").exists());

    // Codex: signed in with another program's placeholder.
    let sandbox = Sandbox::new();
    let auth = sandbox.home.join(".codex").join("auth.json");
    std::fs::create_dir_all(auth.parent().unwrap()).unwrap();
    let token = other_placeholder_login();
    std::fs::write(
        &auth,
        serde_json::to_vec(&serde_json::json!({"auth_mode": "chatgpt", "tokens": {"access_token": token, "id_token": token}}))
            .unwrap(),
    )
    .unwrap();
    let before = snapshot(&auth);
    refused(
        &sandbox,
        &[
            "init-codex",
            "--base-url",
            gateway,
            "--api-key",
            "TEST_ONLY_AITP",
        ],
    );
    assert_eq!(snapshot(&auth), before);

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

        let (success, text) = sandbox.output(&mut sandbox.command(&["uninstall", "--yes"]));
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
    let text = sandbox.run(&["uninstall", "--yes"]);
    let left: Vec<_> = std::fs::read_dir(&bin)
        .map(|entries| entries.map(|entry| entry.unwrap().file_name()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "{left:?}\n{text}");
    assert!(!config.exists(), "{text}");
    sandbox.assert_only_aitp_names();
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
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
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
