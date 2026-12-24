//! `aitp agy …` (AITP only, `Cli::Multi`): agy (Google Antigravity CLI)
//! signs in and refreshes through this program, which keeps the real Google
//! refresh token; agy only ever holds a placeholder (see `agy_credentials`
//! and the agy entry of the local proxy).
//!
//! - `aitp agy login [--no-browser] [--replace]`: arms a login window, runs
//!   the official `agy login` through the agy entry, and promotes the new
//!   credential once agy's own token file holds this login's placeholder.
//! - `aitp agy logout`, `aitp agy status`.
//! - `aitp agy [--] <args>`: the launcher (agy with this program's
//!   environment). An `agy` entry in `<root>/shims` (a symbolic link to this
//!   program on Unix, a copy named `agy.exe` on Windows) put first on `PATH`
//!   runs the launcher when the user types `agy`.
//!
//! Everything works on the default environment of the program root
//! (`AITP_HOME` or the default), whatever `CLAUDE_CONFIG_DIR`/`CODEX_HOME`
//! say.
use crate::agy_credentials::{self as creds, CredState, CredentialFile, CredentialStore};
use crate::brand::BRAND;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// agy's own file token store (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`),
/// relative to the home directory.
const AGY_TOKEN_FILE: &str = ".gemini/antigravity-cli/antigravity-oauth-token-unified";
/// agy writes this next to its token file once a login completed.
const AGY_SESSION_SUFFIX: &str = "-session";
/// Brand-independent lock file next to agy's token file (`B6`). Always
/// acquired non-blockingly (`try_lock`) in every caller so cross-root and
/// cross-command deadlock is impossible.
pub(crate) const TOKEN_LOCK_FILE: &str = ".agy-token.lock";
const TOKEN_LOCK_BUSY_MSG: &str =
    "another antigravity setup, login, or uninstall is updating the shared agy token file";
const GATEWAY_ACCESS_TTL_SECS: i64 = 3599;
/// The directory of the `agy` entry, under the program root.
pub(crate) const SHIMS_DIR: &str = "shims";
/// Windows: the entry copy's record of the program and root it runs.
pub(crate) const SHIM_RECORD: &str = "agy-shim.json";
/// What this program wrote into shell files and the user PATH (uninstall
/// removes exactly that).
pub(crate) const SHELL_STATE_FILE: &str = "agy-shell.json";
const AGY_TOKEN_MAX: usize = 64 * 1024;
/// Environment of the agy child that would make it sign in another way or
/// trust or route elsewhere.
const CONFLICTING_ENV: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "AGY_CA_CERT",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "AGY_ADC_AUTH",
    "GOOGLE_APPLICATION_CREDENTIALS",
];
const PROXY_ENV: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];
/// The launcher refuses to nest deeper than this (an entry that resolved to
/// itself).
const MAX_DEPTH: u32 = 2;
/// How long the agy listener may take to answer after a (re)start.
const READY_WAIT: Duration = Duration::from_secs(10);

fn depth_variable() -> String {
    format!("{}_AGY_DEPTH", BRAND.binary_name.to_ascii_uppercase())
}

/// Set by the Windows entry for the program it starts (which removes it
/// for agy): an entry that sees it was started by an entry.
fn forwarded_variable() -> String {
    format!("{}_AGY_ENTRY", BRAND.binary_name.to_ascii_uppercase())
}

/// Windows: a record the entry `exe` may follow: an absolute program that
/// is neither an entry (its own name, a record next to it) nor the entry
/// itself, for the root whose entry directory holds `exe`, and (for v2)
/// belonging to this brand.
#[cfg(windows)]
fn trusted_record(record: &ShimRecord, exe: &Path) -> bool {
    let program = &record.program;
    let entry_dir = exe.parent().and_then(|dir| dunce::canonicalize(dir).ok());
    record.matches_brand()
        && program.is_absolute()
        && record.root.is_absolute()
        && program.is_file()
        && !program
            .file_stem()
            .is_some_and(|stem| stem.eq_ignore_ascii_case("agy"))
        && !program.with_file_name(SHIM_RECORD).exists()
        && identity(program).is_some()
        && identity(program) != identity(exe)
        && entry_dir.is_some()
        && dunce::canonicalize(record.root.join(SHIMS_DIR)).ok() == entry_dir
}

// ------------------------------------------------------------------ commands

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AgyCommand {
    Login {
        no_browser: bool,
        replace: bool,
    },
    Logout,
    Status,
    /// The launcher: agy with these arguments.
    Run(Vec<String>),
}

impl AgyCommand {
    /// Whether it writes this program's private state.
    pub(crate) fn writes_private_state(&self) -> bool {
        matches!(self, Self::Login { .. } | Self::Logout)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InitAntigravityArgs {
    pub(crate) base_url: String,
    pub(crate) api_key: String,
    pub(crate) brief: bool,
    pub(crate) replace: bool,
}

fn init_antigravity_usage() -> String {
    let bin = BRAND.binary_name;
    format!(
        "Usage:\n  {bin} init-antigravity --base-url <url> [--api-key <key>] [--replace] [--brief]\n  {bin} init-antigravity <base_url> <api_key> [--replace] [--brief]"
    )
}

pub(crate) fn usage_lines() -> String {
    let bin = BRAND.binary_name;
    let mut text = format!(
        "\n  {bin} init-antigravity --base-url <url> [--api-key <key>] [--replace] [--brief]  # configure Antigravity Gateway mode\n"
    );
    if crate::policy().cli == crate::product_policy::Cli::Multi {
        text.push_str(&format!(
            "  {bin} agy login [--no-browser] [--replace]                       # sign in to agy through {bin}\n"
        ));
    }
    text.push_str(&format!(
        "  {bin} agy logout                                                 # sign out of agy\n  {bin} agy status                                                 # show the agy setup and mode\n  {bin} agy [--] [agy arguments]                                   # run agy through {bin} (what the `agy` entry does)\n  {bin} doctor antigravity                                         # check Antigravity configuration"
    ));
    text
}

/// Parses `<bin> init-antigravity ...` without ever echoing raw secret values.
pub(crate) fn parse_init_antigravity(args: &[String]) -> Result<InitAntigravityArgs> {
    let mut base_url: Option<String> = None;
    let mut api_key: Option<String> = None;
    let mut brief = false;
    let mut replace = false;
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--base-url" => {
                i += 1;
                let value = args.get(i).with_context(|| {
                    format!(
                        "Missing value for --base-url\n\n{}",
                        init_antigravity_usage()
                    )
                })?;
                if base_url.replace(value.clone()).is_some() {
                    bail!("--base-url given twice");
                }
            }
            "--api-key" => {
                i += 1;
                let value = args.get(i).with_context(|| {
                    format!(
                        "Missing value for --api-key\n\n{}",
                        init_antigravity_usage()
                    )
                })?;
                if api_key.replace(value.clone()).is_some() {
                    bail!("--api-key given twice");
                }
            }
            "--brief" => brief = true,
            "--replace" => replace = true,
            "-h" | "--help" => bail!("{}", init_antigravity_usage()),
            _ if arg.starts_with("--base-url=") => {
                let value = &arg["--base-url=".len()..];
                if base_url.replace(value.to_string()).is_some() {
                    bail!("--base-url given twice");
                }
            }
            _ if arg.starts_with("--api-key=") => {
                let value = &arg["--api-key=".len()..];
                if api_key.replace(value.to_string()).is_some() {
                    bail!("--api-key given twice");
                }
            }
            _ if arg.starts_with('-') => {
                // Only show the option name (never a value after `=`).
                let name = arg.split('=').next().unwrap_or(arg);
                bail!(
                    "Unknown option for `init-antigravity`: {name}\n\n{}",
                    init_antigravity_usage()
                );
            }
            value => {
                if positionals.len() >= 2 {
                    bail!(
                        "Unexpected positional argument for `init-antigravity` (value not shown)\n\n{}",
                        init_antigravity_usage()
                    );
                }
                positionals.push(value.to_string());
            }
        }
        i += 1;
    }

    let mut iter = positionals.into_iter();
    if base_url.is_none()
        && let Some(value) = iter.next()
    {
        base_url = Some(value);
    }
    if api_key.is_none()
        && let Some(value) = iter.next()
    {
        api_key = Some(value);
    }
    if iter.next().is_some() {
        bail!(
            "Unexpected positional argument for `init-antigravity` (value not shown)\n\n{}",
            init_antigravity_usage()
        );
    }

    let raw_url = base_url
        .with_context(|| format!("--base-url is required\n\n{}", init_antigravity_usage()))?;
    let base_url = crate::agy_gateway::validate_gateway_base_url(&raw_url)?;
    let raw_key = match api_key {
        Some(key) => key,
        None => read_secret_from_tty(&format!("Antigravity Gateway API key for {base_url}: "))?,
    };
    let api_key = crate::agy_gateway::validate_gateway_api_key(&raw_key)?;

    Ok(InitAntigravityArgs {
        base_url,
        api_key,
        brief,
        replace,
    })
}

#[cfg(unix)]
fn read_secret_from_tty_file(tty: std::fs::File, prompt: &str) -> Result<String> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::io::AsRawFd;
    // Declare `tty` BEFORE `_restore` so Rust drops `_restore` FIRST while
    // `tty`'s descriptor is STILL open (`B1`).
    let fd = tty.as_raw_fd();
    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
        bail!("--api-key is required (terminal attributes unavailable)");
    }
    struct RestoreTermios {
        fd: libc::c_int,
        original: libc::termios,
    }
    impl Drop for RestoreTermios {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            }
        }
    }
    let mut hidden = original;
    hidden.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } != 0 {
        bail!("--api-key is required (could not disable terminal echo)");
    }
    let _restore = RestoreTermios { fd, original };
    let mut writer = tty.try_clone()?;
    write!(writer, "{prompt}")?;
    writer.flush()?;
    let mut line = String::new();
    let mut reader = BufReader::new(&tty);
    let read_res = reader.read_line(&mut line);
    let _ = writeln!(writer);
    let _ = writer.flush();
    read_res.context("failed to read API key from terminal")?;
    // Strip only trailing line endings so raw control chars inside the key
    // are still rejected by validate_gateway_api_key.
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    Ok(line)
}

fn read_secret_from_tty(prompt: &str) -> Result<String> {
    let bin = BRAND.binary_name;
    #[cfg(unix)]
    {
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .with_context(|| {
                format!(
                    "--api-key is required (no terminal to prompt for it; run `{bin} init-antigravity --base-url <url> --api-key <key>`)"
                )
            })?;
        read_secret_from_tty_file(tty, prompt)
    }
    #[cfg(windows)]
    {
        use std::io::{BufRead, Write};
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut mode: u32 = 0;
        if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
            bail!(
                "--api-key is required (no interactive console to prompt for it; run `{bin} init-antigravity --base-url <url> --api-key <key>`)"
            );
        }
        struct RestoreConsoleMode {
            handle: windows_sys::Win32::Foundation::HANDLE,
            mode: u32,
        }
        impl Drop for RestoreConsoleMode {
            fn drop(&mut self) {
                unsafe {
                    SetConsoleMode(self.handle, self.mode);
                }
            }
        }
        if unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) } == 0 {
            bail!("--api-key is required (could not disable console echo)");
        }
        let _restore = RestoreConsoleMode { handle, mode };
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        let read_res = std::io::stdin().lock().read_line(&mut line);
        eprintln!();
        read_res.context("failed to read API key from console")?;
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        Ok(line)
    }
}

fn usage() -> String {
    let bin = BRAND.binary_name;
    if crate::policy().cli == crate::product_policy::Cli::Multi {
        format!(
            "Usage:\n  {bin} agy login [--no-browser] [--replace]\n  {bin} agy logout\n  {bin} agy status\n  {bin} agy [--] [agy arguments]"
        )
    } else {
        format!("Usage:\n  {bin} agy logout\n  {bin} agy status\n  {bin} agy [--] [agy arguments]")
    }
}

/// `aitp agy …`.
pub(crate) fn parse(args: &[String]) -> Result<AgyCommand> {
    parse_with_cli(args, crate::policy().cli)
}

fn parse_with_cli(args: &[String], cli: crate::product_policy::Cli) -> Result<AgyCommand> {
    let bin = BRAND.binary_name;
    match args.first().map(String::as_str) {
        Some("login") => {
            if cli != crate::product_policy::Cli::Multi {
                bail!(
                    "Antigravity Broker `login` is not available in this build; run `{bin} init-antigravity --base-url <url>` to configure Gateway mode"
                );
            }
            let (mut no_browser, mut replace) = (false, false);
            for arg in &args[1..] {
                match arg.as_str() {
                    "--no-browser" => no_browser = true,
                    "--replace" => replace = true,
                    other => bail!(
                        "Unexpected argument after agy login: {other}\n\n{}",
                        usage()
                    ),
                }
            }
            Ok(AgyCommand::Login {
                no_browser,
                replace,
            })
        }
        Some(command @ ("logout" | "status")) => {
            if let Some(extra) = args.get(1) {
                bail!(
                    "Unexpected argument after agy {command}: {extra}\n\n{}",
                    usage()
                );
            }
            Ok(if command == "logout" {
                AgyCommand::Logout
            } else {
                AgyCommand::Status
            })
        }
        Some("--") => Ok(AgyCommand::Run(args[1..].to_vec())),
        _ => Ok(AgyCommand::Run(args.to_vec())),
    }
}

/// Refuses managed `agy login` / `agy logout` subcommands when routed through
/// this program, preserving `--version`, `--help`, and `login --status`.
fn refuse_managed_agy_subcommand(args: &[String], gateway: bool) -> Result<()> {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    match args.first().map(String::as_str) {
        Some("login") if args[1..] == ["--status".to_string()] => Ok(()),
        Some("login") => {
            if gateway || crate::policy().cli != crate::product_policy::Cli::Multi {
                bail!(
                    "agy is managed in Gateway mode by {product}: run `{bin} init-antigravity --base-url <url>` (or `{bin} agy logout` first)"
                );
            }
            bail!(
                "agy signs in through {product} here: run `{bin} agy login` (add --no-browser to paste the code by hand)"
            );
        }
        Some("logout") => bail!("agy signs out through {product} here: run `{bin} agy logout`"),
        _ => Ok(()),
    }
}

/// `agy …` through the entry: agy's own arguments, except its sign-in
/// commands, which this program owns. On Windows, `prepare_entry` forwards
/// to `<program> agy -- <args>` where `launch` enforces the mode-aware check.
pub(crate) fn parse_entry(args: &[String]) -> Result<AgyCommand> {
    #[cfg(not(windows))]
    {
        let gateway = crate::environment_scope::layout()
            .ok()
            .is_some_and(|(_, root)| {
                matches!(
                    crate::agy_gateway::read_listener_inspect(&root),
                    Ok(crate::agy_gateway::ListenerRead::V2(cfg))
                        if cfg.mode == crate::agy_gateway::AgyMode::Gateway
                )
            });
        refuse_managed_agy_subcommand(args, gateway)?;
    }
    Ok(AgyCommand::Run(args.to_vec()))
}

/// Whether this process was started as the `agy` entry: on Unix through the
/// symbolic link (its name in `argv[0]`), on Windows as the `agy.exe` copy.
pub(crate) fn invoked_as_entry() -> bool {
    #[cfg(windows)]
    let name = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.file_stem().map(OsStr::to_os_string));
    #[cfg(not(windows))]
    let name = std::env::args_os()
        .next()
        .and_then(|first| Path::new(&first).file_name().map(OsStr::to_os_string));
    name.is_some_and(|name| name.eq_ignore_ascii_case("agy"))
}

/// The entry's work before the command runs. Unix: the program root of the
/// entry that ran (`AITP_HOME` unless set). Windows: the copy runs the
/// program it records and passes its exit code on (never returns).
pub(crate) fn prepare_entry() -> Result<()> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().context("failed to resolve the agy entry")?;
        // An entry started by an entry: a loop between copies.
        if std::env::var_os(forwarded_variable()).is_some() || current_depth() >= MAX_DEPTH {
            bail!(
                "the agy entry started itself again; run `{} agy login` to repair it",
                BRAND.binary_name
            );
        }
        let record = read_shim_record(&exe.with_file_name(SHIM_RECORD))
            .filter(|record| trusted_record(record, &exe))
            .with_context(|| {
                format!(
                    "the agy entry has no valid record of its program; run `{} agy login` again",
                    BRAND.binary_name
                )
            })?;
        let mut command = std::process::Command::new(&record.program);
        command
            .arg("agy")
            .arg("--")
            .args(std::env::args_os().skip(1))
            .env(forwarded_variable(), "1");
        if std::env::var_os(BRAND.env.home).is_none() && !is_default_root(&record.root) {
            command.env(BRAND.env.home, &record.root);
        }
        let status = run_waiting(&mut command)
            .with_context(|| format!("failed to run {}", record.program.display()))?;
        std::process::exit(status.code().unwrap_or(1));
    }
    #[cfg(not(windows))]
    {
        if std::env::var_os(BRAND.env.home).is_some() {
            return Ok(());
        }
        let Some(root) = unix_entry_root() else {
            return Ok(());
        };
        if !is_default_root(&root) {
            // SAFETY: the entry runs this before any other thread exists
            // (the first thing `run_with` does for it).
            unsafe { std::env::set_var(BRAND.env.home, &root) };
        }
        Ok(())
    }
}

/// Whether `root` is the program root without `AITP_HOME`.
fn is_default_root(root: &Path) -> bool {
    let Ok((_, default)) = crate::environment_scope::layout() else {
        return false;
    };
    crate::environment_scope::normalize(root).is_ok_and(|root| root == default)
}

/// The program root of the entry that ran: the `shims` directory holding
/// the `agy` named by `argv[0]` (found on `PATH` when it has no directory).
#[cfg(not(windows))]
fn unix_entry_root() -> Option<PathBuf> {
    let first = PathBuf::from(std::env::args_os().next()?);
    let entry = if first.components().count() > 1 {
        first
    } else {
        let path = std::env::var_os("PATH")?;
        let exe = std::fs::canonicalize(std::env::current_exe().ok()?).ok()?;
        std::env::split_paths(&path)
            .map(|directory| directory.join("agy"))
            .find(|candidate| std::fs::canonicalize(candidate).ok().as_ref() == Some(&exe))?
    };
    let parent = entry.parent()?;
    let directory = std::fs::canonicalize(parent)
        .or_else(|_| std::path::absolute(parent))
        .ok()?;
    (directory.file_name()? == SHIMS_DIR).then(|| directory.parent().map(Path::to_path_buf))?
}

// ------------------------------------------------------------------ paths

struct Paths {
    root: PathBuf,
    home: PathBuf,
}

impl Paths {
    fn resolve() -> Result<Self> {
        let (home, root) = crate::environment_scope::layout()?;
        if let (parent, Some(_)) = crate::service_ops::service_root_of(&root) {
            bail!(
                "{} names an environment of {}; agy uses the program root's default environment (set {} to the root)",
                root.display(),
                parent.display(),
                BRAND.env.home
            );
        }
        Ok(Self { root, home })
    }

    fn store(&self) -> CredentialStore {
        CredentialStore::new(self.root.clone())
    }

    fn shims(&self) -> PathBuf {
        self.root.join(SHIMS_DIR)
    }

    fn agy_token(&self) -> PathBuf {
        agy_token_path(&self.home)
    }
}

pub(crate) fn agy_token_path(home: &Path) -> PathBuf {
    home.join(AGY_TOKEN_FILE)
}

pub(crate) fn agy_session_path(token: &Path) -> PathBuf {
    let mut name = token.as_os_str().to_os_string();
    name.push(AGY_SESSION_SUFFIX);
    PathBuf::from(name)
}

pub(crate) fn agy_token_lock_path(home: &Path) -> PathBuf {
    home.join(".gemini")
        .join("antigravity-cli")
        .join(TOKEN_LOCK_FILE)
}

/// Brand-independent non-blocking token lock (`B6`). Creates the parent dir
/// when missing (used by `init-antigravity`, Broker `agy login`, `agy logout`).
pub(crate) fn try_lock_token_file(home: &Path) -> Result<std::fs::File> {
    let path = agy_token_lock_path(home);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let file = crate::private_file::open_lock(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => bail!("{TOKEN_LOCK_BUSY_MSG}"),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

/// Read-safe non-blocking token lock for `uninstall`: returns `Ok(None)` when
/// `~/.gemini/antigravity-cli` does not exist (never creates Google's dir).
/// The lock file stays persistent — never unlinked on error or drop (`B8`) so
/// cross-root serialization on Unix inode locks cannot be broken.
pub(crate) fn try_lock_token_file_if_present(home: &Path) -> Result<Option<std::fs::File>> {
    let path = agy_token_lock_path(home);
    let Some(parent) = path.parent() else {
        return Ok(None);
    };
    if !parent.is_dir() {
        return Ok(None);
    }
    let file = crate::private_file::open_lock(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => bail!("{TOKEN_LOCK_BUSY_MSG}"),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

fn logout_pending_marker_path(token_path: &Path) -> PathBuf {
    token_path.with_file_name(format!(".agy-logout-pending.{}", BRAND.binary_name))
}

fn write_logout_pending_marker(token_path: &Path, root: &Path) -> Result<()> {
    let marker = logout_pending_marker_path(token_path);
    let payload = serde_json::json!({ "root": root.to_string_lossy() });
    let bytes = serde_json::to_vec(&payload)?;
    crate::private_file::write(&marker, &bytes)
}

fn logout_pending_marker_matches(token_path: &Path, root: &Path) -> bool {
    let marker = logout_pending_marker_path(token_path);
    let Ok(bytes) = std::fs::read(&marker) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    value.get("root").and_then(|v| v.as_str()) == Some(&*root.to_string_lossy())
}

fn clear_logout_pending_marker(token_path: &Path, root: &Path) {
    if logout_pending_marker_matches(token_path, root) {
        let _ = creds::remove_if_present(&logout_pending_marker_path(token_path));
    }
}

// ------------------------------------------------------------------ agy's token file

/// What agy's own token file holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AgyToken {
    Missing,
    /// Not a regular file (a symbolic link, a directory, …): never written
    /// over nor removed.
    NotRegular,
    /// A regular file that cannot be checked (unreadable, too large, not
    /// the expected JSON, duplicate keys, no refresh token).
    Unusable(&'static str),
    RefreshToken(String),
}

#[derive(Deserialize)]
struct TokenFile {
    token: TokenPart,
    #[serde(default)]
    auth_method: Option<String>,
    #[serde(default)]
    unified: Option<bool>,
}

#[derive(Deserialize)]
struct TokenPart {
    refresh_token: String,
    #[serde(default)]
    access_token: Option<String>,
}

/// Validates whether `bytes` matches a Gateway placeholder token file exactly
/// (both `refresh_token` AND `access_token`, plus `auth_method`/`unified`, `N3`).
pub(crate) fn matches_gateway_token_bytes(
    bytes: &[u8],
    gw: &crate::agy_gateway::GatewayCredentials,
) -> bool {
    let Ok(parsed) = serde_json::from_slice::<TokenFile>(bytes) else {
        return false;
    };
    creds::constant_time_eq(&parsed.token.refresh_token, gw.placeholder_refresh.expose())
        && parsed
            .token
            .access_token
            .as_deref()
            .is_some_and(|at| creds::constant_time_eq(at, gw.placeholder_access.expose()))
        && parsed.auth_method.as_deref() == Some("consumer")
        && parsed.unified == Some(true)
}

/// agy's token file in `bytes` (a field given twice is refused).
pub(crate) fn parse_agy_token(bytes: &[u8]) -> AgyToken {
    match serde_json::from_slice::<TokenFile>(bytes) {
        Ok(file) if !file.token.refresh_token.is_empty() => {
            AgyToken::RefreshToken(file.token.refresh_token)
        }
        Ok(_) => AgyToken::Unusable("no refresh token"),
        Err(_) => AgyToken::Unusable("not the expected JSON"),
    }
}

/// agy's token file and the bytes it was read from (one read).
pub(crate) fn read_agy_token_bytes(path: &Path) -> (AgyToken, Option<Vec<u8>>) {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (AgyToken::Missing, None);
        }
        Err(_) => return (AgyToken::Unusable("unreadable"), None),
    };
    if !meta.file_type().is_file() {
        return (AgyToken::NotRegular, None);
    }
    if meta.len() > AGY_TOKEN_MAX as u64 {
        return (AgyToken::Unusable("too large"), None);
    }
    match std::fs::read(path) {
        Ok(bytes) if bytes.len() <= AGY_TOKEN_MAX => (parse_agy_token(&bytes), Some(bytes)),
        Ok(_) => (AgyToken::Unusable("too large"), None),
        Err(_) => (AgyToken::Unusable("unreadable"), None),
    }
}

pub(crate) fn read_agy_token(path: &Path) -> AgyToken {
    read_agy_token_bytes(path).0
}

/// Whether `path` is a regular file (not followed through a link).
pub(crate) fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

/// Every placeholder `file` knows.
fn known_placeholders(file: Option<&CredentialFile>) -> Vec<String> {
    file.into_iter()
        .flat_map(|file| {
            file.active
                .iter()
                .map(|active| active.placeholder.clone())
                .chain(
                    file.pending
                        .iter()
                        .map(|pending| pending.placeholder.clone()),
                )
                .chain(file.retired.iter().cloned())
        })
        .collect()
}

/// Whether `token` (from agy's file) is a placeholder this program root
/// recorded (active, pending or retired) and of the generated shape: the only
/// proof that the file is this root's to replace or remove. Another root's
/// placeholder or a forged one never is.
pub(crate) fn is_recorded_placeholder(token: &str, file: Option<&CredentialFile>) -> bool {
    creds::is_placeholder_shape(token)
        && known_placeholders(file)
            .iter()
            .any(|known| creds::constant_time_eq(known, token))
}

/// Removes agy's token file and its session marker when the file holds a
/// placeholder this root recorded (Broker or Gateway); what was done. The file
/// is moved aside first and removed only when it still holds the bytes that
/// were checked (a sign-in written meanwhile is put back or kept). A durable
/// `.agy-logout-pending.<brand>` marker proves ownership of an empty
/// `-session` left behind if removal was interrupted between the two files.
fn remove_agy_files_if_ours(
    token_path: &Path,
    root: &Path,
    broker: Option<&CredentialFile>,
    gw: Option<&crate::agy_gateway::GatewayStoreFile>,
) -> Result<String> {
    let (token, checked) = read_agy_token_bytes(token_path);
    match token {
        AgyToken::Missing => {
            let session = agy_session_path(token_path);
            if read_session(&session) == Session::Empty
                && logout_pending_marker_matches(token_path, root)
            {
                creds::remove_if_present(&session)?;
                clear_logout_pending_marker(token_path, root);
                return Ok(format!("removed agy's leftover {}", session.display()));
            }
            Ok("agy has no saved sign-in".into())
        }
        AgyToken::NotRegular => Ok(format!(
            "agy's token file {} is not a regular file; left as it is",
            token_path.display()
        )),
        AgyToken::Unusable(why) => Ok(format!(
            "agy's token file {} was left as it is ({why})",
            token_path.display()
        )),
        AgyToken::RefreshToken(token)
            if crate::agy_gateway::is_recorded_any_placeholder(&token, broker, gw) =>
        {
            write_logout_pending_marker(token_path, root)?;
            let name = token_path
                .file_name()
                .and_then(OsStr::to_str)
                .unwrap_or("token");
            let aside = token_path.with_file_name(format!(
                ".{name}.{}-logout-{}",
                BRAND.binary_name,
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::rename(token_path, &aside)
                .with_context(|| format!("failed to remove {}", token_path.display()))?;
            let unchanged = is_regular_file(&aside)
                && std::fs::read(&aside).ok().as_deref() == checked.as_deref();
            if !unchanged {
                clear_logout_pending_marker(token_path, root);
                if std::fs::symlink_metadata(token_path).is_err() {
                    std::fs::rename(&aside, token_path)
                        .with_context(|| format!("failed to put {} back", token_path.display()))?;
                    return Ok(format!(
                        "agy's token file {} changed meanwhile; left as it is",
                        token_path.display()
                    ));
                }
                return Ok(format!(
                    "agy's token file changed meanwhile and agy saved a new one; the changed copy is kept as {}",
                    aside.display()
                ));
            }
            creds::remove_if_present(&aside)?;
            // Only agy's marker as this program knows it: an empty file.
            let session = agy_session_path(token_path);
            if read_session(&session) == Session::Empty {
                creds::remove_if_present(&session)?;
            }
            clear_logout_pending_marker(token_path, root);
            Ok("removed agy's saved placeholder sign-in".into())
        }
        AgyToken::RefreshToken(token) => Ok(format!(
            "agy's token file {} holds {}, not this {product} home's; left as it is",
            token_path.display(),
            if creds::is_placeholder_shape(&token)
                || crate::agy_gateway::is_gateway_placeholder_shape(&token)
            {
                format!("another {} sign-in", BRAND.product_name)
            } else {
                "agy's own sign-in".to_string()
            },
            product = BRAND.product_name
        )),
    }
}

// ------------------------------------------------------------------ the real agy

/// The file identity of `path` (symbolic links followed).
#[cfg(unix)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

#[cfg(windows)]
fn identity(path: &Path) -> Option<PathBuf> {
    dunce::canonicalize(path).ok()
}

/// Whether `directory` is the entry directory of some program root (this
/// one or another): `shims` next to that root's agy state.
fn is_entry_dir(directory: &Path) -> bool {
    directory.file_name().is_some_and(|name| name == SHIMS_DIR)
        && directory.parent().is_some_and(|root| {
            [
                SHELL_STATE_FILE,
                creds::ENABLED_FILE,
                creds::CREDENTIALS_FILE,
                crate::agy_gateway::GATEWAY_FILE,
            ]
            .iter()
            .any(|file| root.join(file).exists())
        })
}

/// The official agy: the first `agy` on `search` (then the official
/// install location) that is neither this program nor an entry of it (of
/// any program root).
pub(crate) fn find_real_agy(search: &OsStr, home: &Path, shims: &Path) -> Option<PathBuf> {
    let own = std::env::current_exe().ok().and_then(|exe| identity(&exe));
    let shims_canonical = std::fs::canonicalize(shims).ok();
    let in_shims = |directory: &Path| {
        directory == shims
            || std::fs::canonicalize(directory)
                .ok()
                .is_some_and(|canonical| Some(&canonical) == shims_canonical.as_ref())
    };
    let name = if cfg!(windows) { "agy.exe" } else { "agy" };
    let fallback = home.join(".local").join("bin");
    std::env::split_paths(search)
        .chain(std::iter::once(fallback))
        .filter(|directory| {
            !directory.as_os_str().is_empty() && !in_shims(directory) && !is_entry_dir(directory)
        })
        .map(|directory| directory.join(name))
        .find(|candidate| {
            is_program(candidate)
                && identity(candidate).is_some()
                && identity(candidate) != own
                // A copy of this program made as an entry elsewhere.
                && !candidate.with_file_name(SHIM_RECORD).exists()
        })
}

#[cfg(unix)]
fn is_program(path: &Path) -> bool {
    crate::is_unix_executable(path)
}

#[cfg(windows)]
fn is_program(path: &Path) -> bool {
    path.is_file()
}

/// `PATH` without the entry directory (the agy child never finds the entry).
fn path_without(search: &OsStr, shims: &Path) -> OsString {
    let shims_canonical = std::fs::canonicalize(shims).ok();
    let kept = std::env::split_paths(search).filter(|directory| {
        !is_entry_dir(directory)
            && directory != shims
            && !std::fs::canonicalize(directory)
                .ok()
                .is_some_and(|canonical| Some(&canonical) == shims_canonical.as_ref())
    });
    std::env::join_paths(kept).unwrap_or_else(|_| search.to_os_string())
}

// ------------------------------------------------------------------ the agy entry

/// A proxy URL that points at one of `own` (this program's listeners): the
/// service started from here must not take it as its egress.
pub(crate) fn points_at(value: &str, own: &[SocketAddr]) -> bool {
    let rest = value
        .split_once("://")
        .map_or(value, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let authority = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    let Some((host, port)) = authority.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback() || address.is_unspecified());
    loopback && own.iter().any(|address| address.port() == port)
}

/// Removes from this process's environment the proxy variables that point
/// at this program's own listeners (an agy child started the entry again):
/// the service this process may start inherits the rest.
fn sanitize_proxy_environment(own: &[SocketAddr]) {
    for name in PROXY_ENV {
        if std::env::var(name).is_ok_and(|value| points_at(&value, own)) {
            // SAFETY: the agy commands run this before they start any
            // thread (nothing else reads the environment concurrently).
            unsafe { std::env::remove_var(name) };
        }
    }
}

/// The environment changes of the agy child.
pub(crate) fn child_environment(
    endpoint: SocketAddr,
    ca_cert_path: &str,
    search: &OsStr,
    shims: &Path,
    depth: u32,
) -> (Vec<&'static str>, Vec<(OsString, OsString)>) {
    let proxy = OsString::from(format!("http://{endpoint}"));
    let mut set: Vec<(OsString, OsString)> = PROXY_ENV
        .iter()
        .map(|name| (OsString::from(name), proxy.clone()))
        .collect();
    for name in ["NO_PROXY", "no_proxy"] {
        set.push((name.into(), crate::claude_launcher::LOCAL_NO_PROXY.into()));
    }
    set.push(("AGY_CA_CERT".into(), ca_cert_path.into()));
    set.push(("AGY_CLI_FORCE_FILE_TOKEN_STORAGE".into(), "1".into()));
    set.push((depth_variable().into(), (depth + 1).to_string().into()));
    set.push(("PATH".into(), path_without(search, shims)));
    (CONFLICTING_ENV.to_vec(), set)
}

fn current_depth() -> u32 {
    std::env::var(depth_variable())
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

// ------------------------------------------------------------------ readiness

/// The agy listener answers as this program: `CONNECT` to the OAuth host
/// and a TLS handshake verified with this program's CA (nothing is sent
/// after it).
pub(crate) fn probe(address: SocketAddr, ca_pem: &str) -> Result<()> {
    use std::io::{Read, Write};
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_pem.as_bytes()) {
        roots.add(cert.context("unreadable CA certificate")?)?;
    }
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    // One deadline for the whole probe (a slow peer cannot stretch it).
    let deadline = Instant::now() + Duration::from_secs(5);
    let left = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .context("the agy listener did not answer in time")
    };
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(left()?))?;
    stream.set_write_timeout(Some(left()?))?;
    let host = crate::local_proxy::agy::OAUTH_HOST;
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())?;
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.set_read_timeout(Some(left()?))?;
        if stream.read(&mut byte)? != 1 || head.len() > 1024 {
            bail!("the agy listener closed the connection");
        }
        head.push(byte[0]);
    }
    if !head.starts_with(b"HTTP/1.1 200") {
        bail!("the agy listener refused the OAuth host");
    }
    let name = rustls::pki_types::ServerName::try_from(host)?.to_owned();
    let mut connection = rustls::ClientConnection::new(std::sync::Arc::new(config), name)?;
    while connection.is_handshaking() {
        stream.set_read_timeout(Some(left()?))?;
        stream.set_write_timeout(Some(left()?))?;
        connection
            .complete_io(&mut stream)
            .context("the agy listener is not this program's (TLS)")?;
    }
    connection.send_close_notify();
    let _ = connection.complete_io(&mut stream);
    Ok(())
}

/// Whether a published agy address may be probed at all: only this
/// machine, a real port.
fn probed_address(listen: SocketAddr) -> bool {
    listen.ip().is_loopback() && listen.port() != 0
}

/// Ensures `agy-listener.json` is not in Gateway mode and is strictly readable
/// before Broker CLI commands read or mutate Broker state.
fn ensure_not_gateway_mode(root: &Path) -> Result<crate::agy_gateway::ListenerRead> {
    let listener = crate::agy_gateway::read_listener_strict(root)
        .map_err(|error| anyhow::anyhow!("cannot read agy listener state ({error})"))?;
    if matches!(
        listener,
        crate::agy_gateway::ListenerRead::V2(ref cfg)
            if cfg.mode == crate::agy_gateway::AgyMode::Gateway
    ) {
        bail!(
            "Antigravity is configured in Gateway mode; Broker commands are unavailable while Gateway mode is active"
        );
    }
    Ok(listener)
}

/// Ensures Broker mode is enabled through the v2 transactional state machine
/// (B1/B2). Callers MUST hold `agy-command.lock`.
/// - `Missing | V1Broker { .. } | V2(Disabled)` -> `commit_broker_mode`
///   (upgrades legacy v1 markers and re-enables v2 Disabled cleanly).
/// - `V2(Broker)` -> preserves existing generation untouched.
/// - `V2(Gateway)` / `Err` -> fails closed.
pub(crate) fn ensure_broker_listener_enabled(
    root: &Path,
) -> Result<crate::agy_gateway::ListenerRead> {
    let listener = ensure_not_gateway_mode(root)?;
    match listener {
        crate::agy_gateway::ListenerRead::V2(ref cfg)
            if cfg.mode == crate::agy_gateway::AgyMode::Broker =>
        {
            Ok(listener)
        }
        crate::agy_gateway::ListenerRead::Missing
        | crate::agy_gateway::ListenerRead::V1Broker { .. }
        | crate::agy_gateway::ListenerRead::V2(_) => {
            let cfg = crate::agy_gateway::commit_broker_mode(root)?;
            Ok(crate::agy_gateway::ListenerRead::V2(cfg))
        }
    }
}

/// The published agy address, once it answers as this program.
/// - For v2 Broker listener configs: requires exact mode+generation readiness
///   authenticated with `ca_key_pem` (no bare TLS fallback).
/// - For legacy v1 Broker configs: accepts BOTH a genuinely legacy v1
///   endpoint (bare TLS probe) AND a new proxy v2 `(Broker, gen=0)` endpoint
///   authenticated via `probe_readiness` (fail closed if `ca_key_pem` is
///   unreadable for v2).
fn ready_endpoint_for(
    root: &Path,
    config: &crate::AppConfig,
    ca_pem: &str,
    listener: &crate::agy_gateway::ListenerRead,
) -> Result<Option<SocketAddr>> {
    match listener {
        crate::agy_gateway::ListenerRead::V2(cfg)
            if cfg.mode == crate::agy_gateway::AgyMode::Broker =>
        {
            let ca_key_pem = std::fs::read_to_string(&config.ca_key_path)
                .with_context(|| format!("failed to read {}", config.ca_key_path))?;
            Ok(crate::agy_gateway::verify_readiness(root, ca_pem, &ca_key_pem, cfg).ok())
        }
        crate::agy_gateway::ListenerRead::V1Broker { enabled: true } => {
            let Some(endpoint) = crate::agy_gateway::read_endpoint_v2(root) else {
                return Ok(None);
            };
            if !probed_address(endpoint.listen) {
                return Ok(None);
            }
            match endpoint.version {
                crate::agy_gateway::ENDPOINT_VERSION_V1 => Ok(probe(endpoint.listen, ca_pem)
                    .ok()
                    .map(|()| endpoint.listen)),
                crate::agy_gateway::ENDPOINT_VERSION_V2
                    if endpoint.mode == crate::agy_gateway::AgyMode::Broker
                        && endpoint.generation == 0
                        && endpoint.config_digest.is_none() =>
                {
                    let ca_key_pem = std::fs::read_to_string(&config.ca_key_path)
                        .with_context(|| format!("failed to read {}", config.ca_key_path))?;
                    let expected = crate::agy_gateway::ListenerConfig::broker(0);
                    Ok(
                        crate::agy_gateway::verify_readiness(root, ca_pem, &ca_key_pem, &expected)
                            .ok(),
                    )
                }
                _ => Ok(None),
            }
        }
        crate::agy_gateway::ListenerRead::V2(cfg)
            if cfg.mode == crate::agy_gateway::AgyMode::Gateway =>
        {
            bail!(
                "Antigravity is configured in Gateway mode; Broker commands are unavailable while Gateway mode is active"
            );
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
pub(crate) fn ready_endpoint_for_test(
    root: &Path,
    config: &crate::AppConfig,
    ca_pem: &str,
    listener: &crate::agy_gateway::ListenerRead,
) -> Result<Option<SocketAddr>> {
    ready_endpoint_for(root, config, ca_pem, listener)
}

/// The agy listener of the default environment, ready. When it does not
/// answer, the service is started (`reload`: the login, which just turned
/// the listener on: restarted, so that a running generation binds it).
fn ensure_ready(paths: &Paths, config: &crate::AppConfig, reload: bool) -> Result<SocketAddr> {
    let listener = ensure_not_gateway_mode(&paths.root)?;
    let ca_pem = std::fs::read_to_string(&config.ca_cert_path)
        .with_context(|| format!("failed to read {}", config.ca_cert_path))?;
    if let Some(address) = ready_endpoint_for(&paths.root, config, &ca_pem, &listener)? {
        return Ok(address);
    }
    if crate::service_ops::active_single()?.is_none() {
        bail!(
            "agy needs the single background service; run `{bin} migrate` first",
            bin = BRAND.binary_name
        );
    }
    if reload {
        crate::service_ops::reload_active()?;
    } else {
        crate::service_ops::start_active()?;
    }
    let deadline = Instant::now() + READY_WAIT;
    loop {
        if let Some(address) = ready_endpoint_for(&paths.root, config, &ca_pem, &listener)? {
            return Ok(address);
        }
        if Instant::now() >= deadline {
            bail!(
                "the agy listener did not become ready; see `{bin} logs`",
                bin = BRAND.binary_name
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ------------------------------------------------------------------ run

pub(crate) fn run(command: AgyCommand) -> Result<()> {
    let paths = Paths::resolve()?;
    // Before anything starts the service: it must not inherit a proxy that
    // is one of this program's own listeners.
    let mut own = Vec::new();
    if let Some(endpoint) = creds::read_endpoint(&paths.root) {
        own.push(endpoint.listen);
    }
    if let Ok(Some(config)) = crate::app_config::read_app_config_if_present()
        && let Ok(listen) = config.listen.parse::<SocketAddr>()
    {
        own.push(listen);
    }
    sanitize_proxy_environment(&own);
    match command {
        AgyCommand::Login {
            no_browser,
            replace,
        } => login(&paths, no_browser, replace),
        AgyCommand::Logout => logout(&paths),
        AgyCommand::Status => status(&paths),
        AgyCommand::Run(args) => launch(&paths, &args),
    }
}

fn configured() -> Result<crate::AppConfig> {
    crate::app_config::read_app_config_if_present()?.with_context(|| {
        format!(
            "{product} is not set up yet; run the {product} setup (`{bin} init …`) first",
            product = BRAND.product_name,
            bin = BRAND.binary_name
        )
    })
}

/// The agy child: the real agy with this program's environment; `route`
/// (the agy listener and the CA file) when it goes through this program.
fn agy_command(paths: &Paths, route: Option<(SocketAddr, &str)>) -> Result<std::process::Command> {
    let search = std::env::var_os("PATH").unwrap_or_default();
    let depth = current_depth();
    if depth >= MAX_DEPTH {
        bail!("the agy entry started itself again; the agy it found is not the official program");
    }
    let real = find_real_agy(&search, &paths.home, &paths.shims()).with_context(|| {
        format!(
            "the official agy was not found on PATH or in {}; install it first",
            paths.home.join(".local").join("bin").display()
        )
    })?;
    let mut command = std::process::Command::new(real);
    let (remove, set) = match route {
        Some((endpoint, ca)) => child_environment(endpoint, ca, &search, &paths.shims(), depth),
        None => (
            CONFLICTING_ENV.to_vec(),
            vec![
                (depth_variable().into(), (depth + 1).to_string().into()),
                ("PATH".into(), path_without(&search, &paths.shims())),
            ],
        ),
    };
    for name in remove {
        command.env_remove(name);
    }
    command.env_remove(forwarded_variable());
    for (name, value) in set {
        command.env(name, value);
    }
    Ok(command)
}

/// Arguments that only print something of agy's own (checked with agy
/// 1.5.32): no sign-in check, no route through this program.
fn informational(args: &[String]) -> bool {
    matches!(
        args,
        [one] if ["--version", "--help"].contains(&one.as_str())
    )
}

fn ensure_gateway_ready(
    paths: &Paths,
    config: &crate::AppConfig,
    desired: &crate::agy_gateway::ListenerConfig,
) -> Result<SocketAddr> {
    let ca_pem = std::fs::read_to_string(&config.ca_cert_path)
        .with_context(|| format!("failed to read {}", config.ca_cert_path))?;
    let ca_key_pem = std::fs::read_to_string(&config.ca_key_path)
        .with_context(|| format!("failed to read {}", config.ca_key_path))?;
    if let Ok(address) =
        crate::agy_gateway::verify_readiness(&paths.root, &ca_pem, &ca_key_pem, desired)
    {
        return Ok(address);
    }
    match crate::policy().service_topology {
        crate::ServiceTopology::Single if crate::service_ops::active_single()?.is_some() => {
            if let Err(reload_err) = crate::service_ops::reload_active() {
                crate::service_ops::start_active().with_context(|| {
                    format!("failed to start service after reload failed: {reload_err:#}")
                })?;
            }
        }
        _ => {
            crate::start_managed_service_after_initialization(true)?;
        }
    }
    crate::agy_gateway::wait_for_desired_state(
        &paths.root,
        &ca_pem,
        &ca_key_pem,
        desired,
        Instant::now() + READY_WAIT,
    )?
    .with_context(|| {
        format!(
            "the agy Gateway listener did not become ready; see `{bin} logs`",
            bin = BRAND.binary_name
        )
    })
}

fn launch(paths: &Paths, args: &[String]) -> Result<()> {
    if informational(args) {
        // Nothing to sign in or refresh (also before the setup): agy as it
        // is, never this program's route nor another sign-in.
        let mut command = agy_command(paths, None)?;
        command.args(args);
        return run_agy(command);
    }
    let bin = BRAND.binary_name;
    let listener = crate::agy_gateway::read_listener_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read agy listener state ({error})"))?;
    if let crate::agy_gateway::ListenerRead::V2(ref cfg) = listener
        && cfg.mode == crate::agy_gateway::AgyMode::Gateway
    {
        refuse_managed_agy_subcommand(args, true)?;
        let config = configured()?;
        let (gw_creds, config_digest) = match crate::agy_gateway::resolve_activation(&paths.root) {
            crate::agy_gateway::ResolvedActivation::Gateway {
                creds,
                config_digest,
                ..
            } => (creds, config_digest),
            other => bail!(
                "Antigravity Gateway configuration is invalid ({other:?}); run `{bin} init-antigravity --base-url <url>` to repair it"
            ),
        };
        let token_path = paths.agy_token();
        let (token, token_bytes) = read_agy_token_bytes(&token_path);
        match (token, token_bytes) {
            (AgyToken::RefreshToken(_), Some(bytes))
                if matches_gateway_token_bytes(&bytes, &gw_creds) => {}
            (AgyToken::Missing, _) => bail!(
                "agy has no saved Gateway placeholder token; run `{bin} init-antigravity --base-url <url>`"
            ),
            (AgyToken::NotRegular, _) => bail!(
                "agy's token file {} is not a regular file; remove it yourself, then run `{bin} init-antigravity --base-url <url>`",
                token_path.display()
            ),
            _ => bail!(
                "agy's token file {} does not match this {product} home's Gateway credentials; run `{bin} init-antigravity --base-url <url> --replace`",
                token_path.display(),
                product = BRAND.product_name
            ),
        }
        if read_session(&agy_session_path(&token_path)) != Session::Empty {
            bail!(
                "agy's session marker is missing or invalid; run `{bin} init-antigravity --base-url <url>`"
            );
        }
        #[cfg(windows)]
        refresh_entry(&paths.root);
        let desired =
            crate::agy_gateway::ListenerConfig::gateway(gw_creds.generation, config_digest);
        let endpoint = ensure_gateway_ready(paths, &config, &desired)?;
        let mut command = agy_command(paths, Some((endpoint, &config.ca_cert_path)))?;
        command.args(args);
        return run_agy(command);
    }
    if crate::policy().cli != crate::product_policy::Cli::Multi {
        bail!(
            "Antigravity Gateway mode is not configured; run `{bin} init-antigravity --base-url <url>`"
        );
    }
    refuse_managed_agy_subcommand(args, false)?;
    ensure_not_gateway_mode(&paths.root)?;
    let config = configured()?;
    let file = paths.store().load().ok().flatten();
    let token = read_agy_token(&paths.agy_token());
    let active = file
        .as_ref()
        .and_then(|file| file.active.as_ref().map(|active| (file.state, active)));
    match (&token, active) {
        (AgyToken::RefreshToken(token), Some((CredState::Active, active)))
            if creds::constant_time_eq(token, &active.placeholder) => {}
        (_, Some((CredState::ReauthRequired, _))) => {
            bail!("Google refused the saved agy sign-in; run `{bin} agy login`")
        }
        (AgyToken::RefreshToken(token), _) if is_recorded_placeholder(token, file.as_ref()) => {
            bail!("the agy login did not finish; run `{bin} agy login`")
        }
        (_, None | Some((CredState::Pending, _))) => bail!(
            "agy is not signed in through {}; run `{bin} agy login`",
            BRAND.product_name
        ),
        (AgyToken::RefreshToken(token), _) if creds::is_placeholder_shape(token) => bail!(
            "agy holds a sign-in of another {product} home; run `{bin} agy login --replace` to sign in through this one",
            product = BRAND.product_name
        ),
        (AgyToken::RefreshToken(_), _) => bail!(
            "agy is signed in with its own Google login, which {product} does not route; run `{bin} agy login --replace` to sign in through {product}",
            product = BRAND.product_name
        ),
        (AgyToken::Missing, _) => bail!("agy has no saved sign-in; run `{bin} agy login`"),
        (AgyToken::NotRegular, _) => bail!(
            "agy's token file {} is not a regular file; remove it yourself, then run `{bin} agy login`",
            paths.agy_token().display()
        ),
        (AgyToken::Unusable(why), _) => bail!(
            "agy's token file {} cannot be checked ({why}); run `{bin} agy login --replace`",
            paths.agy_token().display()
        ),
    }
    #[cfg(windows)]
    refresh_entry(&paths.root);
    let endpoint = ensure_ready(paths, &config, false)?;
    let mut command = agy_command(paths, Some((endpoint, &config.ca_cert_path)))?;
    command.args(args);
    run_agy(command)
}

/// Becomes agy (Unix) or runs it to its end and exits with its code.
fn run_agy(mut command: std::process::Command) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec()).context("failed to start agy")
    }
    #[cfg(not(unix))]
    {
        let status = run_waiting(&mut command).context("failed to start agy")?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

/// Runs `command` to its end while this process outlives a terminal
/// interrupt (see [`InterruptsDeferred`]).
#[cfg_attr(unix, allow(dead_code))] // Unix becomes agy instead
fn run_waiting(command: &mut std::process::Command) -> std::io::Result<std::process::ExitStatus> {
    let _interrupts = InterruptsDeferred::install();
    command.status()
}

/// While it lives, a terminal interrupt (Ctrl+C, Ctrl+\, Ctrl+Break) does
/// not end this process, as a shell does for its foreground job: a child
/// still gets it as usual (a handler is not inherited, unlike the "ignore"
/// disposition), and this process goes on to clean up after it. One at a
/// time; the previous handling comes back when it is dropped.
struct InterruptsDeferred {
    #[cfg(unix)]
    previous: Vec<(libc::c_int, libc::sigaction)>,
    _serial: std::sync::MutexGuard<'static, ()>,
}

#[cfg(windows)]
unsafe extern "system" fn swallow_console_interrupt(_event: u32) -> windows_sys::core::BOOL {
    1
}

impl InterruptsDeferred {
    fn install() -> Self {
        static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(windows)]
        {
            // SAFETY: adds a handler that only returns TRUE.
            unsafe {
                windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
                    Some(swallow_console_interrupt),
                    1,
                );
            }
            Self { _serial: serial }
        }
        #[cfg(unix)]
        {
            extern "C" fn ignore(_signal: libc::c_int) {}
            let mut previous = Vec::new();
            for signal in [libc::SIGINT, libc::SIGQUIT] {
                // SAFETY: a zeroed sigaction is a valid value; the handler
                // does nothing (async-signal-safe); `old` is written by
                // sigaction.
                unsafe {
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction =
                        ignore as extern "C" fn(libc::c_int) as libc::sighandler_t;
                    action.sa_flags = libc::SA_RESTART;
                    libc::sigemptyset(&mut action.sa_mask);
                    let mut old: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(signal, &action, &mut old) == 0 {
                        previous.push((signal, old));
                    }
                }
            }
            Self {
                previous,
                _serial: serial,
            }
        }
    }
}

impl Drop for InterruptsDeferred {
    fn drop(&mut self) {
        #[cfg(windows)]
        // SAFETY: removes the handler `install` added.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
                Some(swallow_console_interrupt),
                0,
            );
        }
        #[cfg(unix)]
        for (signal, old) in &self.previous {
            // SAFETY: restores the action saved by `install`.
            unsafe {
                libc::sigaction(*signal, old, std::ptr::null_mut());
            }
        }
    }
}

/// Tests: runs right after agy exits, while the login is checked.
#[cfg(test)]
pub(crate) static AFTER_AGY_LOGIN: std::sync::Mutex<Option<fn()>> = std::sync::Mutex::new(None);

// ------------------------------------------------------------------ the command lock

/// Held by `aitp agy login` and `aitp agy logout` (and the uninstall) for
/// their whole run; never by the proxy.
pub(crate) const COMMAND_LOCK: &str = "agy-command.lock";

/// The command lock, or an error at once when another command holds it.
fn lock_command(root: &Path) -> Result<std::fs::File> {
    crate::private_file::create_state_dir(root)
        .with_context(|| format!("failed to create {}", root.display()))?;
    try_lock_command(&root.join(COMMAND_LOCK))?.with_context(|| {
        format!(
            "another `{bin} agy login` or `{bin} agy logout` (or `{bin} uninstall`) is in progress; let it finish first",
            bin = BRAND.binary_name
        )
    })
}

/// `Ok(None)`: another process holds the lock.
pub(crate) fn try_lock_command(path: &Path) -> Result<Option<std::fs::File>> {
    let file = crate::private_file::open_lock(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

// ------------------------------------------------------------------ agy's session marker

/// agy's `-session` marker (agy 1.5.32 writes an empty regular file).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Session {
    Missing,
    Empty,
    /// A link, a directory or a file with content: not agy's marker as
    /// this program knows it; never replaced or removed.
    Other,
}

pub(crate) fn read_session(path: &Path) -> Session {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Session::Missing,
        Ok(meta) if meta.is_file() && meta.len() == 0 => Session::Empty,
        _ => Session::Other,
    }
}

// ------------------------------------------------------------------ login

fn login(paths: &Paths, no_browser: bool, replace: bool) -> Result<()> {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    if crate::policy().cli != crate::product_policy::Cli::Multi {
        bail!(
            "Antigravity Broker `login` is not available in this build; run `{bin} init-antigravity --base-url <url>` to configure Gateway mode"
        );
    }
    let config = configured()?;
    if crate::service_ops::active_single()?.is_none() {
        bail!("agy needs the single background service; run `{bin} migrate` first");
    }
    let _lock = lock_command(&paths.root)?;
    let listener = crate::agy_gateway::read_listener_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read agy listener state ({error})"))?;
    let is_gateway = matches!(
        listener,
        crate::agy_gateway::ListenerRead::V2(ref cfg)
            if cfg.mode == crate::agy_gateway::AgyMode::Gateway
    );
    if is_gateway && !replace {
        bail!(
            "Antigravity is configured in Gateway mode; run `{bin} agy logout` or `{bin} agy login --replace` to switch to Broker mode"
        );
    }
    let store = paths.store();
    let file = store
        .load()
        .map_err(|error| anyhow::anyhow!("cannot read {}: {error:?}", store.path().display()))?;
    let gw = crate::agy_gateway::read_gateway_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read agy gateway state ({error})"))?;
    // Acquire the shared home token lock from preflight through finish_login (`B6`).
    let _token_lock = try_lock_token_file(&paths.home)?;
    // A sign-in that is not this root's is never replaced unless asked to.
    may_replace_agy_token(paths, file.as_ref(), gw.as_ref(), replace)?;
    let search = std::env::var_os("PATH").unwrap_or_default();
    if find_real_agy(&search, &paths.home, &paths.shims()).is_none() {
        bail!(
            "the official agy was not found on PATH or in {}; install it first",
            paths.home.join(".local").join("bin").display()
        );
    }
    for line in install_entry(paths)? {
        println!("{line}");
    }
    if is_gateway {
        crate::agy_gateway::commit_broker_mode(&paths.root)?;
        crate::agy_gateway::retire_gateway_credentials(&paths.root)?;
    } else {
        ensure_broker_listener_enabled(&paths.root)?;
        // Independent residual Gateway cleanup even when already in Broker mode (`B7`).
        if crate::agy_gateway::gateway_store_has_creds(gw.as_ref()) {
            crate::agy_gateway::retire_gateway_credentials(&paths.root)?;
        }
    }
    let endpoint = ensure_ready(paths, &config, true)?;
    let mut command = agy_command(paths, Some((endpoint, &config.ca_cert_path)))?;
    command.arg("login");
    if no_browser {
        command.arg("--no-browser");
    }
    // Again right before agy may write its file (time passed).
    let file = store.load().ok().flatten();
    let gw = crate::agy_gateway::read_gateway_strict(&paths.root)
        .ok()
        .flatten();
    may_replace_agy_token(paths, file.as_ref(), gw.as_ref(), replace)?;
    // agy gives up after 5 minutes without an authorization code.
    println!(
        "Finish signing in within 5 minutes: agy stops waiting for the authorization code after that (run `{bin} agy login` again then)."
    );
    finish_login(paths, &store, &mut command)?;
    println!("agy is signed in through {product}. Run `agy` (new terminals) or `{bin} agy`.");
    Ok(())
}

/// Arms a login window, runs the official `agy login` and promotes it; on
/// any failure the window closes and its placeholder is retired (agy may
/// hold it already: it stays this root's to replace or remove).
fn finish_login(
    paths: &Paths,
    store: &CredentialStore,
    command: &mut std::process::Command,
) -> Result<()> {
    // From the window to its promotion or cancellation: an interrupt
    // meanwhile ends agy, never this check.
    let _interrupts = InterruptsDeferred::install();
    let login_id = creds::arm_login(store)?;
    let result = run_login(paths, store, &login_id, command);
    if result.is_err() {
        // The active credential stays.
        let _ = creds::cancel_login(store, &login_id);
    }
    result
}

/// Refuses a login that would let agy write over a sign-in that is not
/// this root's: agy's own or another home's (unless `replace`), or a file
/// that cannot be checked (unless `replace`; never a link or other
/// non-regular file, nor a session marker that is not agy's empty file).
fn may_replace_agy_token(
    paths: &Paths,
    file: Option<&CredentialFile>,
    gw: Option<&crate::agy_gateway::GatewayStoreFile>,
    replace: bool,
) -> Result<()> {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    let path = paths.agy_token();
    let session = agy_session_path(&path);
    if read_session(&session) == Session::Other {
        bail!(
            "agy's session file {} is a link, a directory or not empty; {product} does not replace it. Move it away yourself and run `{bin} agy login` again",
            session.display()
        );
    }
    match read_agy_token(&path) {
        AgyToken::Missing => Ok(()),
        AgyToken::RefreshToken(token)
            if crate::agy_gateway::is_recorded_any_placeholder(&token, file, gw) =>
        {
            Ok(())
        }
        AgyToken::NotRegular => bail!(
            "agy's token file {} is not a regular file; {product} does not write through it. Remove it yourself and run `{bin} agy login` again",
            path.display()
        ),
        _ if replace => Ok(()),
        AgyToken::RefreshToken(token)
            if creds::is_placeholder_shape(&token)
                || crate::agy_gateway::is_gateway_placeholder_shape(&token) =>
        {
            bail!(
                "agy is signed in through another {product} home ({}); run `{bin} agy login --replace` to sign in through this one instead",
                path.display()
            )
        }
        AgyToken::RefreshToken(_) => bail!(
            "agy is already signed in with its own Google login ({}); run `{bin} agy login --replace` to sign in through {product} instead (that sign-in is not kept)",
            path.display()
        ),
        AgyToken::Unusable(why) => bail!(
            "agy's token file {} cannot be checked ({why}); run `{bin} agy login --replace` to replace it",
            path.display()
        ),
    }
}

/// The official `agy login`, then the promotion of this login.
fn run_login(
    paths: &Paths,
    store: &CredentialStore,
    login_id: &str,
    command: &mut std::process::Command,
) -> Result<()> {
    let bin = BRAND.binary_name;
    let retry = format!("run `{bin} agy login` again");
    // The caller defers interrupts until the login is settled.
    let status = command.status().context("failed to run agy login")?;
    #[cfg(test)]
    if let Some(hook) = AFTER_AGY_LOGIN.lock().unwrap().take() {
        hook();
    }
    if !status.success() {
        bail!("agy login did not finish ({status}); {retry}");
    }
    let token_path = paths.agy_token();
    let session = read_session(&agy_session_path(&token_path)) == Session::Empty;
    let token = match read_agy_token(&token_path) {
        AgyToken::RefreshToken(token) => token,
        other => bail!("agy finished without a saved sign-in ({other:?}); {retry}"),
    };
    creds::promote(store, login_id, &token, session)
        .with_context(|| format!("the login did not complete through this program; {retry}"))
}

// ------------------------------------------------------------------ init-antigravity

fn is_standalone_agy_config(cfg: &crate::AppConfig, root: &Path) -> bool {
    let no_default = cfg.base_url.trim().is_empty() && cfg.api_key.trim().is_empty();
    let no_providers = cfg.providers.claude.is_none() && cfg.providers.codex.is_none();
    if !no_default || !no_providers {
        return false;
    }
    if crate::policy().claude_routing != crate::ClaudeRouting::Store {
        return true;
    }
    let listen = cfg.listen.parse().ok();
    // Read-only provider store inspection (`B10`): only treat as standalone
    // when the store is missing or has NO active profile.
    match crate::provider_store::inspect(&root.join(crate::provider_store::STORE_FILE), listen) {
        crate::provider_store::Loaded::Missing => true,
        crate::provider_store::Loaded::Ok(store, _) => store.projection().is_none(),
        crate::provider_store::Loaded::Unreadable(_)
        | crate::provider_store::Loaded::FutureSchema(_)
        | crate::provider_store::Loaded::Corrupt(_) => false,
    }
}

pub(crate) fn is_standalone_agy_only(cfg: &crate::AppConfig, root: &Path) -> bool {
    is_standalone_agy_config(cfg, root)
        && matches!(
            crate::agy_gateway::read_listener_inspect(root),
            Ok(crate::agy_gateway::ListenerRead::V2(c))
                if c.mode == crate::agy_gateway::AgyMode::Gateway
        )
}

fn gateway_url_host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "<invalid>".to_string())
}

fn prepare_antigravity_config_and_ca(
    paths: &Paths,
    timestamp: &str,
) -> Result<(crate::AppConfig, bool)> {
    let config_path = crate::app_config_path()?;
    // Open provider-store writer first when Store routing is enabled (`B4`):
    // this recovers any pending store journal before checking config.json.
    let writer =
        crate::provider_cli::ConfigWriter::open(crate::provider_store::Op::AntigravityInit)?;
    let existing = crate::app_config::read_app_config_at_if_present(&config_path)?;
    let (config, ca_changed) = if let Some(mut cfg) = existing {
        // Keep base_url, api_key, providers, listen, upstream_proxy untouched.
        let cert_path = PathBuf::from(&cfg.ca_cert_path);
        let key_path = PathBuf::from(&cfg.ca_key_path);
        let ca_valid = !cfg.ca_cert_path.trim().is_empty()
            && !cfg.ca_key_path.trim().is_empty()
            && matches!(
                crate::coexistence::classify_ca_file_unambiguous(&cert_path),
                crate::coexistence::CertificateOwner::Ours
            )
            && std::fs::read_to_string(&cert_path)
                .ok()
                .zip(std::fs::read_to_string(&key_path).ok())
                .is_some_and(|(cert, key)| {
                    crate::local_proxy::validate_tls_config(&cert, &key).is_ok()
                });
        if ca_valid {
            let key_pem = std::fs::read_to_string(&key_path)?;
            crate::protect_existing_ca_key(&key_path, &key_pem, true)?;
            (cfg, false)
        } else {
            // Require positive ownership (or genuine absence) independently of
            // `BRAND.refuse_foreign_profiles` (`B9`).
            if !cfg.ca_cert_path.trim().is_empty() {
                require_absent_or_our_ca(&cert_path)?;
            }
            let target_cert = paths.root.join(crate::CA_FILENAME.get());
            let target_key = paths.root.join(crate::CA_KEY_FILENAME.get());
            let changed = ensure_private_installation_ca(&target_cert, &target_key, timestamp)?;
            cfg.ca_cert_path = target_cert.to_string_lossy().into_owned();
            cfg.ca_key_path = target_key.to_string_lossy().into_owned();
            match &writer {
                Some(w) => w.write(&config_path, &cfg)?,
                None => crate::app_config::write_app_config_at(&config_path, &cfg)?,
            }
            (cfg, changed)
        }
    } else {
        crate::private_file::create_state_dir(&paths.root)
            .with_context(|| format!("failed to create {}", paths.root.display()))?;
        let target_cert = paths.root.join(crate::CA_FILENAME.get());
        let target_key = paths.root.join(crate::CA_KEY_FILENAME.get());
        let _ = ensure_private_installation_ca(&target_cert, &target_key, timestamp)?;
        let listen = crate::app_config::select_local_proxy_listen(None)?;
        let cfg = crate::AppConfig {
            version: crate::CONFIG_VERSION.get(),
            base_url: String::new(),
            api_key: String::new(),
            listen,
            ca_cert_path: target_cert.to_string_lossy().into_owned(),
            ca_key_path: target_key.to_string_lossy().into_owned(),
            chatgpt_chat_passthrough: true,
            desktop_browser_use: true,
            upstream_proxy: None,
            providers: Default::default(),
        };
        match &writer {
            Some(w) => w.write(&config_path, &cfg)?,
            None => crate::app_config::write_app_config_at(&config_path, &cfg)?,
        }
        (cfg, true)
    };
    drop(writer);
    Ok((config, ca_changed))
}

/// Requires `cert_path` to be either genuinely absent (`NotFound`) OR
/// positively owned by this installation (`CertificateOwner::Ours`). Fails
/// closed on `Foreign(_)`, `Unknown`, symlinks, or non-regular files regardless
/// of `BRAND.refuse_foreign_profiles` (`B9`).
fn require_absent_or_our_ca(cert_path: &Path) -> Result<bool> {
    let product = BRAND.product_name;
    match std::fs::symlink_metadata(cert_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => {
            Err(error).with_context(|| format!("cannot inspect CA file {}", cert_path.display()))
        }
        Ok(meta) if !meta.file_type().is_file() => {
            bail!(
                "{} is not a regular CA file; {product} refuses to overwrite it",
                cert_path.display()
            );
        }
        Ok(_) => match crate::coexistence::classify_ca_file_unambiguous(cert_path) {
            crate::coexistence::CertificateOwner::Ours => Ok(true),
            crate::coexistence::CertificateOwner::Foreign(org) => {
                bail!(
                    "{} is or contains an installation CA of \"{org}\", another local proxy program; {product} refuses to reuse or overwrite it",
                    cert_path.display()
                );
            }
            crate::coexistence::CertificateOwner::Unknown => {
                bail!(
                    "{} is not an unambiguous {product} installation CA; refusing to reuse or overwrite it",
                    cert_path.display()
                );
            }
        },
    }
}

fn ensure_private_installation_ca(
    cert_path: &Path,
    key_path: &Path,
    timestamp: &str,
) -> Result<bool> {
    let cert_exists = require_absent_or_our_ca(cert_path)?;
    if cert_exists
        && let (Ok(cert_pem), Ok(key_pem)) = (
            std::fs::read_to_string(cert_path),
            std::fs::read_to_string(key_path),
        )
        && crate::local_proxy::validate_tls_config(&cert_pem, &key_pem).is_ok()
    {
        crate::protect_existing_ca_key(key_path, &key_pem, true)?;
        return Ok(false);
    }
    match std::fs::symlink_metadata(key_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            bail!(
                "{} exists and does not match the {} CA certificate; refusing to overwrite it",
                key_path.display(),
                BRAND.product_name
            );
        }
        Err(err) => {
            return Err(err).with_context(|| format!("failed to inspect {}", key_path.display()));
        }
    }
    crate::backup_if_exists(cert_path, timestamp)?;
    crate::private_file::backup(key_path, timestamp)?;
    let (cert_pem, key_pem) = crate::generate_installation_ca()?;
    crate::local_proxy::validate_tls_config(&cert_pem, &key_pem)?;
    crate::write_bytes_atomic(cert_path, cert_pem.as_bytes(), 0o644)
        .with_context(|| format!("failed to write {}", cert_path.display()))?;
    crate::private_file::write(key_path, key_pem.as_bytes())
        .with_context(|| format!("failed to write {}", key_path.display()))?;
    Ok(true)
}

fn broker_has_conflict(
    listener: &crate::agy_gateway::ListenerRead,
    broker: Option<&CredentialFile>,
) -> bool {
    let listener_broker = matches!(
        listener,
        crate::agy_gateway::ListenerRead::V1Broker { enabled: true }
            | crate::agy_gateway::ListenerRead::V2(crate::agy_gateway::ListenerConfig {
                mode: crate::agy_gateway::AgyMode::Broker,
                ..
            })
    );
    if listener_broker {
        return true;
    }
    broker_has_residual_creds(broker)
}

fn broker_has_residual_creds(broker: Option<&CredentialFile>) -> bool {
    let now = creds::now_unix();
    broker.is_some_and(|file| {
        file.active.is_some()
            || file.pending.is_some()
            || file.state == CredState::ReauthRequired
            || file.pending_login.as_ref().is_some_and(|w| w.is_open(now))
    })
}

/// Resume-vs-rotate decision for `init-antigravity` (`B6`).
///
/// Reuses the existing committed Gateway credentials WITHOUT rotating
/// generation ONLY when `(base_url, api_key)` matches AND either
/// (a) token/`-session` publication is incomplete OR (b) residual Broker
/// credentials remain. A healthy repeat init MUST call `commit_gateway_mode`
/// to rotate generation and placeholders cleanly.
fn plan_or_commit_gateway(
    root: &Path,
    base_url: &str,
    api_key: &str,
    before_token_bytes: Option<&[u8]>,
    before_session: &Session,
    broker: Option<&CredentialFile>,
) -> Result<(
    u64,
    String,
    crate::agy_gateway::Secret,
    crate::agy_gateway::Secret,
    bool,
)> {
    let existing_match = match crate::agy_gateway::resolve_activation(root) {
        crate::agy_gateway::ResolvedActivation::Gateway {
            creds,
            config_digest,
            ..
        } if creds.base_url == base_url
            && creds::constant_time_eq(creds.api_key.expose(), api_key) =>
        {
            Some((creds, config_digest))
        }
        _ => None,
    };
    match existing_match {
        Some((creds, digest)) => {
            let token_matches = before_token_bytes
                .is_some_and(|b| matches_gateway_token_bytes(b, &creds))
                && *before_session == Session::Empty;
            if !token_matches || broker_has_residual_creds(broker) {
                Ok((
                    creds.generation,
                    digest,
                    creds.placeholder_refresh,
                    creds.placeholder_access,
                    !token_matches,
                ))
            } else {
                let act = crate::agy_gateway::commit_gateway_mode(root, base_url, api_key)?;
                Ok((
                    act.generation,
                    act.config_digest,
                    act.placeholder_refresh,
                    act.placeholder_access,
                    true,
                ))
            }
        }
        None => {
            let act = crate::agy_gateway::commit_gateway_mode(root, base_url, api_key)?;
            Ok((
                act.generation,
                act.config_digest,
                act.placeholder_refresh,
                act.placeholder_access,
                true,
            ))
        }
    }
}

fn check_gateway_token_conflict(
    paths: &Paths,
    gw: Option<&crate::agy_gateway::GatewayStoreFile>,
    replace: bool,
) -> Result<()> {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    let token_path = paths.agy_token();
    let session_path = agy_session_path(&token_path);
    if read_session(&session_path) == Session::Other {
        bail!(
            "agy's session file {} is a link, a directory or not empty; {product} does not replace it. Move it away yourself and run `{bin} init-antigravity` again",
            session_path.display()
        );
    }
    match read_agy_token(&token_path) {
        AgyToken::Missing => Ok(()),
        AgyToken::NotRegular => bail!(
            "agy's token file {} is not a regular file; {product} does not write through it. Remove it yourself and run `{bin} init-antigravity` again",
            token_path.display()
        ),
        AgyToken::RefreshToken(token)
            if crate::agy_gateway::is_recorded_gateway_placeholder(&token, gw) =>
        {
            Ok(())
        }
        _ if replace => Ok(()),
        AgyToken::RefreshToken(token)
            if creds::is_placeholder_shape(&token)
                || crate::agy_gateway::is_gateway_placeholder_shape(&token) =>
        {
            bail!(
                "agy is signed in with another placeholder token ({}); run `{bin} init-antigravity --base-url <url> --replace` to replace it",
                token_path.display()
            )
        }
        AgyToken::RefreshToken(_) => bail!(
            "agy is already signed in with its own Google login ({}); run `{bin} init-antigravity --base-url <url> --replace` to replace it (that sign-in is not kept)",
            token_path.display()
        ),
        AgyToken::Unusable(why) => bail!(
            "agy's token file {} cannot be checked ({why}); run `{bin} init-antigravity --base-url <url> --replace` to replace it",
            token_path.display()
        ),
    }
}

fn build_gateway_token_payload(
    refresh_placeholder: &str,
    access_placeholder: &str,
) -> Result<Vec<u8>> {
    let expiry = (chrono::Utc::now() + chrono::Duration::seconds(GATEWAY_ACCESS_TTL_SECS))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let value = serde_json::json!({
        "token": {
            "access_token": access_placeholder,
            "token_type": "Bearer",
            "refresh_token": refresh_placeholder,
            "expiry": expiry,
        },
        "auth_method": "consumer",
        "unified": true,
    });
    serde_json::to_vec(&value).context("failed to encode agy Gateway placeholder token")
}

fn create_private_temp_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(windows)]
fn create_private_temp_file_win(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::private_file::write(path, bytes)
}

/// Pre-staged atomic publish of `antigravity-oauth-token-unified` and its
/// empty `-session` marker (`B5`). Verifies the full typed token snapshot
/// immediately before token rename AND re-validates `-session` immediately
/// before its own rename so a concurrent native sign-in or non-regular file
/// is never silently clobbered.
fn publish_gateway_token_atomic(
    token_path: &Path,
    before_token: &AgyToken,
    before_token_bytes: Option<&[u8]>,
    before_session: &Session,
    refresh_placeholder: &str,
    access_placeholder: &str,
) -> Result<()> {
    let session_path = agy_session_path(token_path);
    let parent = token_path
        .parent()
        .context("agy token path has no parent directory")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create {}", parent.display()))?;
    let payload = build_gateway_token_payload(refresh_placeholder, access_placeholder)?;
    let id = uuid::Uuid::new_v4().simple();
    let token_tmp = token_path.with_file_name(format!(
        ".antigravity-oauth-token-unified.{}-tmp-{id}",
        BRAND.binary_name
    ));
    let session_tmp = session_path.with_file_name(format!(
        ".antigravity-oauth-token-unified-session.{}-tmp-{id}",
        BRAND.binary_name
    ));

    let write_res = (|| -> Result<()> {
        // Refuse to replace an existing file whose exact bytes could not be
        // established (`B5`: never equate two `(Unusable, None)` snapshots).
        if *before_token != AgyToken::Missing && before_token_bytes.is_none() {
            bail!(
                "agy's token file {} could not be read reliably; aborting without overwriting it",
                token_path.display()
            );
        }
        #[cfg(unix)]
        {
            create_private_temp_file(&token_tmp, &payload)?;
            create_private_temp_file(&session_tmp, &[])?;
        }
        #[cfg(windows)]
        {
            create_private_temp_file_win(&token_tmp, &payload)?;
            create_private_temp_file_win(&session_tmp, &[])?;
        }
        // Full typed snapshot check immediately before token rename (`B5`).
        let (current_token, current_token_bytes) = read_agy_token_bytes(token_path);
        let current_session = read_session(&session_path);
        if &current_token != before_token
            || current_token_bytes.as_deref() != before_token_bytes
            || &current_session != before_session
        {
            bail!(
                "agy's token or session file changed while setup was running; aborting without overwriting it"
            );
        }
        if matches!(current_token, AgyToken::NotRegular)
            || matches!(current_session, Session::Other)
        {
            bail!(
                "agy's token or session file is not a regular expected file; aborting without overwriting it"
            );
        }
        std::fs::rename(&token_tmp, token_path)
            .with_context(|| format!("failed to write {}", token_path.display()))?;
        let (read_back_kind, read_back) = read_agy_token_bytes(token_path);
        if !matches!(read_back_kind, AgyToken::RefreshToken(_))
            || read_back.as_deref() != Some(payload.as_slice())
        {
            bail!(
                "agy's token file {} could not be verified after writing",
                token_path.display()
            );
        }
        // Re-validate `-session` against its ORIGINAL snapshot immediately
        // before its own rename (`B5`).
        if &read_session(&session_path) != before_session {
            bail!(
                "agy's session marker {} changed while setup was running; aborting without overwriting it",
                session_path.display()
            );
        }
        std::fs::rename(&session_tmp, &session_path)
            .with_context(|| format!("failed to write {}", session_path.display()))?;
        if read_session(&session_path) != Session::Empty {
            bail!(
                "agy's session marker {} could not be verified after writing",
                session_path.display()
            );
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&token_tmp);
        let _ = std::fs::remove_file(&session_tmp);
    }
    write_res
}

pub(crate) fn init_antigravity(args: InitAntigravityArgs) -> Result<()> {
    crate::set_brief_output(args.brief);
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    // 1. Validate before taking any locks.
    let base_url = crate::agy_gateway::validate_gateway_base_url(&args.base_url)?;
    let api_key = crate::agy_gateway::validate_gateway_api_key(&args.api_key)?;
    // 2. Resolve paths, sanitize proxy env, acquire agy-command.lock.
    let paths = Paths::resolve()?;
    let mut own = Vec::new();
    if let Some(endpoint) = creds::read_endpoint(&paths.root) {
        own.push(endpoint.listen);
    }
    if let Ok(Some(config)) = crate::app_config::read_app_config_if_present()
        && let Ok(listen) = config.listen.parse::<SocketAddr>()
    {
        own.push(listen);
    }
    sanitize_proxy_environment(&own);
    let _cmd_lock = lock_command(&paths.root)?;

    // 3. Preflight official agy binary and foreign shim check.
    let search = std::env::var_os("PATH").unwrap_or_default();
    if find_real_agy(&search, &paths.home, &paths.shims()).is_none() {
        bail!(
            "the official agy was not found on PATH or in {}; install it first",
            paths.home.join(".local").join("bin").display()
        );
    }
    let shims = paths.shims();
    if let Ok(meta) = std::fs::symlink_metadata(&shims)
        && !meta.is_dir()
    {
        bail!(
            "{} is not a directory (a link is not followed); remove it and run `{bin} init-antigravity` again",
            shims.display()
        );
    }
    if entry_owner(&shims) == EntryOwner::Foreign {
        bail!(
            "{} is not an entry {product} made; remove it yourself and run `{bin} init-antigravity` again",
            entry_path(&shims).display()
        );
    }

    // 4. Acquire initialization.lock (L2), recheck foreign targets, SingleInit, config & CA.
    let _init_lock = crate::lock_initialization()?;
    crate::refuse_foreign_targets(&crate::Command::InitAntigravity(args.clone()))?;
    let single = crate::service_ops::SingleInit::begin(true)?;
    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S%.9f").to_string();
    let (config, _ca_changed) = prepare_antigravity_config_and_ca(&paths, &timestamp)?;

    // 5. Strictly read Broker & Gateway & Token state.
    let listener = crate::agy_gateway::read_listener_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read agy listener state ({error})"))?;
    let store = paths.store();
    let broker = store
        .load()
        .map_err(|error| anyhow::anyhow!("cannot read {}: {error:?}", store.path().display()))?;
    let gw = crate::agy_gateway::read_gateway_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read agy gateway state ({error})"))?;
    if broker_has_conflict(&listener, broker.as_ref()) && !args.replace {
        bail!(
            "Antigravity Broker mode or saved Broker sign-in exists; run `{bin} init-antigravity --base-url <url> --replace` to switch to Gateway mode"
        );
    }
    check_gateway_token_conflict(&paths, gw.as_ref(), args.replace)?;

    // 6. Install/refresh shims/agy and PATH; always print warnings even in --brief (`N2`).
    for line in install_entry(&paths)? {
        if line.starts_with("warning:") {
            println!("{line}");
        } else {
            crate::say!("{line}");
        }
    }

    // 7. Recoverable commit + pre-staged external token/session publication (`B5`, `B6`, `B7`).
    let token_path = paths.agy_token();
    let session_path = agy_session_path(&token_path);
    let token_lock = try_lock_token_file(&paths.home)?;
    let (before_token, before_token_bytes) = read_agy_token_bytes(&token_path);
    let before_session = read_session(&session_path);
    // Revalidate ownership under token lock.
    check_gateway_token_conflict(&paths, gw.as_ref(), args.replace)?;

    // Resume predicate (`B6`): reuse existing committed Gateway credentials
    // WITHOUT rotating generation ONLY when `(base_url, api_key)` matches AND
    // either (a) token/`-session` publication is incomplete OR (b) residual
    // Broker credentials remain. A healthy repeat init MUST rotate generation!
    let (generation, config_digest, placeholder_refresh, placeholder_access, need_token_write) =
        plan_or_commit_gateway(
            &paths.root,
            &base_url,
            &api_key,
            before_token_bytes.as_deref(),
            &before_session,
            broker.as_ref(),
        )?;

    if need_token_write {
        publish_gateway_token_atomic(
            &token_path,
            &before_token,
            before_token_bytes.as_deref(),
            &before_session,
            placeholder_refresh.expose(),
            placeholder_access.expose(),
        )?;
    }

    // Independent residual Broker cleanup (`B7`) AFTER verified token/session publish.
    if broker_has_residual_creds(broker.as_ref()) {
        creds::forget(&store)?;
    }
    drop(token_lock);

    // 8. Topology-aware service activation & live readiness (`B3`, `B12`, `N3`).
    let binary_changed = crate::binary_changed_during_initialization(
        std::env::var(BRAND.env.binary_updated).ok().as_deref(),
    );
    let skipped = crate::should_skip_initialization_proxy_start(
        std::env::var(BRAND.env.skip_start).ok().as_deref(),
    );
    let desired = crate::agy_gateway::ListenerConfig::gateway(generation, config_digest);
    match single {
        Some(single) => {
            let report = single
                .finish_ensuring_enabled(true, binary_changed, skipped)
                .with_context(|| format!("failed to start or refresh the {product} local proxy"))?;
            if !report.summary().is_empty() {
                crate::say!("{}", report.summary());
            }
            drop(_init_lock);
            // Preserve non-zero report exit semantics (exit 3/4) before running
            // readiness wait (`N3`).
            if report.code() != 0 {
                crate::service_ops::exit_code(&report)?;
            }
            if !skipped {
                let ca_pem = std::fs::read_to_string(&config.ca_cert_path)
                    .with_context(|| format!("failed to read {}", config.ca_cert_path))?;
                let ca_key_pem = std::fs::read_to_string(&config.ca_key_path)
                    .with_context(|| format!("failed to read {}", config.ca_key_path))?;
                crate::agy_gateway::wait_for_desired_state(
                    &paths.root,
                    &ca_pem,
                    &ca_key_pem,
                    &desired,
                    Instant::now() + READY_WAIT,
                )?;
            }
            crate::service_ops::exit_code(&report)?;
        }
        None => {
            if !skipped {
                crate::start_managed_service_after_initialization(true)?;
            }
            drop(_init_lock);
            if !skipped {
                let ca_pem = std::fs::read_to_string(&config.ca_cert_path)
                    .with_context(|| format!("failed to read {}", config.ca_cert_path))?;
                let ca_key_pem = std::fs::read_to_string(&config.ca_key_path)
                    .with_context(|| format!("failed to read {}", config.ca_key_path))?;
                crate::agy_gateway::wait_for_desired_state(
                    &paths.root,
                    &ca_pem,
                    &ca_key_pem,
                    &desired,
                    Instant::now() + READY_WAIT,
                )?;
            }
        }
    }
    crate::say!(
        "{product} configured Antigravity Gateway mode (generation {generation}, host {}).",
        gateway_url_host(&base_url)
    );
    crate::say!("Run `agy` (new terminals) or `{bin} agy`.");
    Ok(())
}

// ------------------------------------------------------------------ logout

fn logout(paths: &Paths) -> Result<()> {
    let _lock = lock_command(&paths.root)?;
    let listener = crate::agy_gateway::read_listener_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read agy listener state ({error})"))?;
    let store = paths.store();
    let gw = crate::agy_gateway::read_gateway_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read agy gateway state ({error})"))?;
    let is_broker = matches!(
        listener,
        crate::agy_gateway::ListenerRead::V1Broker { enabled: true }
            | crate::agy_gateway::ListenerRead::V2(crate::agy_gateway::ListenerConfig {
                mode: crate::agy_gateway::AgyMode::Broker,
                ..
            })
    );
    if is_broker {
        // Authoritative Broker logout + retire any residual Gateway credentials
        // without overwriting the Broker marker (`B8`).
        let _token_lock = try_lock_token_file(&paths.home)?;
        creds::forget(&store)?;
        if crate::agy_gateway::gateway_store_has_creds(gw.as_ref()) {
            crate::agy_gateway::retire_gateway_credentials(&paths.root)?;
        }
        let file = store.load().ok().flatten();
        let gw_after = crate::agy_gateway::read_gateway_strict(&paths.root)
            .ok()
            .flatten();
        println!(
            "{}",
            remove_agy_files_if_ours(
                &paths.agy_token(),
                &paths.root,
                file.as_ref(),
                gw_after.as_ref()
            )?
        );
        println!(
            "agy is signed out of {}; nothing was revoked at Google.",
            BRAND.product_name
        );
        return Ok(());
    }

    let is_gateway = matches!(
        listener,
        crate::agy_gateway::ListenerRead::V2(ref cfg)
            if cfg.mode == crate::agy_gateway::AgyMode::Gateway
    );
    let is_disabled = matches!(
        listener,
        crate::agy_gateway::ListenerRead::V2(ref cfg)
            if cfg.mode == crate::agy_gateway::AgyMode::Disabled
    );
    let has_gw_creds = crate::agy_gateway::gateway_store_has_creds(gw.as_ref());
    let has_endpoint = paths.root.join(creds::ENDPOINT_FILE).exists();
    let has_pending_marker = logout_pending_marker_matches(&paths.agy_token(), &paths.root);
    let broker = store.load().ok().flatten();
    let token_is_ours = match read_agy_token(&paths.agy_token()) {
        AgyToken::RefreshToken(t) => {
            crate::agy_gateway::is_recorded_any_placeholder(&t, broker.as_ref(), gw.as_ref())
        }
        _ => false,
    };
    let should_clean = is_gateway
        || has_gw_creds
        || token_is_ours
        || has_endpoint
        || has_pending_marker
        || is_disabled;
    if !should_clean {
        println!(
            "agy is signed out of {}; nothing was revoked at Google.",
            BRAND.product_name
        );
        return Ok(());
    }

    // 1. Disable listener marker if Gateway mode is active.
    let disabled_cfg = match listener {
        crate::agy_gateway::ListenerRead::V2(ref cfg)
            if cfg.mode == crate::agy_gateway::AgyMode::Gateway =>
        {
            Some(crate::agy_gateway::disable_listener_mode(&paths.root)?)
        }
        crate::agy_gateway::ListenerRead::V2(ref cfg)
            if cfg.mode == crate::agy_gateway::AgyMode::Disabled =>
        {
            Some(cfg.clone())
        }
        _ => None,
    };
    // 2. Retire any stored Gateway credentials (preserving last_generation).
    if has_gw_creds {
        crate::agy_gateway::retire_gateway_credentials(&paths.root)?;
    }
    // 3. Remove placeholder token + session marker under non-blocking .agy-token.lock.
    let _token_lock = try_lock_token_file(&paths.home)?;
    let gw_after = crate::agy_gateway::read_gateway_strict(&paths.root)
        .ok()
        .flatten();
    println!(
        "{}",
        remove_agy_files_if_ours(
            &paths.agy_token(),
            &paths.root,
            broker.as_ref(),
            gw_after.as_ref()
        )?
    );
    drop(_token_lock);

    // 4. Stop/disable standalone Antigravity-only service, or reload ONLY if
    // running in mixed mode (`B2`, `B3`, `B4`). Include `is_disabled` so an
    // interrupted logout converges on retry even with no published endpoint.
    if is_gateway || is_disabled || has_endpoint {
        let app_cfg = crate::app_config::read_app_config_at_if_present(
            &paths.root.join(crate::CONFIG_FILENAME.get()),
        )
        .context("cannot read configuration during agy logout")?;
        let standalone = app_cfg
            .as_ref()
            .is_some_and(|cfg| is_standalone_agy_config(cfg, &paths.root));
        if app_cfg.is_some() {
            if standalone {
                match crate::policy().service_topology {
                    crate::ServiceTopology::Single => {
                        if let Some(report) = crate::service_ops::stop_default_env()? {
                            if !report.summary().is_empty() {
                                println!("{}", report.summary());
                            }
                            crate::service_ops::exit_code(&report)?;
                        } else {
                            crate::run_service_stop()?;
                        }
                    }
                    crate::ServiceTopology::PerEnvironment => {
                        crate::run_service_stop()?;
                    }
                }
            } else {
                // Mixed mode: reload ONLY if positively confirmed running (never
                // start a stopped service; fail on unknown state, `B2`, `B4`).
                match crate::policy().service_topology {
                    crate::ServiceTopology::Single
                        if crate::service_ops::active_single()?.is_some() =>
                    {
                        if let Some(report) = crate::service_ops::reload_default_if_running()? {
                            if !report.summary().is_empty() {
                                println!("{}", report.summary());
                            }
                            crate::service_ops::exit_code(&report)?;
                        }
                    }
                    _ => {
                        let _ = crate::reload_managed_service_if_running()
                            .context("cannot reload the local proxy service during agy logout")?;
                    }
                }
            }
        }
        // Confirm shutdown via wait_for_desired_state even when `agy-listener.json`
        // is missing as long as a residual `agy-endpoint.json` exists (`B4`).
        let wait_cfg = disabled_cfg
            .clone()
            .unwrap_or_else(|| crate::agy_gateway::ListenerConfig::disabled(0));
        let ca_pem = app_cfg
            .as_ref()
            .and_then(|c| std::fs::read_to_string(&c.ca_cert_path).ok())
            .unwrap_or_default();
        let ca_key_pem = app_cfg
            .as_ref()
            .and_then(|c| std::fs::read_to_string(&c.ca_key_path).ok())
            .unwrap_or_default();
        crate::agy_gateway::wait_for_desired_state(
            &paths.root,
            &ca_pem,
            &ca_key_pem,
            &wait_cfg,
            Instant::now() + READY_WAIT,
        )
        .with_context(|| {
            format!(
                "the old agy listener did not shut down cleanly; run `{bin} stop` or `{bin} restart` and rerun `{bin} agy logout`",
                bin = BRAND.binary_name
            )
        })?;
    }
    println!(
        "agy is signed out of {}; nothing was revoked at Google.",
        BRAND.product_name
    );
    Ok(())
}

// ------------------------------------------------------------------ status

fn status(paths: &Paths) -> Result<()> {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    let search = std::env::var_os("PATH").unwrap_or_default();
    let entry = entry_path(&paths.shims());
    let entry_ok = entry_is_current(&paths.shims());
    let entry_hint = {
        let gateway_or_single = crate::policy().cli != crate::product_policy::Cli::Multi
            || matches!(
                crate::agy_gateway::read_listener_inspect(&paths.root),
                Ok(crate::agy_gateway::ListenerRead::V2(ref cfg))
                    if cfg.mode == crate::agy_gateway::AgyMode::Gateway
            );
        if gateway_or_single {
            format!("missing or outdated: run `{bin} init-antigravity --base-url <url>` again")
        } else {
            format!("missing or outdated: run `{bin} agy login` again")
        }
    };
    println!(
        "entry: {} ({})",
        entry.display(),
        if entry_ok { "ok" } else { &entry_hint }
    );
    match find_real_agy(&search, &paths.home, &paths.shims()) {
        Some(real) => println!(
            "official agy: {} (version {})",
            real.display(),
            agy_version(paths).unwrap_or_else(|| "unknown".into())
        ),
        None => println!("official agy: not found"),
    }
    match first_on_path(&search) {
        Some(first) if identity(&first).is_some() && identity(&first) == identity(&entry) => {
            println!("`agy` on this PATH: {} (the entry)", first.display())
        }
        Some(first) => println!(
            "`agy` on this PATH: {} — not the entry; open a new terminal, or put {} first on PATH",
            first.display(),
            paths.shims().display()
        ),
        None => println!("`agy` on this PATH: none"),
    }
    let state = read_shell_state(&paths.root);
    for record in &state.files {
        let present =
            std::fs::read_to_string(&record.path).is_ok_and(|text| text.contains(&record.block));
        println!(
            "shell file {}: {}",
            record.path.display(),
            if present {
                "entry block present"
            } else {
                "entry block missing or changed"
            }
        );
    }
    if let Some(entry) = &state.windows_path_entry {
        println!("user PATH entry: {entry}");
    }
    match crate::agy_gateway::read_listener_strict(&paths.root) {
        Ok(crate::agy_gateway::ListenerRead::V2(cfg))
            if cfg.mode == crate::agy_gateway::AgyMode::Gateway =>
        {
            println!("agy mode: gateway (generation {})", cfg.generation);
            let gw = crate::agy_gateway::read_gateway_strict(&paths.root)
                .ok()
                .flatten();
            let gw_creds = match crate::agy_gateway::resolve_activation(&paths.root) {
                crate::agy_gateway::ResolvedActivation::Gateway { creds, .. } => {
                    println!("gateway host: {}", gateway_url_host(&creds.base_url));
                    Some(creds)
                }
                crate::agy_gateway::ResolvedActivation::Invalid(reason) => {
                    println!("gateway state: invalid ({reason})");
                    None
                }
                _ => None,
            };
            match crate::agy_gateway::read_endpoint_v2(&paths.root) {
                Some(endpoint) => {
                    let verdict = if !probed_address(endpoint.listen) {
                        "not a local address; not probed"
                    } else if crate::app_config::read_app_config_if_present()
                        .ok()
                        .flatten()
                        .is_some_and(|c| {
                            std::fs::read_to_string(&c.ca_cert_path)
                                .ok()
                                .zip(std::fs::read_to_string(&c.ca_key_path).ok())
                                .is_some_and(|(ca, key)| {
                                    crate::agy_gateway::verify_readiness(
                                        &paths.root,
                                        &ca,
                                        &key,
                                        &cfg,
                                    )
                                    .is_ok()
                                })
                        })
                    {
                        "ready"
                    } else {
                        "not answering"
                    };
                    println!(
                        "agy listener address: {} ({verdict}, mode {:?}, generation {})",
                        endpoint.listen, endpoint.mode, endpoint.generation
                    );
                }
                None => println!("agy listener address: none published"),
            }
            let token = paths.agy_token();
            let verdict = match (read_agy_token_bytes(&token), gw_creds.as_ref()) {
                ((AgyToken::Missing, _), _) => "none".to_string(),
                ((AgyToken::NotRegular, _), _) => "not a regular file".to_string(),
                ((AgyToken::Unusable(why), _), _) => format!("cannot be checked ({why})"),
                ((AgyToken::RefreshToken(_), Some(bytes)), Some(creds))
                    if matches_gateway_token_bytes(&bytes, creds) =>
                {
                    format!("{product}'s Gateway placeholder (current)")
                }
                ((AgyToken::RefreshToken(v), _), _)
                    if crate::agy_gateway::is_recorded_gateway_placeholder(&v, gw.as_ref()) =>
                {
                    format!(
                        "stale {product} Gateway placeholder; run `{bin} init-antigravity --base-url <url>`"
                    )
                }
                _ => "does not match this home's Gateway credentials".to_string(),
            };
            println!("agy token file {}: {verdict}", token.display());
            println!(
                "agy session marker: {}",
                match read_session(&agy_session_path(&token)) {
                    Session::Empty => "present",
                    Session::Missing => "missing",
                    Session::Other => "invalid (not an empty regular file)",
                }
            );
            return Ok(());
        }
        Ok(_) => {}
        Err(error) => {
            println!("agy listener state: invalid ({error})");
            return Ok(());
        }
    }
    println!(
        "agy listener: {}",
        if creds::listener_enabled(&paths.root) {
            "enabled"
        } else {
            "not enabled"
        }
    );
    match creds::read_endpoint(&paths.root) {
        Some(endpoint) => {
            let verdict = if !probed_address(endpoint.listen) {
                "not a local address; not probed"
            } else if crate::app_config::read_app_config_if_present()
                .ok()
                .flatten()
                .and_then(|config| std::fs::read_to_string(config.ca_cert_path).ok())
                .is_some_and(|ca| probe(endpoint.listen, &ca).is_ok())
            {
                "ready"
            } else {
                "not answering"
            };
            println!("agy listener address: {} ({verdict})", endpoint.listen);
        }
        None => println!("agy listener address: none published"),
    }
    let file = paths.store().load();
    match &file {
        Ok(Some(file)) => {
            let state = match (file.state, &file.active) {
                (CredState::Active, Some(active)) => {
                    format!("signed in (since {})", active.created_at)
                }
                (CredState::ReauthRequired, _) => {
                    format!("Google refused it; run `{bin} agy login`")
                }
                _ => "not signed in".to_string(),
            };
            println!(
                "{product} sign-in: {state} (generation {})",
                file.generation
            );
            if let Some(window) = &file.pending_login
                && window.is_open(creds::now_unix())
            {
                println!("a login is in progress");
            }
        }
        Ok(None) => println!("{product} sign-in: none"),
        Err(error) => println!("{product} sign-in: unreadable ({error:?})"),
    }
    let file = file.ok().flatten();
    let token = paths.agy_token();
    let verdict = match read_agy_token(&token) {
        AgyToken::Missing => "none".to_string(),
        AgyToken::NotRegular => "not a regular file".to_string(),
        AgyToken::Unusable(why) => format!("cannot be checked ({why})"),
        AgyToken::RefreshToken(value) => {
            let current = file
                .as_ref()
                .and_then(|file| file.active.as_ref())
                .is_some_and(|active| creds::constant_time_eq(&active.placeholder, &value));
            if current {
                format!("{product}'s placeholder (current)")
            } else if is_recorded_placeholder(&value, file.as_ref()) {
                format!("the login did not finish; run `{bin} agy login`")
            } else if creds::is_placeholder_shape(&value) {
                format!("another {product} home's placeholder (not this home's)")
            } else {
                "agy's own sign-in (not routed)".to_string()
            }
        }
    };
    println!("agy token file {}: {verdict}", token.display());
    let generation = file.as_ref().map_or(0, |file| file.generation);
    println!(
        "last refresh: {}",
        describe_last_refresh(creds::read_last_refresh(&paths.root), generation)
    );
    Ok(())
}

/// The status line of the last token request the proxy answered, for the
/// sign-in of `generation`, with what it means.
pub(crate) fn describe_last_refresh(last: Option<creds::LastRefresh>, generation: u64) -> String {
    // A request refused before the credential was read belongs to none.
    let Some(last) = last.filter(|last| last.generation.is_none_or(|of| of == generation)) else {
        return "none since this sign-in".into();
    };
    let what = match last.grant.as_str() {
        "refresh_token" => "refresh",
        "authorization_code" => "sign-in code exchange",
        _ => "token request",
    };
    if last.status == 200 {
        return format!("{} {what} succeeded", last.at);
    }
    format!(
        "{} {what} failed ({} {}): {}",
        last.at,
        last.status,
        last.reason,
        refresh_hint(&last.reason)
    )
}

/// What a refused or failed token request means, in plain words.
fn refresh_hint(reason: &str) -> String {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    match reason {
        "unknown_field" => format!(
            "agy sent a refresh field {product} does not know (agy was probably updated); update {product}. The sign-in is kept"
        ),
        "duplicate_field" | "form_encoding" | "form_empty" | "form_pair" | "missing_field"
        | "grant_type" | "content_type" | "method" | "path" | "header_refused" => format!(
            "agy's request was not in the form {product} knows (agy was probably updated); update {product}. The sign-in is kept"
        ),
        "invalid_grant" | "reauth_required" => {
            format!("Google refused the saved sign-in; run `{bin} agy login`")
        }
        "not_placeholder" => {
            format!("agy sent a sign-in that is not this {product} home's; run `{bin} agy login`")
        }
        "no_login_window" | "code_rejected" | "pending_refused" => {
            format!("a sign-in outside a running `{bin} agy login`; run it again")
        }
        "stale_generation" => {
            "the sign-in changed meanwhile (a login or logout); agy retries".into()
        }
        "storage_unreadable" | "storage_write_failed" => {
            format!("{product} could not read or write its agy credential file; see `{bin} logs`")
        }
        "secret_in_response" => {
            format!("Google's answer was withheld because it repeated a secret; see `{bin} logs`")
        }
        "upstream_denied" => format!(
            "Google refused {product}'s request (401/403): an account or permission problem; signing in again may help: `{bin} agy login`"
        ),
        "upstream_proxy_auth" => format!(
            "a proxy between {product} and Google asked for authentication (407); check the proxy settings"
        ),
        "upstream_rate_limited"
        | "upstream_503"
        | "upstream_504"
        | "upstream_5xx"
        | "timeout"
        | "leader_gone" => {
            "Google was busy or slow (429/5xx); temporary, agy tries again later".into()
        }
        "upstream_network" | "upstream_route" => format!(
            "{product} could not reach Google (network, proxy or TLS); check the connection"
        ),
        reason if reason.starts_with("upstream_") => {
            format!("Google answered in a way {product} does not accept; see `{bin} logs`")
        }
        _ => format!("see `{bin} logs`"),
    }
}

/// The official agy's own `--version` (its first line), run without this
/// program's route and without a console window; `None` unless agy ends
/// and its output is read within one 5-second deadline (a process it left
/// behind holding the output does not hold this up).
fn agy_version(paths: &Paths) -> Option<String> {
    use std::io::Read;
    let mut command = agy_command(paths, None).ok()?;
    command
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().ok()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let left = || deadline.saturating_duration_since(Instant::now());
    let stdout = child.stdout.take()?;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut output = String::new();
        let read = stdout
            .take(4096)
            .read_to_string(&mut output)
            .map(|_| output);
        let _ = sender.send(read);
    });
    let output = receiver.recv_timeout(left()).ok().and_then(Result::ok);
    let ended = output.is_some()
        && loop {
            match child.try_wait() {
                Ok(Some(_)) => break true,
                Ok(None) if !left().is_zero() => std::thread::sleep(Duration::from_millis(20)),
                _ => break false,
            }
        };
    if !ended {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    output?
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.chars().take(80).collect())
}

fn first_on_path(search: &OsStr) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["agy.exe", "agy.cmd", "agy.bat"]
    } else {
        &["agy"]
    };
    std::env::split_paths(search)
        .filter(|directory| !directory.as_os_str().is_empty())
        .flat_map(|directory| names.iter().map(move |name| directory.join(name)))
        .find(|candidate| is_program(candidate))
}

// ------------------------------------------------------------------ the entry

fn entry_path(shims: &Path) -> PathBuf {
    shims.join(if cfg!(windows) { "agy.exe" } else { "agy" })
}

/// Whether the entry runs this program.
fn entry_is_current(shims: &Path) -> bool {
    let entry = entry_path(shims);
    #[cfg(unix)]
    {
        let own = std::env::current_exe()
            .ok()
            .and_then(|exe| std::fs::canonicalize(exe).ok());
        std::fs::symlink_metadata(&entry).is_ok_and(|meta| meta.file_type().is_symlink())
            && std::fs::canonicalize(&entry).ok() == own
    }
    #[cfg(windows)]
    {
        let own = std::env::current_exe().ok();
        let size = |path: &Path| std::fs::metadata(path).ok().map(|meta| meta.len());
        let same = own.as_ref().is_some_and(|own| size(own) == size(&entry))
            && match (std::fs::read(&entry), own.as_ref().map(std::fs::read)) {
                (Ok(entry), Some(Ok(own))) => entry == own,
                _ => false,
            };
        let root = shims
            .parent()
            .and_then(|root| dunce::canonicalize(root).ok());
        same && entry_owner(shims) == EntryOwner::Ours
            && read_shim_record(&shims.join(SHIM_RECORD)).is_some_and(|record| {
                root.is_some() && dunce::canonicalize(&record.root).ok() == root
            })
            && read_shim_record(&shims.join(SHIM_RECORD)).is_some_and(|record| {
                own.as_ref().is_some_and(|own| {
                    dunce::canonicalize(own).ok() == dunce::canonicalize(&record.program).ok()
                })
            })
    }
}

#[cfg(windows)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShimRecord {
    pub(crate) version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) brand: Option<String>,
    pub(crate) program: PathBuf,
    pub(crate) root: PathBuf,
    /// SHA-256 (hex) of the entry as it was written.
    pub(crate) sha256: String,
    /// Previous entry SHA-256 retained across the crash window during rename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) previous_sha256: Option<String>,
}

#[cfg(windows)]
impl ShimRecord {
    pub(crate) fn matches_brand(&self) -> bool {
        match self.version {
            1 => self.brand.is_none() && self.previous_sha256.is_none(),
            2 => self.brand.as_deref() == Some(BRAND.binary_name),
            _ => false,
        }
    }
}

/// SHA-256 (lowercase hex) of the file at `path`.
#[cfg_attr(not(windows), allow(dead_code))] // the Windows entry's record
pub(crate) fn file_sha256(path: &Path) -> Option<String> {
    use sha2::Digest;
    let bytes = std::fs::read(path).ok()?;
    Some(
        sha2::Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

#[cfg(windows)]
pub(crate) fn read_shim_record(path: &Path) -> Option<ShimRecord> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice::<ShimRecord>(&bytes)
        .ok()
        .filter(|record| matches!(record.version, 1 | 2))
}

/// Creates or refreshes the entry and puts its directory first on `PATH`
/// (shell files on Unix, the user PATH on Windows); the lines to print.
fn install_entry(paths: &Paths) -> Result<Vec<String>> {
    let shims = paths.shims();
    crate::private_file::create_state_dir(&paths.root)
        .with_context(|| format!("failed to create {}", paths.root.display()))?;
    std::fs::create_dir_all(&shims)
        .with_context(|| format!("failed to create {}", shims.display()))?;
    let mut lines = Vec::new();
    if write_entry(&shims, &paths.root)? {
        lines.push(format!("agy entry: {}", entry_path(&shims).display()));
    }
    let mut state = read_shell_state(&paths.root);
    #[cfg(unix)]
    {
        let shell = std::env::var("SHELL").unwrap_or_default();
        let mut placed = false;
        // One PATH segment only (a `:` would add other directories).
        let representable = !shims.to_string_lossy().contains([':', '\n', '\r']);
        let files = if representable {
            shell_files(&shell, &paths.home)
        } else {
            lines.push(format!(
                "warning: {} cannot be one PATH entry (it contains `:` or a line break); no shell file was changed",
                shims.display()
            ));
            placed = true;
            Vec::new()
        };
        for file in files {
            let recorded = state
                .files
                .iter()
                .find(|record| record.path == file.path)
                .cloned();
            let warn = |why: &str| {
                format!(
                    "warning: {} was not changed ({why}); put {} first on PATH yourself",
                    file.path.display(),
                    shims.display()
                )
            };
            match plan_shell_block(&file.path, &shims, recorded.as_ref(), file.create) {
                Ok(ShellPlan::Write {
                    text,
                    next,
                    mode,
                    create,
                    record,
                }) => {
                    // Recorded first: a change on disk is never unrecorded.
                    match record_then_write(&paths.root, &mut state, record, create, || {
                        commit_shell_block(&file.path, &text, &next, mode, create)
                    }) {
                        Ok(()) => {
                            placed = true;
                            lines.push(format!(
                                "added the agy entry to PATH in {}",
                                file.path.display()
                            ));
                        }
                        Err(error) => lines.push(warn(&format!("{error:#}"))),
                    }
                }
                Ok(ShellPlan::Unchanged(record)) => {
                    placed = true;
                    if recorded.as_ref() != Some(&record) {
                        state.files.retain(|known| known.path != file.path);
                        state.files.push(record);
                    }
                }
                Ok(ShellPlan::Skipped) => {}
                Ok(ShellPlan::Refused(why)) => lines.push(warn(why)),
                Err(error) => lines.push(warn(&format!("{error:#}"))),
            }
        }
        if !placed {
            lines.push(format!(
                "note: no shell startup file was changed for {}; put {} first on PATH yourself",
                if shell.is_empty() {
                    "this shell"
                } else {
                    shell.as_str()
                },
                shims.display()
            ));
        }
        if !lines.is_empty() {
            lines.push("open a new terminal so that `agy` runs through the entry".into());
        }
    }
    // Recorded first (only an entry this program added is removed again).
    #[cfg(windows)]
    match record_then_prepend(
        &paths.root,
        &mut state,
        &shims.to_string_lossy(),
        || crate::uninstall::user_path_contains(&shims),
        || crate::uninstall::prepend_user_path(&shims),
    ) {
        Ok((change, warning)) => {
            match change {
                crate::uninstall::PathChange::Added => lines.push(format!(
                    "added {} to the front of your user PATH (new terminals)",
                    shims.display()
                )),
                crate::uninstall::PathChange::Moved => lines.push(format!(
                    "moved {} to the front of your user PATH (new terminals)",
                    shims.display()
                )),
                crate::uninstall::PathChange::Unchanged => {}
            }
            if let Some(warning) = warning {
                lines.push(format!(
                    "warning: the user PATH was changed, but telling running programs failed ({warning:#}); sign out and in again if a new terminal does not see it"
                ));
            }
        }
        Err(error) => lines.push(format!(
            "warning: the user PATH was not changed ({error:#}); put {} first on PATH yourself",
            shims.display()
        )),
    }
    write_shell_state(&paths.root, &state)?;
    Ok(lines)
}

/// Creates or replaces the entry in `shims` unless it already runs this
/// program; whether it wrote it.
fn write_entry(shims: &Path, root: &Path) -> Result<bool> {
    if !std::fs::symlink_metadata(shims).is_ok_and(|meta| meta.is_dir()) {
        bail!(
            "{} is not a directory (a link is not followed); remove it and run the login again",
            shims.display()
        );
    }
    if entry_is_current(shims) {
        return Ok(false);
    }
    if entry_owner(shims) == EntryOwner::Foreign {
        bail!(
            "{} is not an entry {} made; remove it yourself and run the login again",
            entry_path(shims).display(),
            BRAND.product_name
        );
    }
    let exe = std::env::current_exe().context("failed to resolve this program")?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let entry = entry_path(shims);
    let temporary = shims.join(format!(".agy.{}.tmp", uuid::Uuid::new_v4().simple()));
    #[cfg(unix)]
    {
        let _ = root;
        std::os::unix::fs::symlink(&exe, &temporary)
            .with_context(|| format!("failed to create {}", temporary.display()))?;
    }
    #[cfg(windows)]
    {
        let exe = dunce::simplified(&exe).to_path_buf();
        if let Err(error) = std::fs::copy(&exe, &temporary) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error).with_context(|| format!("failed to create {}", temporary.display()));
        }
        let new_sha256 = file_sha256(&temporary)
            .with_context(|| format!("failed to read {}", temporary.display()))?;
        let old_sha256 = if entry.exists() {
            file_sha256(&entry)
        } else {
            None
        };
        let record_path = shims.join(SHIM_RECORD);
        // Step 2: write v2 record recognizing BOTH old and new exe across crash boundary (`B9`).
        let record = ShimRecord {
            version: 2,
            brand: Some(BRAND.binary_name.to_string()),
            program: exe.clone(),
            root: root.to_path_buf(),
            sha256: new_sha256.clone(),
            previous_sha256: old_sha256,
        };
        crate::private_file::write(&record_path, &serde_json::to_vec(&record)?)?;
        // A running entry cannot be replaced, only renamed: set it aside
        // (removed now, or by a later refresh or uninstall once it exited).
        remove_set_aside(shims);
        let aside_path = if entry.exists() {
            let aside = shims.join(format!(
                "{SET_ASIDE_PREFIX}{}.exe",
                uuid::Uuid::new_v4().simple()
            ));
            if let Err(error) = std::fs::rename(&entry, &aside) {
                let _ = std::fs::remove_file(&temporary);
                return Err(error)
                    .with_context(|| format!("failed to replace {}", entry.display()));
            }
            Some(aside)
        } else {
            None
        };
        if let Err(error) = std::fs::rename(&temporary, &entry) {
            let _ = std::fs::remove_file(&temporary);
            if let Some(aside) = aside_path {
                let _ = std::fs::rename(&aside, &entry);
            }
            return Err(error).with_context(|| format!("failed to replace {}", entry.display()));
        }
        // Step 4: finalize clearing previous_sha256 (best-effort; leaving it keeps EntryOwner::Ours).
        let final_record = ShimRecord {
            version: 2,
            brand: Some(BRAND.binary_name.to_string()),
            program: exe,
            root: root.to_path_buf(),
            sha256: new_sha256,
            previous_sha256: None,
        };
        let _ = crate::private_file::write(&record_path, &serde_json::to_vec(&final_record)?);
        remove_set_aside(shims);
        return Ok(true);
    }
    #[cfg(not(windows))]
    {
        if let Err(error) = std::fs::rename(&temporary, &entry) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error).with_context(|| format!("failed to replace {}", entry.display()));
        }
        Ok(true)
    }
}

/// Windows: entries set aside by [`write_entry`] (and its temporaries).
pub(crate) const SET_ASIDE_PREFIX: &str = ".agy-old-";

/// Whether `name` (in the entry directory) is exactly a leftover name of
/// [`write_entry`] (`.agy.<32 hex>.tmp`, `.agy-old-<32 hex>.exe`).
pub(crate) fn is_entry_leftover(name: &str) -> bool {
    let hex = |id: &str| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit());
    name.strip_prefix(".agy.")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(hex)
        || name
            .strip_prefix(SET_ASIDE_PREFIX)
            .and_then(|rest| rest.strip_suffix(".exe"))
            .is_some_and(hex)
}

/// Whose the entry in `shims` is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EntryOwner {
    Absent,
    /// One this program made: on Unix a symbolic link to this program (the
    /// same file, or a file named like it); on Windows a file whose record
    /// (for this root) names it by its SHA-256 or its program.
    Ours,
    /// Anything else (also what cannot be inspected): never replaced or
    /// removed.
    Foreign,
}

/// Inspects an orphan Windows `agy-shim.json` when `agy.exe` is absent (`B7`).
/// Returns `Absent` only when both `agy.exe` and `agy-shim.json` are absent,
/// `Ours` only when a **v2** record parses with matching brand AND canonical
/// root (brandless v1 orphan records without an executable return `Foreign`).
#[cfg(windows)]
fn classify_orphan_shim_record(shims: &Path) -> EntryOwner {
    let record_path = shims.join(SHIM_RECORD);
    match std::fs::symlink_metadata(&record_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => EntryOwner::Absent,
        Err(_) => EntryOwner::Foreign,
        Ok(meta) if !meta.is_file() => EntryOwner::Foreign,
        Ok(_) => {
            let Some(record) = read_shim_record(&record_path) else {
                return EntryOwner::Foreign;
            };
            let Some(here) = dunce::canonicalize(shims).ok() else {
                return EntryOwner::Foreign;
            };
            let valid_v2 = record.version == 2
                && record.brand.as_deref() == Some(BRAND.binary_name)
                && record.root.is_absolute()
                && dunce::canonicalize(record.root.join(SHIMS_DIR)).ok() == Some(here);
            if valid_v2 {
                EntryOwner::Ours
            } else {
                EntryOwner::Foreign
            }
        }
    }
}

pub(crate) fn entry_owner(shims: &Path) -> EntryOwner {
    let entry = entry_path(shims);
    let meta = match std::fs::symlink_metadata(&entry) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(windows)]
            return classify_orphan_shim_record(shims);
            #[cfg(not(windows))]
            return EntryOwner::Absent;
        }
        Err(_) => return EntryOwner::Foreign,
        Ok(meta) => meta,
    };
    #[cfg(unix)]
    let ours = meta.file_type().is_symlink() && {
        let named = std::fs::read_link(&entry)
            .ok()
            .is_some_and(|target| target.file_name() == Some(OsStr::new(BRAND.binary_name)));
        let own = std::env::current_exe().ok().and_then(|exe| identity(&exe));
        named || (own.is_some() && identity(&entry) == own)
    };
    #[cfg(windows)]
    let ours = meta.is_file()
        && record_for(shims).is_some_and(|record| {
            (identity(&entry).is_some() && identity(&entry) == identity(&record.program))
                || file_sha256(&entry).is_some_and(|sha| {
                    sha.eq_ignore_ascii_case(&record.sha256)
                        || record
                            .previous_sha256
                            .as_deref()
                            .is_some_and(|prev| sha.eq_ignore_ascii_case(prev))
                })
        });
    if ours {
        EntryOwner::Ours
    } else {
        EntryOwner::Foreign
    }
}

/// Windows: the entry record in `shims` when it is one for the root that
/// holds `shims` and belongs to this brand.
#[cfg(windows)]
pub(crate) fn record_for(shims: &Path) -> Option<ShimRecord> {
    let record = read_shim_record(&shims.join(SHIM_RECORD))?;
    let here = dunce::canonicalize(shims).ok()?;
    (record.matches_brand()
        && record.root.is_absolute()
        && dunce::canonicalize(record.root.join(SHIMS_DIR)).ok() == Some(here))
    .then_some(record)
}

#[cfg(windows)]
fn remove_set_aside(shims: &Path) {
    let Ok(entries) = std::fs::read_dir(shims) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(SET_ASIDE_PREFIX) && is_entry_leftover(name))
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Windows: after an update the entry (a copy of the old program) is
/// replaced by a copy of this one, best effort (serialized under non-blocking
/// `agy-command.lock` with a warning logged on failure).
#[cfg(windows)]
fn refresh_entry(root: &Path) {
    let shims = root.join(SHIMS_DIR);
    if !entry_path(&shims).exists() {
        return;
    }
    let Ok(Some(_lock)) = try_lock_command(&root.join(COMMAND_LOCK)) else {
        eprintln!(
            "agy: warning: skipped refreshing Windows agy shim because another agy command is running"
        );
        return;
    };
    if let Err(error) = write_entry(&shims, root) {
        eprintln!("agy: warning: failed to refresh Windows agy shim: {error:#}");
    }
}

// ------------------------------------------------------------------ shell files (Unix)

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShellState {
    #[serde(default)]
    pub(crate) files: Vec<ShellRecord>,
    #[serde(default)]
    pub(crate) windows_path_entry: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShellRecord {
    pub(crate) path: PathBuf,
    pub(crate) block: String,
    /// A line break was added before the block (the file did not end with
    /// one); the removal takes it away again.
    #[serde(default)]
    pub(crate) added_newline: bool,
    /// The file did not exist and this program created it for the block:
    /// the uninstall removes it when nothing else is in it.
    #[serde(default)]
    pub(crate) created: bool,
}

pub(crate) fn read_shell_state(root: &Path) -> ShellState {
    match crate::private_file::read(&root.join(SHELL_STATE_FILE), 64 * 1024) {
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            serde_json::from_slice(&bytes).unwrap_or_default()
        }
        _ => ShellState::default(),
    }
}

/// Read-only shell state reader (never repairs permissions; used by `uninstall --dry-run`).
pub(crate) fn read_shell_state_inspect(root: &Path) -> ShellState {
    match crate::private_file::read_with(
        &root.join(SHELL_STATE_FILE),
        64 * 1024,
        crate::private_file::Repair::Inspect,
    ) {
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            serde_json::from_slice(&bytes).unwrap_or_default()
        }
        _ => ShellState::default(),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AgyPathStatus {
    Ok(String),
    Warn(String),
}

#[cfg(not(windows))]
fn path_fix_hint(shims: &Path) -> String {
    let shims_text = shims.to_string_lossy();
    let bin = BRAND.binary_name;
    if shims_text.contains([':', '\n', '\r']) {
        format!(
            "cannot add {} as one PATH entry (it contains `:` or a line break); run `{bin} agy`",
            shims.display()
        )
    } else if shims_text.contains([
        ' ', '\t', '$', '`', '"', '\\', '\'', ';', '&', '|', '(', ')', '<', '>',
    ]) {
        format!(
            "open a new terminal, run `export PATH={}:\"$PATH\" && hash -r`, or run `{bin} agy`",
            single_quoted(&shims_text)
        )
    } else {
        format!(
            "open a new terminal, run `export PATH=\"{shims_text}:$PATH\" && hash -r`, or run `{bin} agy`"
        )
    }
}

#[cfg(windows)]
fn path_fix_hint(shims: &Path) -> String {
    format!(
        "open a new terminal, put {} first on PATH, or run `{} agy`",
        shims.display(),
        BRAND.binary_name
    )
}

fn evaluate_agy_on_path(paths: &Paths, entry: &Path, search: &OsStr) -> AgyPathStatus {
    match first_on_path(search) {
        Some(first) if identity(&first).is_some() && identity(&first) == identity(entry) => {
            AgyPathStatus::Ok(format!("{} (managed shim)", first.display()))
        }
        Some(first) => AgyPathStatus::Warn(format!(
            "resolves to {} instead of managed shim {}; {}",
            first.display(),
            entry.display(),
            path_fix_hint(&paths.shims())
        )),
        None => AgyPathStatus::Warn(format!(
            "not found on current PATH; {}",
            path_fix_hint(&paths.shims())
        )),
    }
}

fn check_agy_on_path(
    report: &mut crate::DoctorReport,
    paths: &Paths,
    entry: &Path,
    search: &OsStr,
) {
    match evaluate_agy_on_path(paths, entry, search) {
        AgyPathStatus::Ok(detail) => report.ok("agy on PATH", detail),
        AgyPathStatus::Warn(detail) => report.warn("agy on PATH", detail),
    }
}

/// Populates `doctor` checks for Antigravity configuration, shim, listener
/// readiness, token file, and session marker. Returns the Gateway base URL
/// when Gateway mode is active (for non-Claude `/health` probing).
pub(crate) fn check_antigravity(
    report: &mut crate::DoctorReport,
    cfg: Option<&crate::AppConfig>,
) -> Option<String> {
    let Ok(paths) = Paths::resolve() else {
        report.error(
            "Antigravity paths",
            "could not resolve default program root",
        );
        return None;
    };
    let search = std::env::var_os("PATH").unwrap_or_default();
    check_antigravity_with(report, cfg, &paths, &search)
}

fn check_antigravity_with(
    report: &mut crate::DoctorReport,
    cfg: Option<&crate::AppConfig>,
    paths: &Paths,
    search: &OsStr,
) -> Option<String> {
    let listener = match crate::agy_gateway::read_listener_inspect(&paths.root) {
        Ok(l) => l,
        Err(error) => {
            report.error(
                "Antigravity mode",
                format!("invalid listener state ({error})"),
            );
            return None;
        }
    };
    match find_real_agy(search, &paths.home, &paths.shims()) {
        Some(real) => report.ok("official agy", real.display().to_string()),
        None => report.warn(
            "official agy",
            "official `agy` binary not found on PATH or ~/.local/bin",
        ),
    }
    let entry = entry_path(&paths.shims());
    let entry_current = entry_is_current(&paths.shims());
    if entry_current {
        report.ok("agy shim", entry.display().to_string());
    } else {
        report.warn(
            "agy shim",
            format!("{} is missing or outdated", entry.display()),
        );
    }
    let is_active = matches!(
        listener,
        crate::agy_gateway::ListenerRead::V2(ref lc)
            if lc.mode == crate::agy_gateway::AgyMode::Gateway
    ) || matches!(
        listener,
        crate::agy_gateway::ListenerRead::V1Broker { enabled: true }
            | crate::agy_gateway::ListenerRead::V2(crate::agy_gateway::ListenerConfig {
                mode: crate::agy_gateway::AgyMode::Broker,
                ..
            })
    );
    if is_active && entry_current {
        check_agy_on_path(report, paths, &entry, search);
    }
    match listener {
        crate::agy_gateway::ListenerRead::V2(ref lc)
            if lc.mode == crate::agy_gateway::AgyMode::Gateway =>
        {
            report.ok(
                "Antigravity mode",
                format!("gateway (generation {})", lc.generation),
            );
            let gw_url = match crate::agy_gateway::resolve_activation(&paths.root) {
                crate::agy_gateway::ResolvedActivation::Gateway { creds, .. } => {
                    report.ok(
                        "Antigravity Gateway",
                        format!("host {}", gateway_url_host(&creds.base_url)),
                    );
                    let token_path = paths.agy_token();
                    match read_agy_token_bytes(&token_path) {
                        (AgyToken::RefreshToken(_), Some(bytes))
                            if matches_gateway_token_bytes(&bytes, &creds) =>
                        {
                            report.ok("agy token", "matches current Gateway placeholder");
                        }
                        _ => report.error(
                            "agy token",
                            format!(
                                "does not match Gateway credentials; run `{} init-antigravity --base-url <url> --replace`",
                                BRAND.binary_name
                            ),
                        ),
                    }
                    match read_session(&agy_session_path(&token_path)) {
                        Session::Empty => report.ok("agy session marker", "present"),
                        _ => report.error(
                            "agy session marker",
                            format!(
                                "missing or invalid; run `{} init-antigravity --base-url <url>`",
                                BRAND.binary_name
                            ),
                        ),
                    }
                    Some(creds.base_url)
                }
                crate::agy_gateway::ResolvedActivation::Invalid(reason) => {
                    report.error("Antigravity Gateway", format!("invalid ({reason})"));
                    None
                }
                _ => None,
            };
            if let Some(c) = cfg {
                match (
                    std::fs::read_to_string(&c.ca_cert_path),
                    std::fs::read_to_string(&c.ca_key_path),
                ) {
                    (Ok(ca), Ok(key)) => {
                        match crate::agy_gateway::verify_readiness(&paths.root, &ca, &key, lc) {
                            Ok(addr) => report.ok(
                                "Antigravity listener",
                                format!("http://{addr} (ready, generation {})", lc.generation),
                            ),
                            Err(err) => {
                                report.warn("Antigravity listener", format!("not ready: {err:#}"))
                            }
                        }
                    }
                    _ => report.error("Antigravity listener", "could not read installation CA"),
                }
            }
            gw_url
        }
        crate::agy_gateway::ListenerRead::V1Broker { enabled: true }
        | crate::agy_gateway::ListenerRead::V2(crate::agy_gateway::ListenerConfig {
            mode: crate::agy_gateway::AgyMode::Broker,
            ..
        }) => {
            report.ok("Antigravity mode", "broker");
            None
        }
        _ => {
            report.ok("Antigravity mode", "not configured");
            None
        }
    }
}

pub(crate) fn write_shell_state(root: &Path, state: &ShellState) -> Result<()> {
    crate::private_file::write(
        &root.join(SHELL_STATE_FILE),
        &serde_json::to_vec_pretty(state)?,
    )
}

#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
pub(crate) struct ShellFile {
    pub(crate) path: PathBuf,
    /// Created when missing (the shell's rc file); a login profile is only
    /// edited when it exists.
    pub(crate) create: bool,
}

/// The files the entry's block goes to for `shell` (`$SHELL`): zsh's
/// `.zshrc` (under `ZDOTDIR` when set); bash's `.bashrc` and the first
/// login profile that exists; any other shell `.profile` when it exists.
#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
pub(crate) fn shell_files(shell: &str, home: &Path) -> Vec<ShellFile> {
    let name = Path::new(shell)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    match name {
        "zsh" => {
            let base = std::env::var_os("ZDOTDIR")
                .filter(|value| !value.is_empty())
                .and_then(|value| std::path::absolute(value).ok())
                .unwrap_or_else(|| home.to_path_buf());
            vec![ShellFile {
                path: base.join(".zshrc"),
                create: true,
            }]
        }
        "bash" => {
            let mut files = vec![ShellFile {
                path: home.join(".bashrc"),
                create: true,
            }];
            if let Some(profile) = [".bash_profile", ".bash_login", ".profile"]
                .iter()
                .map(|name| home.join(name))
                .find(|path| std::fs::symlink_metadata(path).is_ok())
            {
                files.push(ShellFile {
                    path: profile,
                    create: false,
                });
            }
            files
        }
        _ => vec![ShellFile {
            path: home.join(".profile"),
            create: false,
        }],
    }
}

fn markers() -> (String, String) {
    let bin = BRAND.binary_name;
    (
        format!("# >>> {bin} agy entry (`{bin} uninstall` removes this block) >>>"),
        format!("# <<< {bin} agy entry <<<"),
    )
}

#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
fn single_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// The block that puts `shims` first on `PATH`: skipped when `PATH`
/// already starts with it (so sourcing it again does not grow `PATH`),
/// otherwise put in front (also when it is further back).
#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
pub(crate) fn render_shell_block(shims: &Path) -> String {
    let (start, end) = markers();
    let directory = single_quoted(&shims.to_string_lossy());
    format!(
        "{start}\ncase \"${{PATH}}:\" in\n  {directory}:*) ;;\n  *) PATH={directory}:\"${{PATH}}\"; export PATH ;;\nesac\n{end}\n"
    )
}

/// Where this program's block is in `text`: `Ok(None)` none, `Err` markers
/// that are not exactly one start followed by one end.
fn find_block(text: &str) -> std::result::Result<Option<(usize, usize)>, &'static str> {
    let (start, end) = markers();
    // Any occurrence counts (a damaged copy too); only whole lines are a
    // block.
    let starts = text.match_indices(&start).collect::<Vec<_>>();
    let ends = text.match_indices(&end).collect::<Vec<_>>();
    let whole_line = |at: usize, len: usize| {
        (at == 0 || text[..at].ends_with('\n'))
            && (at + len == text.len() || text[at + len..].starts_with('\n'))
    };
    if !starts.iter().all(|(at, _)| whole_line(*at, start.len()))
        || !ends.iter().all(|(at, _)| whole_line(*at, end.len()))
    {
        return Err("its entry block markers are damaged");
    }
    // A marker's distinctive part without the rest: damaged.
    let bin = BRAND.binary_name;
    let loose = format!("{bin} agy entry");
    if text.matches(&loose).count() != starts.len() + ends.len() {
        return Err("its entry block markers are damaged");
    }
    match (starts.as_slice(), ends.as_slice()) {
        ([], []) => Ok(None),
        ([(begin, _)], [(finish, _)]) if begin < finish => {
            let mut stop = finish + end.len();
            if text[stop..].starts_with('\n') {
                stop += 1;
            }
            Ok(Some((*begin, stop)))
        }
        _ => Err("its entry block markers are damaged"),
    }
}

/// The new text of a shell file: this program's block added or updated,
/// and whether a line break now stands before the block only because this
/// program added it (`recorded`: the block this root recorded and that
/// flag). `Ok(None)`: the block is there as it is.
#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
pub(crate) fn edit_shell_text(
    text: &str,
    block: &str,
    recorded: Option<(&str, bool)>,
) -> std::result::Result<Option<(String, bool)>, &'static str> {
    // A block with other line endings would not be found again.
    if text.contains('\r') {
        return Err("it has Windows (CRLF) line endings");
    }
    match find_block(text)? {
        None => {
            let mut next = text.to_string();
            let added_newline = !next.is_empty() && !next.ends_with('\n');
            if added_newline {
                next.push('\n');
            }
            next.push_str(block);
            Ok(Some((next, added_newline)))
        }
        Some((begin, stop)) => {
            let current = &text[begin..stop];
            if current == block {
                return Ok(None);
            }
            // Only the block this root recorded is rewritten (another
            // home's or one changed by hand stays).
            let Some((_, added_newline)) = recorded.filter(|(recorded, _)| *recorded == current)
            else {
                return Err("its entry block was changed by hand or belongs to another home");
            };
            Ok(Some((
                format!("{}{block}{}", &text[..begin], &text[stop..]),
                added_newline,
            )))
        }
    }
}

/// The text without this program's block; `Err` when the block is not
/// exactly the one recorded for this root (or, without a record, the one
/// it would write: `rendered`). A line break this program added before the
/// block goes too while the block still ends the file.
pub(crate) fn remove_shell_block(
    text: &str,
    recorded: Option<(&str, bool)>,
    rendered: &str,
) -> std::result::Result<Option<String>, &'static str> {
    let Some((begin, stop)) = find_block(text)? else {
        return Ok(None);
    };
    let current = &text[begin..stop];
    let (ours, added_newline) = match recorded {
        Some((recorded, added_newline)) => (recorded == current, added_newline),
        None => (rendered == current, false),
    };
    if !ours {
        return Err("its entry block was changed by hand or belongs to another home");
    }
    let mut before = &text[..begin];
    if added_newline && stop == text.len() {
        before = before.strip_suffix('\n').unwrap_or(before);
    }
    Ok(Some(format!("{before}{}", &text[stop..])))
}

/// What placing the block in a shell file takes.
#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
#[derive(Debug)]
pub(crate) enum ShellPlan {
    /// Replace the file's `text` with `next`; `record` is what it holds then.
    Write {
        text: String,
        next: String,
        mode: u32,
        create: bool,
        record: ShellRecord,
    },
    Unchanged(ShellRecord),
    /// A login profile that does not exist.
    Skipped,
    Refused(&'static str),
}

/// Reads `path` and works out how the block goes in (never through a
/// symbolic link).
#[cfg(unix)]
pub(crate) fn plan_shell_block(
    path: &Path,
    shims: &Path,
    recorded: Option<&ShellRecord>,
    create: bool,
) -> Result<ShellPlan> {
    use std::os::unix::fs::PermissionsExt;
    let block = render_shell_block(shims);
    let (text, mode, existed) = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Ok(ShellPlan::Refused("it is a symbolic link"));
        }
        Ok(meta) if !meta.is_file() => return Ok(ShellPlan::Refused("it is not a regular file")),
        Ok(meta) => (
            std::fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?,
            meta.permissions().mode() & 0o7777,
            true,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(ShellPlan::Skipped);
            }
            (String::new(), 0o644, false)
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    // Created by an earlier run of this program, and still the file it
    // created: its recorded block is there as written. A file created now
    // counts only once the write succeeded (`record_then_write`).
    let created = existed
        && recorded.is_some_and(|recorded| {
            recorded.created
                && find_block(&text)
                    .ok()
                    .flatten()
                    .is_some_and(|(begin, stop)| text[begin..stop] == recorded.block)
        });
    let record = |added_newline| ShellRecord {
        path: path.to_path_buf(),
        block: block.clone(),
        added_newline,
        created,
    };
    match edit_shell_text(
        &text,
        &block,
        recorded.map(|recorded| (recorded.block.as_str(), recorded.added_newline)),
    ) {
        Ok(Some((next, added_newline))) => Ok(ShellPlan::Write {
            text,
            next,
            mode,
            create: !existed,
            record: record(added_newline),
        }),
        Ok(None) => Ok(ShellPlan::Unchanged(record(recorded.is_some_and(
            |recorded| recorded.block == block && recorded.added_newline,
        )))),
        Err(why) => Ok(ShellPlan::Refused(why)),
    }
}

/// Writes a planned change (not when the file changed since it was read).
#[cfg(unix)]
pub(crate) fn commit_shell_block(
    path: &Path,
    text: &str,
    next: &str,
    mode: u32,
    create: bool,
) -> Result<()> {
    write_keeping_mode(path, next.as_bytes(), mode, create, || {
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
            && std::fs::read_to_string(path).ok().as_deref() == Some(text)
    })
}

/// Records `record` before `write` changes the file (so a change on disk
/// is never left unrecorded); when `write` fails the earlier record comes
/// back. `creates`: the write creates the file; it is recorded as created
/// by this program only after the write succeeded (interrupted before that,
/// the file counts as the user's).
#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
pub(crate) fn record_then_write(
    root: &Path,
    state: &mut ShellState,
    record: ShellRecord,
    creates: bool,
    write: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let earlier = state
        .files
        .iter()
        .find(|known| known.path == record.path)
        .cloned();
    let path = record.path.clone();
    state.files.retain(|known| known.path != path);
    state.files.push(record);
    write_shell_state(root, state)?;
    if let Err(error) = write() {
        state.files.retain(|known| known.path != path);
        state.files.extend(earlier);
        let _ = write_shell_state(root, state);
        return Err(error);
    }
    if creates {
        for known in state.files.iter_mut().filter(|known| known.path == path) {
            known.created = true;
        }
        // Not confirmed: the file stays the user's (kept by the uninstall).
        let _ = write_shell_state(root, state);
    }
    Ok(())
}

/// Puts the user `PATH` entry `entry` in front with `prepend`, recording
/// it as this program's first when it is not there yet (`contains` reads
/// the user `PATH`; an entry that was there is the user's and never
/// recorded). Whether the change took is what the user `PATH` holds
/// afterwards, not how `prepend` ended (it may fail after writing, e.g.
/// telling other programs): then the change comes back with that error as
/// a warning. The record is taken back only when the entry is not there.
#[cfg_attr(not(windows), allow(dead_code))] // the user PATH is Windows only
pub(crate) fn record_then_prepend(
    root: &Path,
    state: &mut ShellState,
    entry: &str,
    contains: impl Fn() -> Result<bool>,
    prepend: impl FnOnce() -> Result<crate::uninstall::PathChange>,
) -> Result<(crate::uninstall::PathChange, Option<anyhow::Error>)> {
    use crate::uninstall::PathChange;
    let fresh = state.windows_path_entry.is_none() && !contains()?;
    if !fresh {
        return prepend().map(|change| (change, None));
    }
    state.windows_path_entry = Some(entry.to_string());
    write_shell_state(root, state)?;
    let change = prepend();
    // Unreadable afterwards: kept (it was not there before, so if it is
    // there now it is this program's).
    if contains().unwrap_or(true) {
        return Ok(match change {
            Ok(change) => (change, None),
            Err(error) => (PathChange::Added, Some(error)),
        });
    }
    state.windows_path_entry = None;
    let _ = write_shell_state(root, state);
    match change {
        Ok(_) => bail!("the user PATH does not hold {entry} after the change"),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
/// Replaces `path` with `bytes` (a new file: only when none appeared
/// meanwhile) when `unchanged` still holds right before.
fn write_keeping_mode(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    create: bool,
    unchanged: impl Fn() -> bool,
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let directory = path.parent().context("no parent directory")?;
    let temporary = directory.join(format!(
        ".{}.{}-{}.tmp",
        path.file_name().and_then(OsStr::to_str).unwrap_or("rc"),
        BRAND.binary_name,
        uuid::Uuid::new_v4().simple()
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        if create {
            // Fails when the file appeared meanwhile.
            std::fs::hard_link(&temporary, path)?;
            return std::fs::remove_file(&temporary);
        }
        if !unchanged() {
            return Err(std::io::Error::other(
                "it changed while it was being edited",
            ));
        }
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.with_context(|| format!("failed to write {}", path.display()))
}

#[cfg(test)]
#[path = "agy_cli_tests.rs"]
mod tests;
