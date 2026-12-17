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

fn usage() -> String {
    let bin = BRAND.binary_name;
    format!(
        "Usage:\n  {bin} agy login [--no-browser] [--replace]\n  {bin} agy logout\n  {bin} agy status\n  {bin} agy [--] [agy arguments]"
    )
}

/// `aitp agy …`.
pub(crate) fn parse(args: &[String]) -> Result<AgyCommand> {
    match args.first().map(String::as_str) {
        Some("login") => {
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

/// `agy …` through the entry: agy's own arguments, except its sign-in
/// commands, which this program owns.
pub(crate) fn parse_entry(args: &[String]) -> Result<AgyCommand> {
    let bin = BRAND.binary_name;
    match args.first().map(String::as_str) {
        // A read-only check of the current sign-in goes to agy.
        Some("login") if args[1..] == ["--status".to_string()] => {
            Ok(AgyCommand::Run(args.to_vec()))
        }
        Some("login") => bail!(
            "agy signs in through {product} here: run `{bin} agy login` (add --no-browser to paste the code by hand)",
            product = BRAND.product_name
        ),
        Some("logout") => bail!(
            "agy signs out through {product} here: run `{bin} agy logout`",
            product = BRAND.product_name
        ),
        _ => Ok(AgyCommand::Run(args.to_vec())),
    }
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
        let record = read_shim_record(&exe.with_file_name(SHIM_RECORD))
            .context("the agy entry has no record of its program; run the agy login again")?;
        let mut command = std::process::Command::new(&record.program);
        command
            .arg("agy")
            .arg("--")
            .args(std::env::args_os().skip(1));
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
    let directory = std::path::absolute(entry.parent()?).ok()?;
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

// ------------------------------------------------------------------ agy's token file

/// What agy's own token file holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AgyToken {
    Missing,
    /// Not a regular file of the expected shape (a symbolic link, unreadable,
    /// too large, not JSON, no refresh token): left alone.
    Unusable(&'static str),
    RefreshToken(String),
}

pub(crate) fn read_agy_token(path: &Path) -> AgyToken {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return AgyToken::Missing,
        Err(_) => return AgyToken::Unusable("unreadable"),
    };
    if !meta.file_type().is_file() {
        return AgyToken::Unusable("not a regular file");
    }
    if meta.len() > AGY_TOKEN_MAX as u64 {
        return AgyToken::Unusable("too large");
    }
    let Ok(bytes) = std::fs::read(path) else {
        return AgyToken::Unusable("unreadable");
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return AgyToken::Unusable("not JSON");
    };
    match value["token"]["refresh_token"].as_str() {
        Some(token) if !token.is_empty() => AgyToken::RefreshToken(token.to_string()),
        _ => AgyToken::Unusable("no refresh token"),
    }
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
        })
        .collect()
}

/// Whether `token` (from agy's file) is one of this program's placeholders:
/// one `file` knows, or one of the generated shape (a real Google refresh
/// token never has it).
pub(crate) fn is_own_placeholder(token: &str, file: Option<&CredentialFile>) -> bool {
    creds::is_placeholder_shape(token)
        || known_placeholders(file)
            .iter()
            .any(|known| creds::constant_time_eq(known, token))
}

/// Removes agy's token file and its session marker when the file holds one
/// of this program's placeholders; what was done.
fn remove_agy_files_if_ours(token_path: &Path, file: Option<&CredentialFile>) -> Result<String> {
    match read_agy_token(token_path) {
        AgyToken::Missing => Ok("agy has no saved sign-in".into()),
        AgyToken::Unusable(why) => Ok(format!(
            "agy's token file {} was left as it is ({why})",
            token_path.display()
        )),
        AgyToken::RefreshToken(token) if is_own_placeholder(&token, file) => {
            creds::remove_if_present(token_path)?;
            creds::remove_if_present(&agy_session_path(token_path))?;
            Ok("removed agy's saved placeholder sign-in".into())
        }
        AgyToken::RefreshToken(_) => Ok(format!(
            "agy's token file {} holds its own sign-in, not {product}'s; left as it is",
            token_path.display(),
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

/// The official agy: the first `agy` on `search` (then the official
/// install location) that is neither this program nor an entry of it.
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
        .filter(|directory| !directory.as_os_str().is_empty() && !in_shims(directory))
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
        directory != shims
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
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let host = crate::local_proxy::agy::OAUTH_HOST;
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())?;
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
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
        connection
            .complete_io(&mut stream)
            .context("the agy listener is not this program's (TLS)")?;
    }
    connection.send_close_notify();
    let _ = connection.complete_io(&mut stream);
    Ok(())
}

/// The published agy address, once it answers as this program.
fn ready_endpoint(root: &Path, ca_pem: &str) -> Option<SocketAddr> {
    let endpoint = creds::read_endpoint(root)?;
    probe(endpoint.listen, ca_pem)
        .ok()
        .map(|()| endpoint.listen)
}

/// The agy listener of the default environment, ready. When it does not
/// answer, the service is started (`reload`: the login, which just turned
/// the listener on: restarted, so that a running generation binds it).
fn ensure_ready(paths: &Paths, config: &crate::AppConfig, reload: bool) -> Result<SocketAddr> {
    let ca_pem = std::fs::read_to_string(&config.ca_cert_path)
        .with_context(|| format!("failed to read {}", config.ca_cert_path))?;
    if let Some(address) = ready_endpoint(&paths.root, &ca_pem) {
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
        if let Some(address) = ready_endpoint(&paths.root, &ca_pem) {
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

/// The agy child: the real agy with this program's environment.
fn agy_command(
    paths: &Paths,
    endpoint: Option<SocketAddr>,
    config: &crate::AppConfig,
) -> Result<std::process::Command> {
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
    let (remove, set) = match endpoint {
        Some(endpoint) => child_environment(
            endpoint,
            &config.ca_cert_path,
            &search,
            &paths.shims(),
            depth,
        ),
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
    for (name, value) in set {
        command.env(name, value);
    }
    Ok(command)
}

/// Arguments that only print something of agy's own.
fn informational(args: &[String]) -> bool {
    matches!(
        args,
        [one] if ["--version", "-v", "version", "--help", "-h", "help"].contains(&one.as_str())
    )
}

fn launch(paths: &Paths, args: &[String]) -> Result<()> {
    let bin = BRAND.binary_name;
    let config = configured()?;
    if !informational(args) {
        let file = paths.store().load().ok().flatten();
        let active = file
            .as_ref()
            .and_then(|file| file.active.as_ref().map(|active| (file.state, active)));
        let placeholder = match active {
            Some((CredState::Active, active)) => active.placeholder.clone(),
            Some((CredState::ReauthRequired, _)) => {
                bail!("Google refused the saved agy sign-in; run `{bin} agy login`")
            }
            _ => bail!(
                "agy is not signed in through {}; run `{bin} agy login`",
                BRAND.product_name
            ),
        };
        match read_agy_token(&paths.agy_token()) {
            AgyToken::RefreshToken(token) if creds::constant_time_eq(&token, &placeholder) => {}
            AgyToken::RefreshToken(token) if is_own_placeholder(&token, file.as_ref()) => bail!(
                "agy holds an older {product} sign-in; run `{bin} agy login`",
                product = BRAND.product_name
            ),
            AgyToken::RefreshToken(_) => bail!(
                "agy is signed in with its own Google login, which {product} does not route; run `{bin} agy login --replace` to sign in through {product}",
                product = BRAND.product_name
            ),
            AgyToken::Missing => bail!("agy has no saved sign-in; run `{bin} agy login`"),
            AgyToken::Unusable(why) => bail!(
                "agy's token file {} cannot be checked ({why}); run `{bin} agy login`",
                paths.agy_token().display()
            ),
        }
    }
    #[cfg(windows)]
    refresh_entry(&paths.root);
    let mut command = if informational(args) {
        // Nothing to sign in or refresh: agy as it is, never this
        // program's route nor another sign-in.
        agy_command(paths, None, &config)?
    } else {
        let endpoint = ensure_ready(paths, &config, false)?;
        agy_command(paths, Some(endpoint), &config)?
    };
    command.args(args);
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

/// Runs `command` to its end; on Windows this process ignores Ctrl+C
/// meanwhile (the child owns the console's interrupts).
fn run_waiting(command: &mut std::process::Command) -> std::io::Result<std::process::ExitStatus> {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(None, 1);
    }
    command.status()
}

// ------------------------------------------------------------------ login

fn login(paths: &Paths, no_browser: bool, replace: bool) -> Result<()> {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    let config = configured()?;
    if crate::service_ops::active_single()?.is_none() {
        bail!("agy needs the single background service; run `{bin} migrate` first");
    }
    let store = paths.store();
    let file = store
        .load()
        .map_err(|error| anyhow::anyhow!("cannot read {}: {error:?}", store.path().display()))?;
    // A sign-in of agy's own is never replaced unless asked to.
    if let AgyToken::RefreshToken(token) = read_agy_token(&paths.agy_token())
        && !is_own_placeholder(&token, file.as_ref())
        && !replace
    {
        bail!(
            "agy is already signed in with its own Google login ({}); run `{bin} agy login --replace` to sign in through {product} instead (that sign-in is not kept)",
            paths.agy_token().display()
        );
    }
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
    if !creds::listener_enabled(&paths.root) {
        creds::enable_listener(&paths.root)?;
    }
    let endpoint = ensure_ready(paths, &config, true)?;
    let login_id = creds::arm_login(&store)?;
    let mut command = agy_command(paths, Some(endpoint), &config)?;
    command.arg("login");
    if no_browser {
        command.arg("--no-browser");
    }
    let status = run_waiting(&mut command).context("failed to run agy login")?;
    if !status.success() {
        bail!("agy login did not finish ({status}); the previous sign-in is unchanged");
    }
    let session = agy_session_path(&paths.agy_token()).exists();
    let token = match read_agy_token(&paths.agy_token()) {
        AgyToken::RefreshToken(token) => token,
        other => bail!(
            "agy finished without a saved sign-in ({other:?}); the previous sign-in is unchanged"
        ),
    };
    creds::promote(&store, &login_id, &token, session).with_context(
        || "the login did not complete through this program; the previous sign-in is unchanged",
    )?;
    println!("agy is signed in through {product}. Run `agy` (new terminals) or `{bin} agy`.");
    Ok(())
}

// ------------------------------------------------------------------ logout

fn logout(paths: &Paths) -> Result<()> {
    let store = paths.store();
    let file = store.load().ok().flatten();
    // The generation moves first: a refresh in flight is void.
    creds::forget(&store)?;
    println!(
        "{}",
        remove_agy_files_if_ours(&paths.agy_token(), file.as_ref())?
    );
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
    println!(
        "entry: {} ({})",
        entry.display(),
        if entry_ok {
            "ok"
        } else {
            "missing or outdated: run the agy login again"
        }
    );
    match find_real_agy(&search, &paths.home, &paths.shims()) {
        Some(real) => println!("official agy: {}", real.display()),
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
            let ready = crate::app_config::read_app_config_if_present()
                .ok()
                .flatten()
                .and_then(|config| std::fs::read_to_string(config.ca_cert_path).ok())
                .is_some_and(|ca| probe(endpoint.listen, &ca).is_ok());
            println!(
                "agy listener address: {} ({})",
                endpoint.listen,
                if ready { "ready" } else { "not answering" }
            );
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
        AgyToken::Unusable(why) => format!("cannot be checked ({why})"),
        AgyToken::RefreshToken(value) => {
            let current = file
                .as_ref()
                .and_then(|file| file.active.as_ref())
                .is_some_and(|active| creds::constant_time_eq(&active.placeholder, &value));
            if current {
                format!("{product}'s placeholder (current)")
            } else if is_own_placeholder(&value, file.as_ref()) {
                format!("an older {product} placeholder; run `{bin} agy login`")
            } else {
                "agy's own sign-in (not routed)".to_string()
            }
        }
    };
    println!("agy token file {}: {verdict}", token.display());
    Ok(())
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
        same && read_shim_record(&shims.join(SHIM_RECORD)).is_some_and(|record| {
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
    pub(crate) program: PathBuf,
    pub(crate) root: PathBuf,
}

#[cfg(windows)]
pub(crate) fn read_shim_record(path: &Path) -> Option<ShimRecord> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice::<ShimRecord>(&bytes)
        .ok()
        .filter(|record| record.version == 1)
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
        for file in shell_files(&shell, &paths.home) {
            let recorded = state
                .files
                .iter()
                .find(|record| record.path == file.path)
                .map(|record| record.block.clone());
            match apply_shell_block(&file.path, &shims, recorded.as_deref(), file.create) {
                Ok(ShellEdit::Written(block)) => {
                    placed = true;
                    lines.push(format!(
                        "added the agy entry to PATH in {}",
                        file.path.display()
                    ));
                    state.files.retain(|record| record.path != file.path);
                    state.files.push(ShellRecord {
                        path: file.path.clone(),
                        block,
                    });
                }
                Ok(ShellEdit::Unchanged(block)) => {
                    placed = true;
                    if !state.files.iter().any(|record| record.path == file.path) {
                        state.files.push(ShellRecord {
                            path: file.path.clone(),
                            block,
                        });
                    }
                }
                Ok(ShellEdit::Skipped) => {}
                Ok(ShellEdit::Refused(why)) => lines.push(format!(
                    "warning: {} was not changed ({why}); put {} first on PATH yourself",
                    file.path.display(),
                    shims.display()
                )),
                Err(error) => lines.push(format!(
                    "warning: {} was not changed ({error:#}); put {} first on PATH yourself",
                    file.path.display(),
                    shims.display()
                )),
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
    #[cfg(windows)]
    match crate::uninstall::prepend_user_path(&shims) {
        Ok(true) => {
            state.windows_path_entry = Some(shims.to_string_lossy().into_owned());
            lines.push(format!(
                "added {} to the front of your user PATH (new terminals)",
                shims.display()
            ));
        }
        Ok(false) => {}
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
    if entry_is_current(shims) {
        return Ok(false);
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
        let record = ShimRecord {
            version: 1,
            program: exe,
            root: root.to_path_buf(),
        };
        crate::private_file::write(&shims.join(SHIM_RECORD), &serde_json::to_vec(&record)?)?;
        // A running entry cannot be replaced, only renamed: set it aside
        // (removed now, or by a later refresh or uninstall once it exited).
        remove_set_aside(shims);
        if entry.exists() {
            let aside = shims.join(format!(
                "{SET_ASIDE_PREFIX}{}.exe",
                uuid::Uuid::new_v4().simple()
            ));
            if let Err(error) = std::fs::rename(&entry, &aside) {
                let _ = std::fs::remove_file(&temporary);
                return Err(error)
                    .with_context(|| format!("failed to replace {}", entry.display()));
            }
        }
    }
    if let Err(error) = std::fs::rename(&temporary, &entry) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("failed to replace {}", entry.display()));
    }
    #[cfg(windows)]
    remove_set_aside(shims);
    Ok(true)
}

/// Windows: entries set aside by [`write_entry`] (and its temporaries).
pub(crate) const SET_ASIDE_PREFIX: &str = ".agy-old-";

/// Whether `name` (in the entry directory) is a leftover of [`write_entry`].
pub(crate) fn is_entry_leftover(name: &str) -> bool {
    name.starts_with(SET_ASIDE_PREFIX) || (name.starts_with(".agy.") && name.ends_with(".tmp"))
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
            .is_some_and(|name| name.starts_with(SET_ASIDE_PREFIX))
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Windows: after an update the entry (a copy of the old program) is
/// replaced by a copy of this one, best effort (it only starts the program
/// it records, so an old copy still works).
#[cfg(windows)]
fn refresh_entry(root: &Path) {
    let shims = root.join(SHIMS_DIR);
    if entry_path(&shims).exists() {
        let _ = write_entry(&shims, root);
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShellRecord {
    pub(crate) path: PathBuf,
    pub(crate) block: String,
}

pub(crate) fn read_shell_state(root: &Path) -> ShellState {
    match crate::private_file::read(&root.join(SHELL_STATE_FILE), 64 * 1024) {
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            serde_json::from_slice(&bytes).unwrap_or_default()
        }
        _ => ShellState::default(),
    }
}

fn write_shell_state(root: &Path, state: &ShellState) -> Result<()> {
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
                .map(PathBuf::from)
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

/// The block that puts `shims` first on `PATH` (once).
#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
pub(crate) fn render_shell_block(shims: &Path) -> String {
    let (start, end) = markers();
    let directory = single_quoted(&shims.to_string_lossy());
    format!(
        "{start}\ncase \":${{PATH}}:\" in\n  *:{directory}:*) ;;\n  *) PATH={directory}:\"${{PATH}}\"; export PATH ;;\nesac\n{end}\n"
    )
}

#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ShellEdit {
    Written(String),
    Unchanged(String),
    /// A login profile that does not exist.
    Skipped,
    Refused(&'static str),
}

/// Where this program's block is in `text`: `Ok(None)` none, `Err` markers
/// that are not exactly one start followed by one end.
fn find_block(text: &str) -> std::result::Result<Option<(usize, usize)>, &'static str> {
    let (start, end) = markers();
    let starts = text.match_indices(&start).collect::<Vec<_>>();
    let ends = text.match_indices(&end).collect::<Vec<_>>();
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

/// The new text of a shell file: this program's block added or updated.
#[cfg_attr(windows, allow(dead_code))] // the shell files are Unix only
pub(crate) fn edit_shell_text(
    text: &str,
    block: &str,
    recorded: Option<&str>,
) -> std::result::Result<Option<String>, &'static str> {
    match find_block(text)? {
        None => {
            let mut next = text.to_string();
            if !next.is_empty() && !next.ends_with('\n') {
                next.push('\n');
            }
            next.push_str(block);
            Ok(Some(next))
        }
        Some((begin, stop)) => {
            let current = &text[begin..stop];
            if current == block {
                return Ok(None);
            }
            let ours =
                recorded.is_some_and(|recorded| recorded == current) || is_rendered_block(current);
            if !ours {
                return Err("its entry block was changed by hand");
            }
            Ok(Some(format!("{}{block}{}", &text[..begin], &text[stop..])))
        }
    }
}

/// The text without this program's block; `Err` when the block is not
/// exactly one this program wrote.
pub(crate) fn remove_shell_block(
    text: &str,
    recorded: Option<&str>,
) -> std::result::Result<Option<String>, &'static str> {
    let Some((begin, stop)) = find_block(text)? else {
        return Ok(None);
    };
    let current = &text[begin..stop];
    if !(recorded.is_some_and(|recorded| recorded == current) || is_rendered_block(current)) {
        return Err("its entry block was changed by hand");
    }
    Ok(Some(format!("{}{}", &text[..begin], &text[stop..])))
}

/// Whether `block` is exactly what [`render_shell_block`] writes for some
/// directory.
fn is_rendered_block(block: &str) -> bool {
    let (start, end) = markers();
    let Some(body) = block
        .strip_prefix(&format!("{start}\ncase \":${{PATH}}:\" in\n  *:"))
        .and_then(|rest| {
            rest.strip_suffix(&format!(":\"${{PATH}}\"; export PATH ;;\nesac\n{end}\n"))
        })
    else {
        return false;
    };
    let Some((first, second)) = body.split_once(":*) ;;\n  *) PATH=") else {
        return false;
    };
    first == second && first.starts_with('\'') && first.ends_with('\'') && first.len() >= 2
}

/// Adds or updates the block in `path` (never through a symbolic link;
/// mode and trailing newline kept).
#[cfg(unix)]
pub(crate) fn apply_shell_block(
    path: &Path,
    shims: &Path,
    recorded: Option<&str>,
    create: bool,
) -> Result<ShellEdit> {
    use std::os::unix::fs::PermissionsExt;
    let block = render_shell_block(shims);
    let (text, mode) = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Ok(ShellEdit::Refused("it is a symbolic link"));
        }
        Ok(meta) if !meta.is_file() => return Ok(ShellEdit::Refused("it is not a regular file")),
        Ok(meta) => (
            std::fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?,
            meta.permissions().mode() & 0o7777,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(ShellEdit::Skipped);
            }
            (String::new(), 0o644)
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    let next = match edit_shell_text(&text, &block, recorded) {
        Ok(Some(next)) => next,
        Ok(None) => return Ok(ShellEdit::Unchanged(block)),
        Err(why) => return Ok(ShellEdit::Refused(why)),
    };
    write_keeping_mode(path, next.as_bytes(), mode)?;
    Ok(ShellEdit::Written(block))
}

#[cfg(unix)]
fn write_keeping_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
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
