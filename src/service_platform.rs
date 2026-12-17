//! The single service's definitions with the operating system (§3.3 of the
//! single-service design): a systemd user unit `<prefix>-service.service`,
//! a launchd agent `<label>.service`, or (Linux without systemd, Windows) a
//! detached `__service --detached` process recorded in `<root>/service.pid`.
//! Installing, starting, stopping and asking whether the supervisor of a
//! root runs; nothing here writes the registry or waits for receipts.
//!
//! Used by `ServiceTopology::Single` only, by callers that hold L4.
use crate::brand::BRAND;
use crate::service_registry::{self as registry, SERVICE_COMMAND};
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long a detached supervisor gets to record itself after the spawn.
const SPAWN_RECORD_WAIT: Duration = Duration::from_secs(5);
/// A detached Linux supervisor gets this long after SIGTERM (it stops all
/// slots within 8 s), then SIGKILL (§3.3 time budgets).
#[cfg(unix)]
const DETACHED_STOP_WAIT: Duration = Duration::from_secs(10);
/// systemd's stop timeout of the unit (same budget as the detached stop).
const SYSTEMD_STOP_TIMEOUT_SECS: u64 = 10;
/// A crashed supervisor is started again after this (systemd).
const SYSTEMD_RESTART_SEC: u64 = 2;

/// Which service manager runs the supervisor here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Manager {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Systemd,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Launchd,
    /// A detached process with `<root>/service.pid` (Linux without
    /// systemd, Windows).
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Detached,
}

impl Manager {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Systemd => "systemd --user",
            Self::Launchd => "launchd",
            Self::Detached => "background process",
        }
    }
}

/// The manager this platform uses now.
pub(crate) fn manager() -> Manager {
    #[cfg(target_os = "linux")]
    {
        if crate::ensure_systemd_user_available().is_ok() {
            Manager::Systemd
        } else {
            Manager::Detached
        }
    }
    #[cfg(target_os = "macos")]
    {
        Manager::Launchd
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Manager::Detached
    }
}

// ------------------------------------------------------------------ Definitions

/// The systemd user unit (`Restart=on-failure`: a crashed supervisor comes
/// back; a clean stop stays stopped).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn render_systemd_unit(exe: &str, root: &str, working_dir: &str) -> Result<String> {
    for value in [exe, root, working_dir] {
        if value.contains(['\0', '\n', '\r']) || value.trim().is_empty() {
            bail!("unsupported path for the systemd unit: {value:?}");
        }
    }
    if !working_dir.starts_with('/') {
        bail!("systemd path is not absolute: {working_dir}");
    }
    Ok(format!(
        "[Unit]\n\
Description={product} background service (all environments)\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
Environment={home}\n\
WorkingDirectory={working_dir}\n\
ExecStart={exe} {SERVICE_COMMAND}\n\
Restart=on-failure\n\
RestartSec={SYSTEMD_RESTART_SEC}s\n\
TimeoutStopSec={SYSTEMD_STOP_TIMEOUT_SECS}\n\
StandardOutput=journal\n\
StandardError=journal\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        product = BRAND.product_name,
        home = systemd_quote(&format!("{}={root}", BRAND.env.home)),
        working_dir = systemd_path(working_dir),
        exe = systemd_quote(exe),
    ))
}

/// The launchd agent (`KeepAlive` on an unsuccessful exit only: a crashed
/// supervisor comes back, a clean stop stays stopped).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn render_launchd_plist(
    exe: &str,
    root: &str,
    working_dir: &str,
    log: &str,
) -> Result<String> {
    for value in [exe, root, working_dir, log] {
        if value.contains(['\0', '\n', '\r']) || value.trim().is_empty() {
            bail!("unsupported path for the launchd agent: {value:?}");
        }
    }
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{label}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{exe}</string>\n\
    <string>{SERVICE_COMMAND}</string>\n\
  </array>\n\
  <key>EnvironmentVariables</key>\n\
  <dict>\n\
    <key>{home_variable}</key>\n\
    <string>{root}</string>\n\
  </dict>\n\
  <key>WorkingDirectory</key>\n\
  <string>{working_dir}</string>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <dict>\n\
    <key>SuccessfulExit</key>\n\
    <false/>\n\
  </dict>\n\
  <key>StandardOutPath</key>\n\
  <string>{log}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{log}</string>\n\
</dict>\n\
</plist>\n",
        label = xml_escape(&registry::launchd_label()),
        exe = xml_escape(exe),
        home_variable = xml_escape(BRAND.env.home),
        root = xml_escape(root),
        working_dir = xml_escape(working_dir),
        log = xml_escape(log),
    ))
}

fn systemd_quote(value: &str) -> String {
    let mut quoted = String::from("\"");
    for ch in value.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

fn systemd_path(value: &str) -> String {
    use std::fmt::Write as _;
    let mut escaped = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match *byte {
            b'\\' | b'"' | b'\'' | b' ' | b'\t' => {
                let _ = write!(&mut escaped, "\\x{byte:02x}");
            }
            0x21..=0x7e => escaped.push(*byte as char),
            _ => {
                let _ = write!(&mut escaped, "\\x{byte:02x}");
            }
        }
    }
    escaped
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The root a unit this program wrote serves (`Environment="AITP_HOME=…"`);
/// `None` when the text has no such line (not ours, or edited).
pub(crate) fn unit_root(text: &str) -> Option<String> {
    let prefix = format!("{}=", BRAND.env.home);
    text.lines().find_map(|line| {
        let value = line.strip_prefix("Environment=")?;
        let inner = value.strip_prefix('"')?.strip_suffix('"')?;
        let mut unquoted = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                unquoted.push(chars.next()?);
            } else {
                unquoted.push(ch);
            }
        }
        unquoted.strip_prefix(&prefix).map(str::to_string)
    })
}

/// The root a launchd agent this program wrote serves (its
/// `EnvironmentVariables` home variable).
pub(crate) fn plist_root(text: &str) -> Option<String> {
    let key = format!("<key>{}</key>", xml_escape(BRAND.env.home));
    let after = &text[text.find(&key)? + key.len()..];
    let start = after.find("<string>")? + "<string>".len();
    // Only the value right after the key.
    if !after[..start - "<string>".len()].trim().is_empty() {
        return None;
    }
    let end = after[start..].find("</string>")?;
    Some(xml_unescape(&after[start..start + end]))
}

/// The supervisor's definition file, when this platform has one.
pub(crate) fn definition_path() -> Result<Option<PathBuf>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Some(
            crate::user_systemd_dir()?.join(registry::systemd_unit()),
        ))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Some(
            crate::home_dir()
                .context("failed to resolve home directory")?
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{}.plist", registry::launchd_label())),
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Ok(None)
    }
}

/// One OS user hosts one root (§3.3 RS10): a supervisor definition on disk
/// that serves another root, or whose root cannot be read, is refused.
pub(crate) fn check_owner(root: &Path) -> Result<()> {
    let Some(path) = definition_path()? else {
        return Ok(());
    };
    check_owner_at(&path, root)
}

/// [`check_owner`] of the definition file at `path` (missing: none).
pub(crate) fn check_owner_at(path: &Path, root: &Path) -> Result<()> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    let found = if cfg!(target_os = "macos") {
        plist_root(&text)
    } else {
        unit_root(&text)
    };
    let root_text = root.to_string_lossy();
    match found {
        Some(found) if found == root_text => Ok(()),
        Some(found) => bail!(
            "the {product} background service {} serves another program root ({found}); one user runs one service. Stop it there (`{home}={found} {bin} --environment all stop`), or run `{bin} uninstall` with that {home}",
            path.display(),
            product = BRAND.product_name,
            home = BRAND.env.home,
            bin = BRAND.binary_name,
        ),
        None => bail!(
            "cannot tell which program root the {product} background service {} serves; remove that file if no {bin} uses it, then retry",
            path.display(),
            product = BRAND.product_name,
            bin = BRAND.binary_name,
        ),
    }
}

// ------------------------------------------------------------------ Running?

/// Whether the supervisor of `root` runs now, by its OS identity (never by
/// the receipt).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// The systemd unit's or launchd agent's main process, or the detached
    /// process `<root>/service.pid` names (same creation time; Linux: its
    /// command line has `__service`).
    Running(u32),
    /// Proven: none runs.
    Stopped,
    /// A query failed (the state file, the process table or the service
    /// manager): never taken as stopped.
    Unknown(String),
}

impl State {
    pub(crate) fn pid(&self) -> Option<u32> {
        match self {
            Self::Running(pid) => Some(*pid),
            _ => None,
        }
    }
}

pub(crate) fn state(root: &Path) -> State {
    let found = match detached_state(root) {
        State::Stopped => match manager() {
            Manager::Detached => State::Stopped,
            Manager::Systemd | Manager::Launchd => match registry::manager_main_pid() {
                Ok(Some(pid)) => State::Running(pid),
                Ok(None) => State::Stopped,
                Err(error) => State::Unknown(error),
            },
        },
        other => other,
    };
    match found {
        State::Stopped => lock_proves_stopped(root),
        other => other,
    }
}

/// "Stopped" also needs this root's supervisor lock (L7) free: a
/// supervisor that holds it but was not identified is unknown.
fn lock_proves_stopped(root: &Path) -> State {
    match registry::try_lock_supervisor(root) {
        Ok(Some(_free)) => State::Stopped,
        Ok(None) => State::Unknown(format!(
            "{} is held by a process that was not identified",
            registry::SUPERVISOR_LOCK
        )),
        Err(error) => State::Unknown(format!("{error:#}")),
    }
}

/// Linux: whether `pid`'s command line has `arg` (`Err`: unreadable).
#[cfg(target_os = "linux")]
fn cmdline_has(pid: u32, arg: &str) -> std::result::Result<bool, String> {
    match fs::read(format!("/proc/{pid}/cmdline")) {
        Ok(bytes) => Ok(bytes
            .split(|byte| *byte == 0)
            .any(|part| part == arg.as_bytes())),
        Err(error) => Err(format!("/proc/{pid}/cmdline: {error}")),
    }
}

/// The detached supervisor `<root>/service.pid` names.
fn detached_state(root: &Path) -> State {
    let path = registry::service_pid_path(root);
    let record = match crate::private_file::read_strict(&path, 4096) {
        crate::private_file::PrivateRead::Missing => return State::Stopped,
        crate::private_file::PrivateRead::Unreadable(reason) => {
            return State::Unknown(format!("{}: {reason}", path.display()));
        }
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            match serde_json::from_slice::<registry::ServicePid>(&bytes) {
                Ok(record) if record.schema == registry::SCHEMA => record,
                _ => return State::Unknown(format!("{} cannot be read", path.display())),
            }
        }
    };
    if Path::new(&record.root) != root {
        return State::Unknown(format!(
            "{} names another root ({})",
            path.display(),
            record.root
        ));
    }
    match registry::process_start_checked(record.pid) {
        Err(error) => State::Unknown(error),
        Ok(Some(started)) if started == record.started => {
            #[cfg(target_os = "linux")]
            match cmdline_has(record.pid, SERVICE_COMMAND) {
                Ok(true) => {}
                Ok(false) => return State::Stopped,
                Err(error) => return State::Unknown(error),
            }
            State::Running(record.pid)
        }
        Ok(_) => State::Stopped,
    }
}

#[cfg(target_os = "macos")]
fn launchd_target() -> Result<String> {
    Ok(format!(
        "{}/{}",
        crate::launchctl_gui_domain()?,
        registry::launchd_label()
    ))
}

// ------------------------------------------------------------------ Start

/// What [`ensure_running`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ensured {
    AlreadyRunning,
    Started,
    Restarted,
}

/// Installs or refreshes the definition (only when its text or the
/// manager's state differ) and makes the supervisor of `root` run
/// `program`: started when it does not run, restarted when `restart` or
/// when its definition changed. The caller holds L4.
pub(crate) fn ensure_running(root: &Path, program: &Path, restart: bool) -> Result<Ensured> {
    check_owner(root)?;
    // Never start or restart on an unknown state (exit 3).
    if let State::Unknown(reason) = state(root) {
        return Err(unknown_state(&reason));
    }
    if !program.is_file() {
        bail!(
            "the {bin} program {} no longer exists; run `{bin} --environment all restart` with the installed program",
            program.display(),
            bin = BRAND.binary_name,
        );
    }
    match manager() {
        Manager::Systemd => systemd_ensure(root, program, restart),
        Manager::Launchd => launchd_ensure(root, program, restart),
        Manager::Detached => match state(root) {
            State::Running(pid) => {
                if !restart {
                    return Ok(Ensured::AlreadyRunning);
                }
                stop_detached_confirmed(root, pid)?;
                spawn_detached(root, program)?;
                Ok(Ensured::Restarted)
            }
            State::Stopped => {
                spawn_detached(root, program)?;
                Ok(Ensured::Started)
            }
            State::Unknown(reason) => Err(unknown_state(&reason)),
        },
    }
}

#[cfg(target_os = "linux")]
fn systemd_ensure(root: &Path, program: &Path, restart: bool) -> Result<Ensured> {
    // A detached supervisor of this root (systemd became available later)
    // serves already; the unit would only fail on its lock.
    match detached_state(root) {
        State::Running(pid) => {
            if !restart {
                return Ok(Ensured::AlreadyRunning);
            }
            stop_detached_confirmed(root, pid)?;
        }
        State::Stopped => {}
        State::Unknown(reason) => return Err(unknown_state(&reason)),
    }
    let path = definition_path()?.context("no systemd unit path")?;
    let home = crate::home_dir().context("failed to resolve home directory")?;
    let text = render_systemd_unit(
        &program.to_string_lossy(),
        &root.to_string_lossy(),
        &home.to_string_lossy(),
    )?;
    let changed = fs::read_to_string(&path).ok().as_deref() != Some(text.as_str());
    if changed {
        crate::write_bytes_atomic(&path, text.as_bytes(), 0o644)
            .with_context(|| format!("failed to write {}", path.display()))?;
        crate::run_systemctl(&["daemon-reload"])?;
    }
    let unit = registry::systemd_unit();
    crate::run_systemctl(&["enable", &unit])?;
    let active = systemd_active(&unit);
    if active && (restart || changed) {
        crate::run_systemctl(&["restart", &unit])?;
        Ok(Ensured::Restarted)
    } else if active {
        Ok(Ensured::AlreadyRunning)
    } else {
        crate::run_systemctl(&["start", &unit])?;
        Ok(Ensured::Started)
    }
}

#[cfg(not(target_os = "linux"))]
fn systemd_ensure(_root: &Path, _program: &Path, _restart: bool) -> Result<Ensured> {
    bail!("systemd is not used on this platform")
}

#[cfg(target_os = "linux")]
fn systemd_active(unit: &str) -> bool {
    crate::systemctl_user_command()
        .args(["--user", "is-active", "--quiet", unit])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(target_os = "macos")]
fn launchd_ensure(root: &Path, program: &Path, restart: bool) -> Result<Ensured> {
    let path = definition_path()?.context("no launchd agent path")?;
    let home = crate::home_dir().context("failed to resolve home directory")?;
    let log = root.join(registry::SERVICE_LOG_FILENAME);
    let text = render_launchd_plist(
        &program.to_string_lossy(),
        &root.to_string_lossy(),
        &home.to_string_lossy(),
        &log.to_string_lossy(),
    )?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let changed = fs::read_to_string(&path).ok().as_deref() != Some(text.as_str());
    if changed {
        crate::write_bytes_atomic(&path, text.as_bytes(), 0o644)
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    let domain = crate::launchctl_gui_domain()?;
    let target = launchd_target()?;
    let plist = path.to_string_lossy().into_owned();
    crate::run_launchctl(&["enable", &target])?;
    let loaded = crate::macos_launchd_loaded(&target);
    if loaded && changed {
        crate::run_launchctl(&["bootout", &domain, &plist])?;
    }
    if !loaded || changed {
        crate::run_launchctl(&["bootstrap", &domain, &plist])?;
        return Ok(if loaded {
            Ensured::Restarted
        } else {
            Ensured::Started
        });
    }
    if restart {
        crate::run_launchctl(&["kickstart", "-k", &target])?;
        return Ok(Ensured::Restarted);
    }
    match registry::manager_main_pid() {
        Ok(Some(_)) => return Ok(Ensured::AlreadyRunning),
        Ok(None) => {}
        Err(reason) => return Err(unknown_state(&reason)),
    }
    crate::run_launchctl(&["kickstart", &target])?;
    Ok(Ensured::Started)
}

#[cfg(not(target_os = "macos"))]
fn launchd_ensure(_root: &Path, _program: &Path, _restart: bool) -> Result<Ensured> {
    bail!("launchd is not used on this platform")
}

/// Opens `<root>/service.log` for appending (private, never through a
/// link).
fn open_service_log(root: &Path) -> Result<fs::File> {
    let path = root.join(registry::SERVICE_LOG_FILENAME);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            bail!("refusing non-regular log path {}", path.display())
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    }
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options
        .open(&path)
        .with_context(|| format!("failed to open {}", path.display()))
}

/// Starts `program __service --detached` for `root` and waits (bounded)
/// until it recorded itself in `<root>/service.pid`.
fn spawn_detached(root: &Path, program: &Path) -> Result<u32> {
    crate::private_file::create_state_dir(root)
        .with_context(|| format!("failed to create {}", root.display()))?;
    let log = open_service_log(root)?;
    let mut command = std::process::Command::new(program);
    command
        .arg(SERVICE_COMMAND)
        .arg("--detached")
        .env(BRAND.env.home, root)
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .env_remove(crate::CLAUDE_GZIP_REQUEST_BODIES_ENV)
        .env_remove(BRAND.env.skip_start)
        .env_remove(BRAND.env.binary_updated)
        .current_dir(crate::home_dir().unwrap_or_else(|| root.to_path_buf()))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(
            log.try_clone().context("failed to clone the service log")?,
        ))
        .stderr(std::process::Stdio::from(log));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Its own session: closing the terminal does not reach it.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        crate::windows_background::keep_std_handles_from_children();
    }
    let mut child = command.spawn().with_context(|| {
        format!(
            "failed to start the {} background service",
            BRAND.product_name
        )
    })?;
    let pid = child.id();
    let deadline = Instant::now() + SPAWN_RECORD_WAIT;
    loop {
        if detached_state(root) == State::Running(pid) {
            return Ok(pid);
        }
        if let Some(status) = child.try_wait().context("failed to inspect the service")? {
            bail!(
                "the {} background service exited during startup with {status}; see {}",
                BRAND.product_name,
                root.join(registry::SERVICE_LOG_FILENAME).display()
            );
        }
        if Instant::now() >= deadline {
            // Not recorded in time: never leave an unrecorded supervisor.
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "the {} background service did not record itself within {} s; see {}",
                BRAND.product_name,
                SPAWN_RECORD_WAIT.as_secs(),
                root.join(registry::SERVICE_LOG_FILENAME).display()
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

// ------------------------------------------------------------------ Stop

/// What [`stop`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StopOutcome {
    /// A running supervisor was stopped and its exit confirmed.
    Stopped,
    /// None ran (proven).
    NotRunning,
    /// Whether one ran or exited could not be decided; its state file is
    /// left as it is.
    Unknown(String),
}

/// A state that could not be confirmed: the command exits 3
/// ([`crate::service_ops::EXIT_UNCONFIRMED`]), never 1.
#[derive(Debug)]
pub(crate) struct Unconfirmed(pub(crate) String);

impl std::fmt::Display for Unconfirmed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Unconfirmed {}

/// The error of a command that may not act while the state is unknown.
fn unknown_state(reason: &str) -> anyhow::Error {
    anyhow::Error::new(Unconfirmed(format!(
        "cannot tell whether the {product} background service runs ({reason}); nothing was started. Run `{bin} --environment all status`",
        product = BRAND.product_name,
        bin = BRAND.binary_name,
    )))
}

/// Stops the supervisor of `root` by its OS identity and turns off its
/// automatic start; confirms the process exited. The caller holds L4.
pub(crate) fn stop(root: &Path) -> Result<StopOutcome> {
    check_owner(root)?;
    let detached = match detached_state(root) {
        State::Running(pid) => stop_detached(root, pid)?,
        State::Stopped => StopOutcome::NotRunning,
        State::Unknown(reason) => StopOutcome::Unknown(reason),
    };
    let managed = stop_manager()?;
    let outcome = match (detached, managed) {
        (StopOutcome::Unknown(reason), _) | (_, StopOutcome::Unknown(reason)) => {
            StopOutcome::Unknown(reason)
        }
        (StopOutcome::Stopped, _) | (_, StopOutcome::Stopped) => StopOutcome::Stopped,
        _ => StopOutcome::NotRunning,
    };
    // Nothing of this root runs only when its supervisor lock is free.
    Ok(match (outcome, lock_proves_stopped(root)) {
        (StopOutcome::Unknown(reason), _) | (_, State::Unknown(reason)) => {
            StopOutcome::Unknown(reason)
        }
        (outcome, _) => outcome,
    })
}

#[cfg(target_os = "linux")]
fn stop_manager() -> Result<StopOutcome> {
    if crate::ensure_systemd_user_available().is_err() {
        return Ok(StopOutcome::NotRunning);
    }
    let unit = registry::systemd_unit();
    let Some(path) = definition_path()? else {
        return Ok(StopOutcome::NotRunning);
    };
    let was_running = registry::manager_main_pid();
    if !path.exists() && was_running == Ok(None) {
        return Ok(StopOutcome::NotRunning);
    }
    crate::run_systemctl(&["disable", "--now", &unit])?;
    match was_running {
        Ok(Some(pid)) => wait_gone(pid, Duration::from_secs(SYSTEMD_STOP_TIMEOUT_SECS + 2)),
        Ok(None) => Ok(StopOutcome::NotRunning),
        Err(reason) => Ok(StopOutcome::Unknown(reason)),
    }
}

#[cfg(target_os = "macos")]
fn stop_manager() -> Result<StopOutcome> {
    let target = launchd_target()?;
    let launchctl = crate::macos_launchctl_command();
    let was_running = registry::manager_main_pid();
    let loaded = launchd_loaded(&launchctl, &target);
    if loaded == Ok(true) {
        crate::run_launchctl(&["bootout", &target])?;
    }
    // Not started again at the next login (`launchd_ensure` enables it
    // again before its bootstrap).
    if definition_path()?.is_some_and(|path| path.exists()) {
        crate::run_launchctl(&["disable", &target])?;
    }
    if let Err(reason) = loaded {
        return Ok(StopOutcome::Unknown(reason));
    }
    // `bootout` returns before launchd has unloaded the service (about 3 s
    // measured): wait for it, as the uninstall does.
    match wait_unloaded(
        || launchd_loaded(&launchctl, &target),
        LAUNCHD_UNLOAD_WAIT,
        LAUNCHD_UNLOAD_POLL,
    ) {
        Unloaded::Yes => {}
        Unloaded::StillLoaded => {
            return Ok(StopOutcome::Unknown(format!(
                "the background service {target} is still loaded {} s after bootout",
                LAUNCHD_UNLOAD_WAIT.as_secs()
            )));
        }
        Unloaded::QueryFailed(reason) => return Ok(StopOutcome::Unknown(reason)),
    }
    match was_running {
        Ok(Some(pid)) => wait_gone(pid, Duration::from_secs(10)),
        Ok(None) => Ok(StopOutcome::NotRunning),
        Err(reason) => Ok(StopOutcome::Unknown(reason)),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn stop_manager() -> Result<StopOutcome> {
    Ok(StopOutcome::NotRunning)
}

/// How long `stop` waits for launchd to unload the service after
/// `bootout` (as `aitp uninstall` does), and how often it asks.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const LAUNCHD_UNLOAD_WAIT: Duration = Duration::from_secs(10);
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const LAUNCHD_UNLOAD_POLL: Duration = Duration::from_millis(100);

/// What [`wait_unloaded`] saw.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
enum Unloaded {
    Yes,
    /// Still loaded at the deadline.
    StillLoaded,
    /// A query failed (never read as "not loaded").
    QueryFailed(String),
}

/// Asks `loaded` (`Ok(true)`: loaded) every `poll` until it says not
/// loaded, for up to `wait` (at least one query, and one more at the
/// deadline).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn wait_unloaded(
    mut loaded: impl FnMut() -> std::result::Result<bool, String>,
    wait: Duration,
    poll: Duration,
) -> Unloaded {
    let deadline = Instant::now() + wait;
    loop {
        match loaded() {
            Ok(false) => return Unloaded::Yes,
            Err(reason) => return Unloaded::QueryFailed(reason),
            Ok(true) => {}
        }
        let now = Instant::now();
        if now >= deadline {
            return Unloaded::StillLoaded;
        }
        std::thread::sleep(poll.min(deadline - now));
    }
}

/// Whether `<launchctl> print <target>` finds the service: exit 0 loaded,
/// 113 ("Could not find service") not loaded, anything else a failed
/// query.
#[cfg(target_os = "macos")]
fn launchd_loaded(launchctl: &str, target: &str) -> std::result::Result<bool, String> {
    let output = std::process::Command::new(launchctl)
        .args(["print", target])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| format!("launchctl: {error}"))?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(113) => Ok(false),
        _ => Err(format!(
            "launchctl print {target} exited with {}",
            output.status
        )),
    }
}

/// Waits up to `wait` for `pid` to exit: `Stopped` once gone, an error
/// while it still runs at the end, `Unknown` when the last query failed.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn wait_gone(pid: u32, wait: Duration) -> Result<StopOutcome> {
    let started = registry::process_start_checked(pid);
    let deadline = Instant::now() + wait;
    loop {
        let now = registry::process_start_checked(pid);
        match (&started, &now) {
            (_, Ok(None)) => return Ok(StopOutcome::Stopped),
            (Ok(Some(before)), Ok(Some(now))) if before != now => return Ok(StopOutcome::Stopped),
            _ => {}
        }
        if Instant::now() >= deadline {
            return match now {
                Err(reason) => Ok(StopOutcome::Unknown(reason)),
                _ => bail!("the background service (process {pid}) did not exit"),
            };
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// [`stop_detached`] for a restart: only a confirmed exit continues.
fn stop_detached_confirmed(root: &Path, pid: u32) -> Result<()> {
    match stop_detached(root, pid)? {
        StopOutcome::Unknown(reason) => Err(unknown_state(&reason)),
        _ => Ok(()),
    }
}

/// Stops the detached supervisor `pid` of `root` (its identity was just
/// checked); its state file is removed once its exit is confirmed.
fn stop_detached(root: &Path, pid: u32) -> Result<StopOutcome> {
    let record = registry::read_service_pid(root).context("the service state file vanished")?;
    #[cfg(unix)]
    {
        // Ok(true): still this process; Ok(false): gone; Err: unknown.
        let alive = || match registry::process_start_checked(pid) {
            Ok(started) => Ok(started.as_deref() == Some(record.started.as_str())),
            Err(error) => Err(error),
        };
        let wait = |deadline: Instant| loop {
            let now = alive();
            if now == Ok(false) || Instant::now() >= deadline {
                return now;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        let mut now = wait(Instant::now() + DETACHED_STOP_WAIT);
        if now == Ok(true) {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            now = wait(Instant::now() + Duration::from_secs(2));
        }
        match now {
            Ok(false) => {}
            Ok(true) => bail!("the background service (process {pid}) did not exit"),
            Err(reason) => return Ok(StopOutcome::Unknown(reason)),
        }
    }
    #[cfg(windows)]
    {
        // Known limit (§3.3): the whole service stops by TerminateProcess;
        // the receipt it leaves is recognized as stale.
        if let Some(process) = crate::windows_background::Process::open(pid, true)?
            && format!("filetime:{}", process.created) == record.started
        {
            process.stop()?;
        }
    }
    if registry::read_service_pid(root).is_some_and(|now| now.pid == pid) {
        let _ = fs::remove_file(registry::service_pid_path(root));
    }
    Ok(StopOutcome::Stopped)
}

// ------------------------------------------------------------------ Logs

/// Where the supervisor's output goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LogSource {
    /// `journalctl --user -u <unit>`.
    Journal(String),
    File(PathBuf),
}

pub(crate) fn log_source(root: &Path) -> LogSource {
    if manager() == Manager::Systemd && !matches!(detached_state(root), State::Running(_)) {
        LogSource::Journal(registry::systemd_unit())
    } else {
        LogSource::File(root.join(registry::SERVICE_LOG_FILENAME))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_unit_text_is_pinned() {
        let text = render_systemd_unit("/opt/my programs/aitp", "/home/u/.aitp", "/home/u/my home")
            .unwrap();
        let expected = format!(
            "[Unit]\n\
Description={product} background service (all environments)\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
Environment=\"{home}=/home/u/.aitp\"\n\
WorkingDirectory=/home/u/my\\x20home\n\
ExecStart=\"/opt/my programs/aitp\" __service\n\
Restart=on-failure\n\
RestartSec=2s\n\
TimeoutStopSec=10\n\
StandardOutput=journal\n\
StandardError=journal\n\
\n\
[Install]\n\
WantedBy=default.target\n",
            product = BRAND.product_name,
            home = BRAND.env.home,
        );
        assert_eq!(text, expected);
        assert_eq!(unit_root(&text).as_deref(), Some("/home/u/.aitp"));
        // Quotes and backslashes round-trip.
        let odd = render_systemd_unit("/p/aitp", "/h/a\"b\\c", "/h").unwrap();
        assert_eq!(unit_root(&odd).as_deref(), Some("/h/a\"b\\c"));
        assert_eq!(unit_root("[Service]\nExecStart=x\n"), None);
        assert!(render_systemd_unit("/p/aitp", "/h/x\ny", "/h").is_err());
        assert!(render_systemd_unit("/p/aitp", "/h", "relative").is_err());
    }

    #[test]
    fn launchd_agent_text_is_pinned() {
        let text = render_launchd_plist(
            "/Applications/a&b/aitp",
            "/Users/u/.aitp",
            "/Users/u",
            "/Users/u/.aitp/service.log",
        )
        .unwrap();
        let expected = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{label}.service</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>/Applications/a&amp;b/aitp</string>\n\
    <string>__service</string>\n\
  </array>\n\
  <key>EnvironmentVariables</key>\n\
  <dict>\n\
    <key>{home}</key>\n\
    <string>/Users/u/.aitp</string>\n\
  </dict>\n\
  <key>WorkingDirectory</key>\n\
  <string>/Users/u</string>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <dict>\n\
    <key>SuccessfulExit</key>\n\
    <false/>\n\
  </dict>\n\
  <key>StandardOutPath</key>\n\
  <string>/Users/u/.aitp/service.log</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>/Users/u/.aitp/service.log</string>\n\
</dict>\n\
</plist>\n",
            label = BRAND.service.launchd_label,
            home = BRAND.env.home,
        );
        assert_eq!(text, expected);
        assert_eq!(plist_root(&text).as_deref(), Some("/Users/u/.aitp"));
        let odd = render_launchd_plist("/p", "/Users/<x>&'y", "/Users", "/l").unwrap();
        assert_eq!(plist_root(&odd).as_deref(), Some("/Users/<x>&'y"));
        assert_eq!(plist_root("<plist></plist>"), None);
    }

    #[test]
    fn new_names_never_match_the_old_per_environment_names() {
        // The old names: `<prefix>[-<24 hex>].service`, `<label>[-<24 hex>]`.
        let unit = registry::systemd_unit();
        let middle = unit
            .strip_prefix(BRAND.service.systemd_unit_prefix)
            .and_then(|rest| rest.strip_suffix(".service"))
            .unwrap();
        assert_eq!(middle, "-service");
        assert_ne!(middle.len(), 25);
        let label = registry::launchd_label();
        assert_eq!(
            label.strip_prefix(BRAND.service.launchd_label),
            Some(".service")
        );
    }

    /// `launchctl bootout` returns before the service is unloaded (the
    /// field: about 3 s): `stop` waits for it. A query that keeps saying
    /// loaded for a few polls, then not loaded, is unloaded; still loaded
    /// at the deadline, or a failed query, is not.
    #[test]
    fn stop_waits_for_launchd_to_unload_after_bootout() {
        let poll = Duration::from_millis(1);
        let mut calls = 0;
        let outcome = wait_unloaded(
            || {
                calls += 1;
                Ok(calls <= 3)
            },
            Duration::from_secs(10),
            poll,
        );
        assert_eq!((outcome, calls), (Unloaded::Yes, 4));
        let mut calls = 0;
        let outcome = wait_unloaded(
            || {
                calls += 1;
                Ok(true)
            },
            Duration::from_millis(30),
            poll,
        );
        assert_eq!(outcome, Unloaded::StillLoaded);
        assert!(calls >= 2, "{calls}");
        let mut calls = 0;
        let outcome = wait_unloaded(
            || {
                calls += 1;
                if calls < 3 {
                    Ok(true)
                } else {
                    Err("launchctl print exited with 5".to_string())
                }
            },
            Duration::from_secs(10),
            poll,
        );
        assert_eq!(
            (outcome, calls),
            (
                Unloaded::QueryFailed("launchctl print exited with 5".to_string()),
                3
            )
        );
    }

    /// The same through a fake `launchctl` (macOS): `print` exits 0 for
    /// its first 3 calls (still loaded), then 113 (no such service); an
    /// exit other than 0 and 113 is a failed query.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_fake_launchctl_that_stays_loaded_for_a_few_polls_unloads() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let count = dir.path().join("count");
        let fake = dir.path().join("launchctl");
        fs::write(
            &fake,
            format!(
                "#!/bin/sh\n[ \"$1\" = print ] || exit 2\necho x >> '{}'\n\
                 [ $(( $(wc -l < '{}') )) -gt 3 ] && exit 113\nexit 0\n",
                count.display(),
                count.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let fake = fake.to_str().unwrap();
        let target = "gui/501/example.service";
        let outcome = wait_unloaded(
            || launchd_loaded(fake, target),
            LAUNCHD_UNLOAD_WAIT,
            Duration::from_millis(10),
        );
        assert_eq!(outcome, Unloaded::Yes);
        assert_eq!(fs::read_to_string(&count).unwrap().lines().count(), 4);
        // Any other exit is never "not loaded".
        let failing = dir.path().join("failing");
        fs::write(&failing, "#!/bin/sh\nexit 5\n").unwrap();
        fs::set_permissions(&failing, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(launchd_loaded(failing.to_str().unwrap(), target).is_err());
    }
}
