//! The single service's files (§2.2, §3.2 of the single-service design):
//! the registry `<root>/services.json` (desired state, written by the
//! commands), the receipt `<root>/services.state.json` (observed state,
//! written only by the running supervisor), the detached supervisor's
//! `<root>/service.pid`, the locks, whether a receipt belongs to the
//! supervisor that is running now, and how a command judges the receipt
//! after a write.
//!
//! Used by `ServiceTopology::Single` only. The registry writes, the locks
//! the commands take and the judging of a write belong to the service
//! operations, which use them from a later change on.
#![allow(dead_code)]
use crate::brand::BRAND;
use crate::env_identity::EnvId;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const REGISTRY_FILENAME: &str = "services.json";
pub(crate) const RECEIPT_FILENAME: &str = "services.state.json";
pub(crate) const SERVICE_PID_FILENAME: &str = "service.pid";
pub(crate) const SERVICE_LOG_FILENAME: &str = "service.log";
/// L4: every service-control write.
pub(crate) const SERVICE_CONTROL_LOCK: &str = "service-control.lock";
/// L5: the registry's read-modify-write (only while holding L4).
pub(crate) const SERVICES_LOCK: &str = "services.lock";
/// L7: held by the running supervisor for its whole life.
pub(crate) const SUPERVISOR_LOCK: &str = "supervisor.lock";
pub(crate) const SCHEMA: u64 = 1;
/// The supervisor's command (hidden).
pub(crate) const SERVICE_COMMAND: &str = "__service";
const MAX_FILE_BYTES: usize = 1024 * 1024;

// ------------------------------------------------------------------ Registry

/// `<root>/services.json`: only desired state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registry {
    pub(crate) schema: u64,
    /// Set when the file is first created; a restored backup of another
    /// registry is told apart by it.
    pub(crate) instance: String,
    pub(crate) revision: u64,
    pub(crate) environments: BTreeMap<String, Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(crate) enabled: bool,
    /// Raised by `restart <id>`; the supervisor starts a new generation
    /// whenever it exceeds the value it applied.
    pub(crate) restart: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) origin: Option<String>,
    /// A first local secret is being written: the slot must not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hold: Option<Hold>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hold {
    pub(crate) pid: u32,
    pub(crate) started: String,
}

impl Registry {
    pub(crate) fn new() -> Self {
        Self {
            schema: SCHEMA,
            instance: uuid::Uuid::new_v4().to_string(),
            revision: 0,
            environments: BTreeMap::new(),
        }
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// What reading the registry found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RegistryRead {
    /// No file: the root has not switched to the single service.
    Missing,
    Unreadable(String),
    /// A schema this version does not know: never downgraded or rewritten.
    FutureSchema(u64),
    /// Not a registry (unknown fields, duplicate keys, overflow, bad JSON).
    Corrupt(String),
    Ok(Registry),
}

pub(crate) fn registry_path(root: &Path) -> PathBuf {
    root.join(REGISTRY_FILENAME)
}

pub(crate) fn read_registry(root: &Path) -> RegistryRead {
    let bytes = match crate::private_file::read_strict(&registry_path(root), MAX_FILE_BYTES) {
        crate::private_file::PrivateRead::Missing => return RegistryRead::Missing,
        crate::private_file::PrivateRead::Unreadable(reason) => {
            return RegistryRead::Unreadable(reason);
        }
        crate::private_file::PrivateRead::Bytes { bytes, .. } => bytes,
    };
    if bytes.len() > MAX_FILE_BYTES {
        return RegistryRead::Corrupt("too large".to_string());
    }
    parse_registry(&bytes)
}

/// Strict: unknown fields, duplicate keys and numbers out of range are
/// refused; a later schema is reported as such.
pub(crate) fn parse_registry(bytes: &[u8]) -> RegistryRead {
    if let Err(error) = reject_duplicate_keys(bytes) {
        return RegistryRead::Corrupt(error);
    }
    #[derive(Deserialize)]
    struct Schema {
        schema: u64,
    }
    match serde_json::from_slice::<Schema>(bytes) {
        Ok(Schema { schema }) if schema > SCHEMA => return RegistryRead::FutureSchema(schema),
        Ok(Schema { schema: SCHEMA }) => {}
        Ok(Schema { schema }) => return RegistryRead::Corrupt(format!("schema {schema}")),
        Err(error) => return RegistryRead::Corrupt(error.to_string()),
    }
    match serde_json::from_slice::<Registry>(bytes) {
        Ok(registry) => RegistryRead::Ok(registry),
        Err(error) => RegistryRead::Corrupt(error.to_string()),
    }
}

/// Writes `registry` atomically as a private file (the caller holds L4 and
/// L5).
pub(crate) fn write_registry(root: &Path, registry: &Registry) -> Result<()> {
    crate::private_file::write(&registry_path(root), &registry.to_bytes()?)
}

/// Fails on any object with a repeated key, at any depth.
fn reject_duplicate_keys(bytes: &[u8]) -> std::result::Result<(), String> {
    use serde::de::{Deserializer, MapAccess, SeqAccess, Visitor};
    struct Unique;
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_any(UniqueVisitor)
        }
    }
    struct UniqueVisitor;
    impl<'de> Visitor<'de> for UniqueVisitor {
        type Value = Unique;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("JSON")
        }
        fn visit_bool<E>(self, _: bool) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_str<E>(self, _: &str) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_unit<E>(self) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
            while seq.next_element::<Unique>()?.is_some() {}
            Ok(Unique)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key.clone()) {
                    return Err(serde::de::Error::custom(format!("duplicate key {key:?}")));
                }
                map.next_value::<Unique>()?;
            }
            Ok(Unique)
        }
    }
    serde_json::from_slice::<Unique>(bytes)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

// ------------------------------------------------------------------ Receipt

/// `<root>/services.state.json`, written only by the supervisor (holding
/// L7), atomically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceReceipt {
    pub(crate) schema: u64,
    /// The running supervisor; `None` once it stopped cleanly.
    pub(crate) run: Option<RunInfo>,
    pub(crate) registry: RegistryState,
    pub(crate) environments: BTreeMap<String, EnvReceipt>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunInfo {
    pub(crate) id: String,
    pub(crate) pid: u32,
    /// The process creation time ([`process_start`]).
    pub(crate) started: String,
    pub(crate) program: String,
    pub(crate) version: String,
    /// The process-level inputs present when the supervisor started (names
    /// only, never values): changing them needs a restart of the service.
    pub(crate) inputs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegistryState {
    pub(crate) instance: Option<String>,
    pub(crate) observed_revision: Option<u64>,
    /// `ok` or `error`.
    pub(crate) status: String,
    pub(crate) reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnvReceipt {
    pub(crate) generation: u64,
    pub(crate) profile_run_id: Option<String>,
    pub(crate) enabled_seen: bool,
    pub(crate) applied_restart: u64,
    pub(crate) state: SlotState,
    pub(crate) reason: Option<String>,
    pub(crate) listen: Option<String>,
    pub(crate) desktop: DesktopState,
    pub(crate) desktop_listen: Option<String>,
    pub(crate) since: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SlotState {
    Starting,
    Running,
    Draining,
    Stopped,
    Failed,
    Held,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DesktopState {
    Ok,
    Degraded,
    None,
}

/// Reason codes of the receipt (§2.2).
pub(crate) mod reason {
    pub(crate) const PORT_IN_USE: &str = "port_in_use";
    pub(crate) const IDENTITY_UNCONFIRMED: &str = "identity_unconfirmed";
    pub(crate) const CONFIG_UNREADABLE: &str = "config_unreadable";
    pub(crate) const FUTURE_SCHEMA: &str = "future_schema";
    pub(crate) const MISSING: &str = "missing";
    pub(crate) const UNREGISTERED: &str = "unregistered";
    pub(crate) const UNSUPPORTED_FAMILY: &str = "unsupported_family";
    pub(crate) const REVISION_REGRESSED: &str = "revision_regressed";
    pub(crate) const WRITER_WAIT: &str = "writer_wait";
    pub(crate) const REGISTRY_UNREADABLE: &str = "registry_unreadable";
    /// A retired generation's blocking work outlived its grace.
    pub(crate) const DRAINING_STUCK: &str = "draining_stuck";
    /// Any other start failure (the log has the detail).
    pub(crate) const START_FAILED: &str = "start_failed";
}

pub(crate) fn receipt_path(root: &Path) -> PathBuf {
    root.join(RECEIPT_FILENAME)
}

impl ServiceReceipt {
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

pub(crate) fn write_receipt(root: &Path, receipt: &ServiceReceipt) -> Result<()> {
    crate::private_file::write(&receipt_path(root), &receipt.to_bytes()?)
}

/// The receipt, or `None` when it is missing or cannot be read as one (an
/// unreadable receipt means "not confirmed").
pub(crate) fn read_receipt(root: &Path) -> Option<ServiceReceipt> {
    match crate::private_file::read_strict(&receipt_path(root), MAX_FILE_BYTES) {
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            reject_duplicate_keys(&bytes).ok()?;
            serde_json::from_slice::<ServiceReceipt>(&bytes)
                .ok()
                .filter(|receipt| receipt.schema == SCHEMA)
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ Detached state file

/// `<root>/service.pid` of a detached supervisor (no service manager:
/// Linux without systemd, Windows).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServicePid {
    pub(crate) schema: u64,
    pub(crate) pid: u32,
    pub(crate) started: String,
    pub(crate) root: String,
}

pub(crate) fn service_pid_path(root: &Path) -> PathBuf {
    root.join(SERVICE_PID_FILENAME)
}

pub(crate) fn read_service_pid(root: &Path) -> Option<ServicePid> {
    match crate::private_file::read_strict(&service_pid_path(root), 4096) {
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            serde_json::from_slice::<ServicePid>(&bytes)
                .ok()
                .filter(|record| record.schema == SCHEMA)
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ Locks

/// Opens (creating, private) the lock file `name` in `root`.
fn open_root_lock(root: &Path, name: &str) -> Result<fs::File> {
    crate::private_file::create_state_dir(root)
        .with_context(|| format!("failed to create {}", root.display()))?;
    crate::private_file::open_lock(&root.join(name))
}

/// L7: the supervisor's lock; `None` while another supervisor of this root
/// holds it.
pub(crate) fn try_lock_supervisor(root: &Path) -> Result<Option<fs::File>> {
    let file = open_root_lock(root, SUPERVISOR_LOCK)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("failed to lock {SUPERVISOR_LOCK}"))
        }
    }
}

/// L4, waited for until `deadline`.
pub(crate) fn lock_service_control(root: &Path, deadline: std::time::Instant) -> Result<fs::File> {
    lock_until(root, SERVICE_CONTROL_LOCK, deadline)
}

/// L5 (the caller holds L4), waited for until `deadline`.
pub(crate) fn lock_services(root: &Path, deadline: std::time::Instant) -> Result<fs::File> {
    lock_until(root, SERVICES_LOCK, deadline)
}

fn lock_until(root: &Path, name: &str, deadline: std::time::Instant) -> Result<fs::File> {
    let file = open_root_lock(root, name)?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    bail!("{name} is busy");
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(fs::TryLockError::Error(error)) => {
                return Err(error).with_context(|| format!("failed to lock {name}"));
            }
        }
    }
}

// ------------------------------------------------------------------ Process identity

/// A process's creation time, as text: Linux start ticks, Windows creation
/// time, macOS the start time `ps` reports. `None` when no such process
/// runs or it cannot be read (see [`process_start_checked`]).
pub(crate) fn process_start(pid: u32) -> Option<String> {
    process_start_checked(pid).ok().flatten()
}

/// [`process_start`] that tells "no such process" (`Ok(None)`, a Linux
/// zombie included) from a query that failed (`Err`).
pub(crate) fn process_start_checked(pid: u32) -> std::result::Result<Option<String>, String> {
    #[cfg(target_os = "linux")]
    {
        let raw = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("/proc/{pid}/stat: {error}")),
        };
        let parsed = (|| {
            let close = raw.rfind(')')?;
            let fields = raw[close + 1..].split_whitespace().collect::<Vec<_>>();
            Some((
                *fields.first()? == "Z",
                fields.get(19)?.parse::<u64>().ok()?,
            ))
        })();
        match parsed {
            Some((true, _)) => Ok(None),
            Some((false, ticks)) => Ok(Some(format!("ticks:{ticks}"))),
            None => Err(format!("/proc/{pid}/stat cannot be parsed")),
        }
    }
    #[cfg(target_os = "windows")]
    {
        match crate::windows_background::Process::open(pid, false) {
            Ok(None) => Ok(None),
            Ok(Some(process)) => Ok(process
                .running()
                .then(|| format!("filetime:{}", process.created))),
            Err(error) => Err(format!("{error:#}")),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/bin/ps")
            .args(["-o", "lstart=", "-p", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|error| format!("ps: {error}"))?;
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        match (output.status.code(), text.is_empty()) {
            (Some(0), false) => Ok(Some(format!("lstart:{text}"))),
            // ps exits 1 with nothing printed when no process matches.
            (Some(1), true) if output.stderr.is_empty() => Ok(None),
            _ => Err(format!("ps exited with {}", output.status)),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = pid;
        Err("process identity is not supported here".to_string())
    }
}

/// Linux: whether `pid`'s command line has the argument `arg`.
#[cfg(target_os = "linux")]
pub(crate) fn linux_cmdline_has(pid: u32, arg: &str) -> bool {
    fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|bytes| {
        bytes
            .split(|byte| *byte == 0)
            .any(|part| part == arg.as_bytes())
    })
}

/// The supervisor's systemd user unit.
pub(crate) fn systemd_unit() -> String {
    format!("{}-service.service", BRAND.service.systemd_unit_prefix)
}

/// The supervisor's launchd label.
pub(crate) fn launchd_label() -> String {
    format!("{}.service", BRAND.service.launchd_label)
}

/// The arguments that ask the user's service manager (never the system
/// one) for the supervisor's main process.
pub(crate) fn systemd_main_pid_args() -> [String; 5] {
    [
        "--user".to_string(),
        "show".to_string(),
        "-p".to_string(),
        "MainPID".to_string(),
        systemd_unit(),
    ]
}

/// `MainPID=<n>` of `systemctl show -p MainPID`.
pub(crate) fn parse_systemd_main_pid(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix("MainPID="))
        .and_then(|value| value.trim().parse::<u32>().ok())
        .filter(|pid| *pid != 0)
}

/// The `pid = <n>` field of `launchctl print`'s top-level service block
/// (one tab deep; nested blocks such as the endpoints are deeper).
pub(crate) fn parse_launchctl_pid(text: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix('\t')?;
        if rest.starts_with(['\t', ' ']) {
            return None;
        }
        let value = rest.strip_prefix("pid")?.trim_start().strip_prefix('=')?;
        value.trim().parse::<u32>().ok()
    })
}

/// Whether a run is the supervisor running now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Validity {
    Current,
    /// Proven not current (no such process, another start time, the
    /// manager names another process or none).
    NotCurrent,
    /// Could not be decided (a query failed): never treated as current.
    Unknown(String),
}

/// Whether `run` is the supervisor of `root` running now: that process
/// exists with the recorded creation time, and it is the process the
/// service manager (or the detached state file) names (§2.2). Linux:
/// the detached state file and the `__service` command line, or systemd's
/// main process; macOS: launchd's process only; Windows: the detached
/// state file.
pub(crate) fn run_validity(root: &Path, run: &RunInfo) -> Validity {
    match process_start_checked(run.pid) {
        Ok(Some(started)) if started == run.started => {}
        Ok(_) => return Validity::NotCurrent,
        Err(error) => return Validity::Unknown(error),
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Some(record) = read_service_pid(root)
        && record.pid == run.pid
        && record.started == run.started
        && Path::new(&record.root) == root
    {
        #[cfg(target_os = "linux")]
        return if linux_cmdline_has(run.pid, SERVICE_COMMAND) {
            Validity::Current
        } else {
            Validity::NotCurrent
        };
        #[cfg(target_os = "windows")]
        return Validity::Current;
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let _ = root;
    match manager_main_pid() {
        Ok(Some(pid)) if pid == run.pid => Validity::Current,
        Ok(_) => Validity::NotCurrent,
        Err(error) => Validity::Unknown(error),
    }
}

/// [`run_validity`] is `Current`.
pub(crate) fn run_is_current(root: &Path, run: &RunInfo) -> bool {
    run_validity(root, run) == Validity::Current
}

/// The main process of the supervisor's service as its manager reports it
/// (`Ok(None)`: not loaded or not running; `Err`: the query failed).
pub(crate) fn manager_main_pid() -> std::result::Result<Option<u32>, String> {
    #[cfg(target_os = "linux")]
    {
        let output = crate::systemctl_user_command()
            .args(systemd_main_pid_args())
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|error| format!("systemctl: {error}"))?;
        if !output.status.success() {
            return Err(format!("systemctl show exited with {}", output.status));
        }
        Ok(parse_systemd_main_pid(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }
    #[cfg(target_os = "macos")]
    {
        let uid = crate::command_output(crate::MACOS_ID_COMMAND, &["-u"])
            .map_err(|error| format!("{error:#}"))?;
        let output = std::process::Command::new(crate::macos_launchctl_command())
            .args(["print", &format!("gui/{}/{}", uid.trim(), launchd_label())])
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|error| format!("launchctl: {error}"))?;
        // 113: no such service (not loaded).
        match output.status.code() {
            Some(0) => Ok(parse_launchctl_pid(&String::from_utf8_lossy(
                &output.stdout,
            ))),
            Some(113) => Ok(None),
            _ => Err(format!("launchctl print exited with {}", output.status)),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Ok(None)
}

/// The receipt when it is valid now (its run is the current supervisor).
pub(crate) fn valid_receipt(root: &Path) -> Option<ServiceReceipt> {
    read_receipt(root).filter(|receipt| {
        receipt
            .run
            .as_ref()
            .is_some_and(|run| run_is_current(root, run))
    })
}

// ------------------------------------------------------------------ Judging a write

/// What a command wrote (§2.2).
#[derive(Clone, Debug)]
pub(crate) struct Written {
    /// `I`: the registry instance.
    pub(crate) instance: String,
    /// `R`: the revision written.
    pub(crate) revision: u64,
    /// `N`: the restart value written (restart only).
    pub(crate) restart: u64,
    /// What was known of the running service before the write.
    pub(crate) before: Before,
}

/// The service before a write (`run0`, `G0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Before {
    /// Proven: no supervisor was running.
    NoSupervisor,
    /// A valid receipt named this run and (if it served the environment)
    /// this generation.
    Run { id: String, generation: Option<u64> },
    /// The receipt could not be read or confirmed: nothing can be proven
    /// new against it.
    Unknown,
}

/// The listener a stop must see closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StopListen {
    /// Proven: the environment was not listening.
    NotListening,
    Address(String),
    /// Its address could not be read.
    Unknown,
}

/// The registry as re-read for judging.
#[derive(Clone, Debug)]
pub(crate) enum Reread {
    Read(Registry),
    /// Missing or not readable as a registry.
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    Start(EnvId),
    Restart(EnvId),
    Stop(EnvId),
    StartAll,
    RestartAll,
}

/// What a probe of an environment's listener found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// This environment's proxy (its CA) answered with this profile run id.
    Serving(String),
    NotRunning,
    /// Anything else (another program, no answer, the connection limit).
    Unconfirmed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Keep waiting (unconfirmed at the deadline: exit 3).
    Wait,
    /// A later write changed this environment's `enabled` (exit 4).
    Superseded,
    Succeeded,
    /// The slot failed or is held (exit 1).
    Failed(String),
}

/// Judges the receipt after `written` for `operation`, in the fixed order:
/// not yet valid or not yet seen → superseded → succeeded → failed.
/// Anything missing waits (no evidence is never success). `receipt` is
/// `None` unless it is valid ([`valid_receipt`]); `registry` is the
/// registry re-read now; `probe` asks an address; `version` is this
/// program's.
pub(crate) fn judge(
    operation: Operation,
    written: &Written,
    receipt: Option<&ServiceReceipt>,
    registry: &Reread,
    stop_listen: &StopListen,
    version: &str,
    probe: &dyn Fn(&str) -> Probe,
) -> Verdict {
    // 1. A valid receipt of a healthy registry view that saw our write,
    // and a registry that still is ours.
    let Some(receipt) = receipt else {
        return Verdict::Wait;
    };
    let Some(run) = &receipt.run else {
        return Verdict::Wait;
    };
    if receipt.registry.status != "ok"
        || receipt.registry.reason.is_some()
        || receipt.registry.instance.as_deref() != Some(written.instance.as_str())
        || receipt
            .registry
            .observed_revision
            .is_none_or(|seen| seen < written.revision)
    {
        return Verdict::Wait;
    }
    let Reread::Read(registry) = registry else {
        return Verdict::Wait;
    };
    if registry.instance != written.instance || registry.revision < written.revision {
        return Verdict::Wait;
    }
    let env = match operation {
        Operation::Start(env) | Operation::Restart(env) | Operation::Stop(env) => Some(env),
        Operation::StartAll | Operation::RestartAll => None,
    };
    // 2. Superseded: a later revision set another `enabled`.
    if let Some(env) = env {
        let wrote_enabled = !matches!(operation, Operation::Stop(_));
        let entry = registry.environments.get(&env.to_string());
        if registry.revision > written.revision
            && entry.map(|entry| entry.enabled) != Some(wrote_enabled)
        {
            return Verdict::Superseded;
        }
    }
    // A new run (whole-service restart) or a new generation (restart).
    let newer_than_before = |generation: Option<u64>| match &written.before {
        Before::NoSupervisor => true,
        Before::Run {
            id,
            generation: before,
        } => {
            if *id != run.id {
                true
            } else {
                match (before, generation) {
                    (None, Some(_)) => true,
                    (Some(before), Some(now)) => now > *before,
                    _ => false,
                }
            }
        }
        Before::Unknown => false,
    };
    // 3. Succeeded.
    let Some(env) = env else {
        let renewed = match operation {
            Operation::RestartAll => match &written.before {
                Before::NoSupervisor => true,
                Before::Run { id, .. } => *id != run.id,
                Before::Unknown => false,
            },
            _ => true,
        };
        return if renewed && run.version == version {
            Verdict::Succeeded
        } else {
            Verdict::Wait
        };
    };
    let Some(slot) = receipt.environments.get(&env.to_string()) else {
        return Verdict::Wait;
    };
    let serving = |slot: &EnvReceipt| {
        let (Some(listen), Some(run_id)) = (&slot.listen, &slot.profile_run_id) else {
            return false;
        };
        slot.enabled_seen
            && slot.state == SlotState::Running
            && probe(listen) == Probe::Serving(run_id.clone())
    };
    let succeeded = match operation {
        Operation::Start(_) => serving(slot),
        Operation::Restart(_) => {
            slot.applied_restart >= written.restart
                && newer_than_before(Some(slot.generation))
                && serving(slot)
        }
        Operation::Stop(_) => {
            !slot.enabled_seen
                && slot.state == SlotState::Stopped
                && match stop_listen {
                    StopListen::NotListening => true,
                    StopListen::Address(listen) => probe(listen) == Probe::NotRunning,
                    StopListen::Unknown => false,
                }
        }
        Operation::StartAll | Operation::RestartAll => unreachable!("handled above"),
    };
    if succeeded {
        return Verdict::Succeeded;
    }
    // 4. Failed.
    match slot.state {
        SlotState::Failed | SlotState::Held => Verdict::Failed(
            slot.reason
                .clone()
                .unwrap_or_else(|| reason::START_FAILED.to_string()),
        ),
        _ => Verdict::Wait,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry(entries: &[(&str, bool, u64)]) -> Registry {
        Registry {
            schema: 1,
            instance: "instance-1".to_string(),
            revision: 5,
            environments: entries
                .iter()
                .map(|(id, enabled, restart)| {
                    (
                        id.to_string(),
                        Entry {
                            enabled: *enabled,
                            restart: *restart,
                            origin: None,
                            hold: None,
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn the_registry_is_parsed_strictly() {
        let good = br#"{"schema":1,"instance":"i","revision":3,"environments":{"default":{"enabled":true,"restart":0},"claude-0123456789abcdef01234567":{"enabled":false,"restart":2,"origin":"migrated-unknown","hold":{"pid":7,"started":"ticks:9"}}}}"#;
        let RegistryRead::Ok(parsed) = parse_registry(good) else {
            panic!("{:?}", parse_registry(good));
        };
        assert_eq!(parsed.revision, 3);
        assert_eq!(
            parsed.environments["claude-0123456789abcdef01234567"]
                .hold
                .as_ref()
                .unwrap()
                .pid,
            7
        );
        // Round trip.
        assert_eq!(
            parse_registry(&parsed.to_bytes().unwrap()),
            RegistryRead::Ok(parsed.clone())
        );
        for bad in [
            // unknown fields, at the top and in an entry (no layout field)
            &br#"{"schema":1,"instance":"i","revision":3,"environments":{},"layout":"ready"}"#[..],
            br#"{"schema":1,"instance":"i","revision":3,"environments":{"default":{"enabled":true,"restart":0,"x":1}}}"#,
            // duplicate keys, at the top and among environments
            br#"{"schema":1,"instance":"i","revision":3,"revision":4,"environments":{}}"#,
            br#"{"schema":1,"instance":"i","revision":3,"environments":{"default":{"enabled":true,"restart":0},"default":{"enabled":false,"restart":0}}}"#,
            // overflow and negative counters
            br#"{"schema":1,"instance":"i","revision":18446744073709551616,"environments":{}}"#,
            br#"{"schema":1,"instance":"i","revision":3,"environments":{"default":{"enabled":true,"restart":-1}}}"#,
            br#"{"schema":0,"instance":"i","revision":3,"environments":{}}"#,
            b"not json",
        ] {
            assert!(
                matches!(parse_registry(bad), RegistryRead::Corrupt(_)),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(
            parse_registry(br#"{"schema":2,"whatever":true}"#),
            RegistryRead::FutureSchema(2)
        );
    }

    #[test]
    fn systemd_and_launchd_reports_name_the_main_process() {
        assert_eq!(parse_systemd_main_pid("MainPID=4242\n"), Some(4242));
        assert_eq!(parse_systemd_main_pid("MainPID=0\n"), None);
        assert_eq!(parse_systemd_main_pid(""), None);
        let print = "gui/501/x.service = {\n\tactive count = 1\n\tpath = /x.plist\n\tstate = running\n\tpid = 977\n\tprogram = /bin/aitp\n}\n";
        assert_eq!(parse_launchctl_pid(print), Some(977));
        // Only the top-level field (a nested block's pid is not it).
        let nested =
            "gui/501/x.service = {\n\tstate = waiting\n\tendpoints = {\n\t\tpid = 5\n\t}\n}\n";
        assert_eq!(parse_launchctl_pid(nested), None);
        assert_eq!(
            parse_launchctl_pid("gui/501/x.service = {\n\tstate = waiting\n}\n"),
            None
        );
        assert!(systemd_unit().ends_with("-service.service"));
        // The user manager, never the system one.
        assert_eq!(
            systemd_main_pid_args(),
            ["--user", "show", "-p", "MainPID", &systemd_unit()]
        );
        assert!(launchd_label().ends_with(".service"));
    }

    #[test]
    fn a_running_process_has_a_start_time_and_a_missing_one_has_none() {
        let own = process_start(std::process::id());
        assert!(own.is_some());
        assert_eq!(own, process_start(std::process::id()));
        // No process has this id (above every system's pid limit).
        assert_eq!(process_start(u32::MAX - 1), None);
        #[cfg(target_os = "linux")]
        assert_eq!(process_start_checked(u32::MAX - 1), Ok(None));
    }

    #[test]
    fn a_receipt_is_valid_only_for_the_recorded_running_supervisor() {
        let root = tempfile::tempdir().unwrap();
        let run = RunInfo {
            id: "run".to_string(),
            pid: std::process::id(),
            started: process_start(std::process::id()).unwrap(),
            program: String::new(),
            version: String::new(),
            inputs: Vec::new(),
        };
        // No state file, no manager naming it.
        assert!(!run_is_current(root.path(), &run));
        // A wrong creation time.
        let stale = RunInfo {
            started: "ticks:1".to_string(),
            ..run.clone()
        };
        let record = ServicePid {
            schema: 1,
            pid: run.pid,
            started: run.started.clone(),
            root: root.path().to_string_lossy().into_owned(),
        };
        fs::write(
            service_pid_path(root.path()),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        assert!(!run_is_current(root.path(), &stale));
        // The state file names it, but (Linux) its command line is not the
        // supervisor's: still not valid there.
        #[cfg(target_os = "linux")]
        assert!(!run_is_current(root.path(), &run));
        // Windows: the detached state file and the process identity.
        #[cfg(target_os = "windows")]
        assert!(run_is_current(root.path(), &run));
        // macOS: only launchd's report counts.
        #[cfg(target_os = "macos")]
        assert!(!run_is_current(root.path(), &run));
        // The state file of another root.
        let other = ServicePid {
            root: "/elsewhere".to_string(),
            ..record
        };
        fs::write(
            service_pid_path(root.path()),
            serde_json::to_vec(&other).unwrap(),
        )
        .unwrap();
        assert!(!run_is_current(root.path(), &run));
    }

    const CLAUDE: &str = "claude-0123456789abcdef01234567";

    fn env() -> EnvId {
        EnvId::parse(CLAUDE).unwrap()
    }

    fn receipt(slot: EnvReceipt, revision: u64) -> ServiceReceipt {
        ServiceReceipt {
            schema: 1,
            run: Some(RunInfo {
                id: "run-1".to_string(),
                pid: 1,
                started: String::new(),
                program: String::new(),
                version: "0.3.0".to_string(),
                inputs: Vec::new(),
            }),
            registry: RegistryState {
                instance: Some("instance-1".to_string()),
                observed_revision: Some(revision),
                status: "ok".to_string(),
                reason: None,
            },
            environments: BTreeMap::from([(CLAUDE.to_string(), slot)]),
        }
    }

    fn slot(state: SlotState, enabled_seen: bool, generation: u64) -> EnvReceipt {
        EnvReceipt {
            generation,
            profile_run_id: Some("profile-7".to_string()),
            enabled_seen,
            applied_restart: 1,
            state,
            reason: (state == SlotState::Failed).then(|| reason::PORT_IN_USE.to_string()),
            listen: Some("127.0.0.1:41001".to_string()),
            desktop: DesktopState::None,
            desktop_listen: None,
            since: String::new(),
        }
    }

    fn written(revision: u64) -> Written {
        Written {
            instance: "instance-1".to_string(),
            revision,
            restart: 1,
            before: Before::Run {
                id: "run-1".to_string(),
                generation: Some(4),
            },
        }
    }

    fn now(revision: u64, enabled: bool) -> Reread {
        Reread::Read(Registry {
            revision,
            ..registry(&[(CLAUDE, enabled, 1)])
        })
    }

    fn serving(_: &str) -> Probe {
        Probe::Serving("profile-7".to_string())
    }

    fn not_running(_: &str) -> Probe {
        Probe::NotRunning
    }

    const OLD_LISTEN: &str = "127.0.0.1:41001";

    fn address() -> StopListen {
        StopListen::Address(OLD_LISTEN.to_string())
    }

    /// `judge` with the common arguments.
    fn verdict(
        operation: Operation,
        written: &Written,
        receipt: Option<&ServiceReceipt>,
        registry: &Reread,
        stop_listen: &StopListen,
        probe: &dyn Fn(&str) -> Probe,
    ) -> Verdict {
        judge(
            operation,
            written,
            receipt,
            registry,
            stop_listen,
            "0.3.0",
            probe,
        )
    }

    /// A stop (revision 17) and a start (revision 18) of the same
    /// environment race: the stop never reports success from the start's
    /// later revision, it reports being superseded; the start succeeds.
    #[test]
    fn concurrent_stop_and_start_are_told_apart() {
        let running = receipt(slot(SlotState::Running, true, 5), 18);
        let start = Operation::Start(env());
        let stop = Operation::Stop(env());
        let n = StopListen::NotListening;
        assert_eq!(
            verdict(
                stop,
                &written(17),
                Some(&running),
                &now(18, true),
                &address(),
                &serving
            ),
            Verdict::Superseded
        );
        assert_eq!(
            verdict(
                start,
                &written(18),
                Some(&running),
                &now(18, true),
                &n,
                &serving
            ),
            Verdict::Succeeded
        );
        // The reverse order: the start is superseded by the later stop.
        let stopped = receipt(slot(SlotState::Stopped, false, 5), 18);
        assert_eq!(
            verdict(
                start,
                &written(17),
                Some(&stopped),
                &now(18, false),
                &n,
                &serving
            ),
            Verdict::Superseded
        );
        assert_eq!(
            verdict(
                stop,
                &written(18),
                Some(&stopped),
                &now(18, false),
                &address(),
                &not_running
            ),
            Verdict::Succeeded
        );
        // A stop whose old listener still answers is not done yet.
        assert_eq!(
            verdict(
                stop,
                &written(18),
                Some(&stopped),
                &now(18, false),
                &address(),
                &serving
            ),
            Verdict::Wait
        );
        // Proven not listening before: no probe needed; its address
        // unknown: never proven.
        assert_eq!(
            verdict(
                stop,
                &written(18),
                Some(&stopped),
                &now(18, false),
                &n,
                &serving
            ),
            Verdict::Succeeded
        );
        assert_eq!(
            verdict(
                stop,
                &written(18),
                Some(&stopped),
                &now(18, false),
                &StopListen::Unknown,
                &not_running
            ),
            Verdict::Wait
        );
    }

    /// Missing evidence never succeeds: no valid receipt, a receipt that
    /// has not seen the write, of another registry, or whose registry view
    /// is unhealthy; a registry that cannot be re-read, was replaced, or
    /// went back below the write.
    #[test]
    fn missing_evidence_waits() {
        let running = receipt(slot(SlotState::Running, true, 5), 18);
        let n = StopListen::NotListening;
        for operation in [
            Operation::Start(env()),
            Operation::Stop(env()),
            Operation::Restart(env()),
            Operation::StartAll,
            Operation::RestartAll,
        ] {
            let wait = |receipt: Option<&ServiceReceipt>, registry: &Reread| {
                assert_eq!(
                    verdict(operation, &written(18), receipt, registry, &n, &serving),
                    Verdict::Wait,
                    "{operation:?}"
                );
            };
            wait(None, &now(18, true));
            wait(
                Some(&receipt(slot(SlotState::Running, true, 5), 17)),
                &now(18, true),
            );
            let mut other = running.clone();
            other.registry.instance = Some("instance-0".to_string());
            wait(Some(&other), &now(18, true));
            for why in [
                reason::REVISION_REGRESSED,
                reason::FUTURE_SCHEMA,
                reason::REGISTRY_UNREADABLE,
            ] {
                let mut unhealthy = running.clone();
                unhealthy.registry.status = "error".to_string();
                unhealthy.registry.reason = Some(why.to_string());
                wait(Some(&unhealthy), &now(18, true));
            }
            let mut stopped_run = running.clone();
            stopped_run.run = None;
            wait(Some(&stopped_run), &now(18, true));
            wait(Some(&running), &Reread::Unreadable);
            let Reread::Read(mut replaced) = now(18, true) else {
                unreachable!()
            };
            replaced.instance = "instance-2".to_string();
            wait(Some(&running), &Reread::Read(replaced));
            wait(Some(&running), &now(17, true));
        }
    }

    /// Serving is this slot's profile run, exactly: a receipt without one,
    /// or a proxy answering another run, is not.
    #[test]
    fn serving_needs_the_exact_profile_run() {
        let start = Operation::Start(env());
        let n = StopListen::NotListening;
        let mut without = slot(SlotState::Running, true, 5);
        without.profile_run_id = None;
        assert_eq!(
            verdict(
                start,
                &written(18),
                Some(&receipt(without, 18)),
                &now(18, true),
                &n,
                &serving
            ),
            Verdict::Wait
        );
        let running = receipt(slot(SlotState::Running, true, 5), 18);
        for probe in [
            Probe::Serving("profile-other".to_string()),
            Probe::NotRunning,
            Probe::Unconfirmed,
        ] {
            assert_eq!(
                verdict(
                    start,
                    &written(18),
                    Some(&running),
                    &now(18, true),
                    &n,
                    &|_| probe.clone()
                ),
                Verdict::Wait
            );
        }
    }

    #[test]
    fn a_restart_needs_a_new_generation_within_the_same_run() {
        let restart = Operation::Restart(env());
        let n = StopListen::NotListening;
        // Same run, same generation as before the write: not yet.
        let same = receipt(slot(SlotState::Running, true, 4), 18);
        assert_eq!(
            verdict(
                restart,
                &written(18),
                Some(&same),
                &now(18, true),
                &n,
                &serving
            ),
            Verdict::Wait
        );
        let newer = receipt(slot(SlotState::Running, true, 5), 18);
        assert_eq!(
            verdict(
                restart,
                &written(18),
                Some(&newer),
                &now(18, true),
                &n,
                &serving
            ),
            Verdict::Succeeded
        );
        // Another supervisor run: any running generation is new.
        let mut other_run = receipt(slot(SlotState::Running, true, 1), 18);
        other_run.run.as_mut().unwrap().id = "run-2".to_string();
        assert_eq!(
            verdict(
                restart,
                &written(18),
                Some(&other_run),
                &now(18, true),
                &n,
                &serving
            ),
            Verdict::Succeeded
        );
        // Proven: no supervisor before. Unknown before: never proven new.
        let mut proven = written(18);
        proven.before = Before::NoSupervisor;
        assert_eq!(
            verdict(restart, &proven, Some(&same), &now(18, true), &n, &serving),
            Verdict::Succeeded
        );
        let mut unknown = written(18);
        unknown.before = Before::Unknown;
        assert_eq!(
            verdict(
                restart,
                &unknown,
                Some(&other_run),
                &now(18, true),
                &n,
                &serving
            ),
            Verdict::Wait
        );
        // The environment had no generation in that run: any is new.
        let mut first = written(18);
        first.before = Before::Run {
            id: "run-1".to_string(),
            generation: None,
        };
        assert_eq!(
            verdict(restart, &first, Some(&same), &now(18, true), &n, &serving),
            Verdict::Succeeded
        );
        // The restart value not applied yet.
        let mut lower = written(18);
        lower.restart = 2;
        assert_eq!(
            verdict(restart, &lower, Some(&newer), &now(18, true), &n, &serving),
            Verdict::Wait
        );
        // Superseded by a later stop.
        assert_eq!(
            verdict(
                restart,
                &written(18),
                Some(&newer),
                &now(19, false),
                &n,
                &serving
            ),
            Verdict::Superseded
        );
    }

    #[test]
    fn a_failed_or_held_slot_fails_the_command() {
        let failed = receipt(slot(SlotState::Failed, true, 5), 18);
        assert_eq!(
            verdict(
                Operation::Start(env()),
                &written(18),
                Some(&failed),
                &now(18, true),
                &StopListen::NotListening,
                &not_running
            ),
            Verdict::Failed(reason::PORT_IN_USE.to_string())
        );
        let held = receipt(slot(SlotState::Held, true, 5), 18);
        assert_eq!(
            verdict(
                Operation::Start(env()),
                &written(18),
                Some(&held),
                &now(18, true),
                &StopListen::NotListening,
                &not_running
            ),
            Verdict::Failed(reason::START_FAILED.to_string())
        );
    }

    #[test]
    fn whole_service_restart_needs_a_new_run_of_this_version() {
        let running = receipt(slot(SlotState::Running, true, 5), 18);
        let n = StopListen::NotListening;
        let all = Operation::RestartAll;
        assert_eq!(
            verdict(
                all,
                &written(18),
                Some(&running),
                &now(18, true),
                &n,
                &serving
            ),
            Verdict::Wait
        );
        let mut renewed = running.clone();
        renewed.run.as_mut().unwrap().id = "run-2".to_string();
        assert_eq!(
            verdict(
                all,
                &written(18),
                Some(&renewed),
                &now(18, true),
                &n,
                &serving
            ),
            Verdict::Succeeded
        );
        let mut unknown = written(18);
        unknown.before = Before::Unknown;
        assert_eq!(
            verdict(all, &unknown, Some(&renewed), &now(18, true), &n, &serving),
            Verdict::Wait
        );
        assert_eq!(
            judge(
                Operation::StartAll,
                &written(18),
                Some(&running),
                &now(18, true),
                &n,
                "0.3.1",
                &serving
            ),
            Verdict::Wait
        );
    }
}
