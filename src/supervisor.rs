//! The single background service (`__service`, §3.3 of the single-service
//! design): one process serving every registered environment, each in its
//! own slot with its own listener, CA, state and provider runtime. A slot
//! runs one generation at a time; a failed slot affects no other.
//!
//! Threads: the control layer (registry polling, receipt writes, signals,
//! exit) runs on this process's main thread in a single-threaded runtime of
//! its own; the environments run on a separate multi-threaded runtime, so
//! an environment exhausting its workers or blocking pool never delays the
//! control layer.
//!
//! Used by `ServiceTopology::Single` only. No command starts it yet; the
//! service definitions and the commands that write the registry come with
//! the migration (a later change).
use crate::brand::BRAND;
use crate::env_context::EnvContext;
use crate::env_identity::{EnvId, EnvIdentity, FamilyKey, ProductDir, Verified};
use crate::local_proxy::generation::{
    self, Desktop, EnvShared, GenStatus, GenerationSpec, ManagedSet, Phase, Retire, StatusCell,
};
use crate::service_registry::{
    self as registry, DesktopState, EnvReceipt, Registry, RegistryRead, RegistryState, RunInfo,
    ServicePid, ServiceReceipt, SlotState, reason,
};
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The control loop's tick.
const TICK: Duration = Duration::from_millis(250);
/// The registry's metadata is compared this often…
const METADATA_INTERVAL: Duration = Duration::from_secs(1);
/// …and it is read in full (with the slots' directories checked) at least
/// this often.
const FULL_INTERVAL: Duration = Duration::from_secs(5);
/// A failed slot retries after 2 s, doubling up to 60 s.
const BACKOFF_FIRST: Duration = Duration::from_secs(2);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// The whole service stops within this (all slots in parallel); the
/// connection grace (5 s) is inside it, the service manager's stop timeout
/// (10 s) outside.
pub(crate) const STOP_BUDGET: Duration = Duration::from_secs(8);

/// `__service [--detached]`.
pub(crate) fn run(args: &[String]) -> Result<()> {
    let detached = match args {
        [] => false,
        [flag] if flag == "--detached" => true,
        _ => bail!(
            "usage: {} {} [--detached]",
            BRAND.binary_name,
            registry::SERVICE_COMMAND
        ),
    };
    let (home, root) = crate::environment_scope::layout()?;
    // The service root is never an environment directory (a home variable
    // left pointing at one).
    if root
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == "environments")
        && root
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(EnvId::parse)
            .is_some()
    {
        bail!(
            "{} names an environment directory, not a program root; the service is not started",
            root.display()
        );
    }
    // Only a root that switched to the single service has a registry.
    if registry::read_registry(&root) == RegistryRead::Missing {
        bail!(
            "{} has no {}: this root still uses one service per environment; run `{} migrate`",
            root.display(),
            registry::REGISTRY_FILENAME,
            BRAND.binary_name
        );
    }
    let Some(lock) = registry::try_lock_supervisor(&root)? else {
        bail!(
            "another {} service of {} is running",
            BRAND.product_name,
            root.display()
        );
    };
    raise_open_file_limit();
    let started = registry::process_start(std::process::id())
        .context("cannot read this process's start time")?;
    if detached {
        let record = ServicePid {
            schema: registry::SCHEMA,
            pid: std::process::id(),
            started: started.clone(),
            root: root.to_string_lossy().into_owned(),
        };
        crate::private_file::write(
            &registry::service_pid_path(&root),
            &serde_json::to_vec(&record)?,
        )?;
    }
    let run = RunInfo {
        id: uuid::Uuid::new_v4().to_string(),
        pid: std::process::id(),
        started,
        program: std::env::current_exe()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default(),
        version: crate::runtime::version().to_string(),
        inputs: generation::process_inputs(),
    };
    let control = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start the control runtime")?;
    let mut supervisor = Supervisor::new(root.clone(), home, run)?;
    log(&format!(
        "started for {} (version {})",
        root.display(),
        crate::runtime::version()
    ));
    // One stop budget from the signal on: the slots, the runtime, the
    // trace, the receipt, the state file and the lock.
    let deadline = control.block_on(supervisor.serve(shutdown_signal()));
    supervisor.finish(deadline);
    if detached
        && registry::read_service_pid(&root).is_some_and(|record| record.pid == std::process::id())
    {
        let _ = std::fs::remove_file(registry::service_pid_path(&root));
    }
    drop(lock);
    log("stopped");
    Ok(())
}

fn log(message: &str) {
    eprintln!("[{}] [service] {message}", chrono::Utc::now().to_rfc3339());
}

fn env_log(id: &str, message: &str) {
    eprintln!("[{}] [env={id}] {message}", chrono::Utc::now().to_rfc3339());
}

/// SIGTERM and Ctrl-C take the same path.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = terminate.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(error) => {
                log(&format!("cannot listen for SIGTERM: {error}"));
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// The soft limit of open files up to the hard one (a failure is logged).
fn raise_open_file_limit() {
    #[cfg(unix)]
    {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit/setrlimit with a valid pointer.
        unsafe {
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                log("cannot read the open file limit");
                return;
            }
            if limit.rlim_cur < limit.rlim_max {
                let raised = libc::rlimit {
                    rlim_cur: limit.rlim_max,
                    rlim_max: limit.rlim_max,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) != 0 {
                    log("cannot raise the open file limit");
                }
            }
        }
    }
}

// ------------------------------------------------------------------ Slots

/// One generation the slot started and has not seen end.
struct Gen {
    number: u64,
    retire: Arc<Retire>,
    status: StatusCell,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Gen {
    fn status(&self) -> GenStatus {
        self.status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

/// One environment's place in the service.
struct Slot {
    shared: Arc<EnvShared>,
    /// The last generation number used.
    generation: u64,
    /// The generation starting or serving now.
    current: Option<Gen>,
    /// Retired generations still finishing.
    draining: Vec<Gen>,
    /// The registry's `restart` the current generation was started for.
    applied_restart: u64,
    enabled_seen: bool,
    /// The settled state when no generation is current.
    state: SlotState,
    reason: Option<String>,
    since: String,
    /// What the last generation reported (listen, Desktop, profile run).
    last: GenStatus,
    failures: u32,
    retry_at: Option<Instant>,
    /// `config.json` could not be read at the last check (the generation
    /// keeps running until restarted).
    config_unreadable: bool,
    /// The current generation's phase when last seen (`since` follows it).
    seen_phase: Option<Phase>,
}

impl Slot {
    fn new(shared: Arc<EnvShared>) -> Self {
        Self {
            shared,
            generation: 0,
            current: None,
            draining: Vec::new(),
            applied_restart: 0,
            enabled_seen: false,
            state: SlotState::Stopped,
            reason: None,
            since: now(),
            last: GenStatus::starting(),
            failures: 0,
            retry_at: None,
            config_unreadable: false,
            seen_phase: None,
        }
    }

    fn settle(&mut self, state: SlotState, reason: Option<&str>) {
        let reason = reason.map(str::to_string);
        if self.state != state || self.reason != reason {
            self.state = state;
            self.reason = reason;
            self.since = now();
        }
    }

    /// Retires the current generation (it keeps draining).
    fn retire_current(&mut self) {
        if let Some(current) = self.current.take() {
            current.retire.retire();
            self.last = current.status();
            self.draining.push(current);
        }
    }

    /// Whether a new generation may start: every retired one ended (its
    /// writer lock, Desktop writes and connections are all done).
    fn handoff_ready(&self) -> bool {
        self.draining.iter().all(|old| old.task.is_finished())
    }

    fn backoff(&self) -> Duration {
        let shift = self.failures.saturating_sub(1).min(5);
        (BACKOFF_FIRST * (1 << shift)).min(BACKOFF_MAX)
    }

    /// The receipt state of this slot now.
    fn receipt(&self) -> EnvReceipt {
        let (state, reason, status) = match &self.current {
            Some(current) => {
                let status = current.status();
                let state = match status.phase {
                    Phase::Running => SlotState::Running,
                    _ => SlotState::Starting,
                };
                let reason = if self.config_unreadable {
                    Some(reason::CONFIG_UNREADABLE.to_string())
                } else {
                    status.reason.clone()
                };
                (state, reason, status)
            }
            None if self.draining.iter().any(|old| old.status().stuck) => (
                SlotState::Failed,
                Some(reason::DRAINING_STUCK.to_string()),
                self.last.clone(),
            ),
            None if !self.draining.is_empty() => {
                (SlotState::Draining, self.reason.clone(), self.last.clone())
            }
            None => (self.state, self.reason.clone(), self.last.clone()),
        };
        let running = matches!(state, SlotState::Running | SlotState::Starting);
        EnvReceipt {
            generation: self.generation,
            profile_run_id: status.profile_run_id.clone(),
            enabled_seen: self.enabled_seen,
            applied_restart: self.applied_restart,
            state,
            reason,
            listen: status.listen.clone().filter(|_| running),
            desktop: match (running, status.desktop) {
                (true, Desktop::Ok) => DesktopState::Ok,
                (true, Desktop::Degraded) => DesktopState::Degraded,
                _ => DesktopState::None,
            },
            desktop_listen: status.desktop_listen.clone().filter(|_| running),
            since: self.since.clone(),
        }
    }
}

fn now() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

// ------------------------------------------------------------------ Supervisor

/// The registry as last accepted, and how the latest read went.
struct Observed {
    registry: Option<Registry>,
    status: Option<&'static str>,
    stamp: Option<Stamp>,
    last_full: Option<Instant>,
    last_metadata: Option<Instant>,
    /// The slots' directories, identities and the receipt on disk.
    last_slot_check: Option<Instant>,
    /// The registry went back (same instance, lower revision, or the same
    /// revision with other content): ignored until this run ends.
    regressed: bool,
}

/// What a registry read changed.
#[derive(Clone, Copy, Default)]
struct Change {
    revision: bool,
    instance: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl Stamp {
    fn read(path: &Path) -> Option<Self> {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        Some(Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            inode: {
                use std::os::unix::fs::MetadataExt;
                (
                    metadata.dev(),
                    metadata.ino(),
                    metadata.ctime(),
                    metadata.ctime_nsec(),
                )
            },
        })
    }
}

pub(crate) struct Supervisor {
    root: PathBuf,
    home: PathBuf,
    run: RunInfo,
    observed: Observed,
    slots: BTreeMap<EnvId, Slot>,
    /// Registry keys that are not environment ids (listed once in the log).
    unknown: std::collections::BTreeSet<String>,
    environments: tokio::runtime::Runtime,
    written: Option<ServiceReceipt>,
    /// Tests: the connection limit of new slots.
    connection_limit: usize,
}

impl Supervisor {
    pub(crate) fn new(root: PathBuf, home: PathBuf, run: RunInfo) -> Result<Self> {
        let environments = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name(format!("{}-env", BRAND.binary_name))
            .build()
            .context("failed to start the environment runtime")?;
        Ok(Self {
            root,
            home,
            run,
            observed: Observed {
                registry: None,
                status: None,
                stamp: None,
                last_full: None,
                last_metadata: None,
                last_slot_check: None,
                regressed: false,
            },
            slots: BTreeMap::new(),
            unknown: Default::default(),
            environments,
            written: None,
            connection_limit: generation::CONNECTION_LIMIT,
        })
    }

    /// Runs until `shutdown` completes, then stops every slot; the stop
    /// budget's deadline (for [`Self::finish`]).
    pub(crate) async fn serve(
        &mut self,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Instant {
        let mut shutdown = std::pin::pin!(shutdown);
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                _ = ticker.tick() => self.step(),
            }
        }
        let deadline = Instant::now() + STOP_BUDGET;
        self.stop_all(deadline).await;
        deadline
    }

    /// One control step: observe the registry, reconcile the slots, write
    /// the receipt when it changed.
    pub(crate) fn step(&mut self) {
        let now = Instant::now();
        let full_due = self
            .observed
            .last_full
            .is_none_or(|last| now.duration_since(last) >= FULL_INTERVAL);
        let metadata_due = self
            .observed
            .last_metadata
            .is_none_or(|last| now.duration_since(last) >= METADATA_INTERVAL);
        let mut change = Change::default();
        if full_due || metadata_due {
            self.observed.last_metadata = Some(now);
            let stamp = Stamp::read(&registry::registry_path(&self.root));
            if full_due || stamp != self.observed.stamp {
                self.observed.last_full = Some(now);
                self.observed.stamp = stamp;
                change = self.observe_registry();
            }
        }
        let slot_check = self
            .observed
            .last_slot_check
            .is_none_or(|last| now.duration_since(last) >= FULL_INTERVAL);
        if slot_check {
            self.observed.last_slot_check = Some(now);
            // The receipt on disk is what commands read: rewritten when it
            // is missing, damaged or not ours.
            if registry::read_receipt(&self.root) != self.written {
                self.written = None;
            }
        }
        self.reconcile(change, slot_check);
        self.write_receipt();
    }

    /// Reads the registry; what an accepted read changed.
    fn observe_registry(&mut self) -> Change {
        if self.observed.regressed {
            return Change::default();
        }
        match registry::read_registry(&self.root) {
            RegistryRead::Ok(read) => {
                if let Some(previous) = &self.observed.registry
                    && previous.instance == read.instance
                    && (read.revision < previous.revision
                        || (read.revision == previous.revision && read != *previous))
                {
                    log(&format!(
                        "{} went back (revision {} after {}, or other content at the same revision); keeping the current state until the service restarts",
                        registry::REGISTRY_FILENAME,
                        read.revision,
                        previous.revision
                    ));
                    self.observed.regressed = true;
                    self.observed.status = Some(reason::REVISION_REGRESSED);
                    return Change::default();
                }
                let change = match &self.observed.registry {
                    None => Change {
                        revision: true,
                        instance: false,
                    },
                    Some(previous) => Change {
                        revision: previous.instance != read.instance
                            || previous.revision != read.revision,
                        instance: previous.instance != read.instance,
                    },
                };
                self.observed.registry = Some(read);
                self.observed.status = None;
                change
            }
            RegistryRead::FutureSchema(schema) => {
                if self.observed.status != Some(reason::FUTURE_SCHEMA) {
                    log(&format!(
                        "{} has schema {schema}, newer than this version reads",
                        registry::REGISTRY_FILENAME
                    ));
                }
                self.observed.status = Some(reason::FUTURE_SCHEMA);
                Change::default()
            }
            other => {
                if self.observed.status != Some(reason::REGISTRY_UNREADABLE) {
                    log(&format!(
                        "{} cannot be read ({other:?}); keeping the last good state",
                        registry::REGISTRY_FILENAME
                    ));
                }
                self.observed.status = Some(reason::REGISTRY_UNREADABLE);
                Change::default()
            }
        }
    }

    fn reconcile(&mut self, change: Change, slot_check: bool) {
        let entries = self
            .observed
            .registry
            .as_ref()
            .map(|registry| registry.environments.clone())
            .unwrap_or_default();
        for key in entries.keys() {
            match EnvId::parse(key) {
                Some(id) => {
                    let limit = self.connection_limit;
                    self.slots
                        .entry(id)
                        .or_insert_with(|| Slot::new(EnvShared::with_limit(limit)));
                }
                None => {
                    if self.unknown.insert(key.clone()) {
                        log(&format!("{key:?} is not an environment; it is not started"));
                    }
                }
            }
        }
        let ids = self.slots.keys().copied().collect::<Vec<_>>();
        for id in ids {
            let entry = entries.get(&id.to_string()).cloned();
            self.reconcile_slot(id, entry.as_ref(), change, slot_check);
        }
    }

    fn reconcile_slot(
        &mut self,
        id: EnvId,
        entry: Option<&registry::Entry>,
        change: Change,
        slot_check: bool,
    ) {
        let key = id.to_string();
        let root = self.root.clone();
        let home = self.home.clone();
        let slot = self.slots.get_mut(&id).expect("slot exists");
        // Generations that ended.
        slot.draining.retain(|old| !old.task.is_finished());
        if slot
            .current
            .as_ref()
            .is_some_and(|current| current.task.is_finished())
        {
            let ended = slot.current.take().expect("checked above");
            slot.last = ended.status();
            let outcome = match futures_util::FutureExt::now_or_never(ended.task) {
                Some(Ok(result)) => result,
                Some(Err(error)) => Err(anyhow::anyhow!("the generation panicked: {error}")),
                None => Err(anyhow::anyhow!("the generation ended without a result")),
            };
            let failure = match outcome {
                Ok(()) => reason::START_FAILED,
                Err(error) => {
                    env_log(
                        &key,
                        &format!("generation {} failed: {error:#}", ended.number),
                    );
                    generation::failure_reason(&error)
                }
            };
            slot.failures = slot.failures.saturating_add(1);
            slot.retry_at = Some(Instant::now() + slot.backoff());
            slot.settle(SlotState::Failed, Some(failure));
        }
        let phase = slot.current.as_ref().map(|current| current.status().phase);
        if phase == Some(Phase::Running) {
            slot.failures = 0;
        }
        if phase != slot.seen_phase {
            slot.seen_phase = phase;
            slot.since = now();
        }
        slot.enabled_seen = entry.is_some_and(|entry| entry.enabled);
        // What the registry wants.
        let wanted = match entry {
            None => Err((SlotState::Stopped, Some(reason::UNREGISTERED))),
            Some(entry) if entry.hold.is_some() => Err((SlotState::Held, None)),
            Some(entry) if !entry.enabled => Err((SlotState::Stopped, None)),
            Some(entry) => Ok(entry.restart),
        };
        let restart = match wanted {
            Err((state, why)) => {
                slot.retire_current();
                slot.settle(state, why);
                slot.retry_at = None;
                slot.failures = 0;
                slot.config_unreadable = false;
                return;
            }
            Ok(restart) => restart,
        };
        if let EnvId::Named { family, .. } = id
            && !family.supported()
        {
            slot.settle(SlotState::Failed, Some(reason::UNSUPPORTED_FAMILY));
            return;
        }
        let config = id.dir(&root).join(crate::CONFIG_FILENAME.get());
        // Restart counts of another registry are not comparable: the new
        // registry's value is this generation's baseline.
        if change.instance && slot.current.is_some() {
            slot.applied_restart = restart;
        }
        if slot.current.is_some() {
            if restart > slot.applied_restart {
                env_log(&key, "restart requested");
                slot.retire_current();
                slot.retry_at = None;
                slot.failures = 0;
            } else if slot_check {
                // The identity, the directory and its config.json,
                // read-only: an environment that is no longer confirmed
                // (record changed, a link, another owner) or was removed
                // stops; a damaged config keeps the generation running
                // until a restart.
                let identity = EnvIdentity::verify(&root, &home, id);
                if identity.verified != Verified::Confirmed {
                    env_log(
                        &key,
                        &format!(
                            "its identity is no longer confirmed ({:?}); stopping",
                            identity.verified
                        ),
                    );
                    slot.retire_current();
                    let why = if identity.verified == Verified::Missing {
                        reason::MISSING
                    } else {
                        reason::IDENTITY_UNCONFIRMED
                    };
                    slot.settle(SlotState::Failed, Some(why));
                    slot.retry_at = Some(Instant::now() + FULL_INTERVAL);
                    return;
                }
                match crate::app_config::read_app_config_at_if_present(&config) {
                    Ok(Some(_)) => slot.config_unreadable = false,
                    Ok(None) => {
                        env_log(&key, "its directory or config.json is gone; stopping");
                        slot.retire_current();
                        slot.settle(SlotState::Failed, Some(reason::MISSING));
                        slot.retry_at = Some(Instant::now() + FULL_INTERVAL);
                        return;
                    }
                    Err(_) => slot.config_unreadable = true,
                }
            }
        }
        if slot.current.is_some() {
            return;
        }
        if change.revision {
            slot.retry_at = None;
        }
        if slot.retry_at.is_some_and(|at| Instant::now() < at) || !slot.handoff_ready() {
            return;
        }
        // Missing and unreadable are different failures.
        let unusable = match std::fs::symlink_metadata(&config) {
            Ok(metadata) if metadata.is_file() => None,
            Ok(_) => Some(reason::CONFIG_UNREADABLE),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(reason::MISSING),
            Err(_) => Some(reason::CONFIG_UNREADABLE),
        };
        if let Some(why) = unusable {
            slot.settle(SlotState::Failed, Some(why));
            slot.retry_at = Some(Instant::now() + FULL_INTERVAL);
            return;
        }
        slot.config_unreadable = false;
        slot.applied_restart = restart;
        self.start_slot(id);
    }

    /// Starts the next generation of `id`'s slot.
    fn start_slot(&mut self, id: EnvId) {
        let others = self
            .observed
            .registry
            .as_ref()
            .map(|registry| {
                registry
                    .environments
                    .keys()
                    .filter_map(|key| EnvId::parse(key))
                    .filter(|other| *other != id)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        // What the other environments' running generations serve with now
        // (never an earlier generation's).
        let known = others
            .iter()
            .map(|other| {
                let serving = self
                    .slots
                    .get(other)
                    .and_then(|slot| slot.current.as_ref())
                    .map(Gen::status)
                    .filter(|status| status.phase == Phase::Running)
                    .and_then(|status| Some((status.listen?, status.ca_pem?)));
                (*other, serving)
            })
            .collect::<Vec<_>>();
        let slot = self.slots.get_mut(&id).expect("slot exists");
        slot.generation += 1;
        let number = slot.generation;
        slot.shared
            .current_generation
            .store(number, std::sync::atomic::Ordering::SeqCst);
        let retire = Retire::new();
        let status: StatusCell = Arc::new(Mutex::new(GenStatus::starting()));
        let prepared = Prepare {
            root: self.root.clone(),
            home: self.home.clone(),
            id,
            others: known,
            retire: Arc::clone(&retire),
        };
        let spec_parts = (
            Arc::clone(&slot.shared),
            Arc::clone(&retire),
            Arc::clone(&status),
        );
        let tag: Arc<str> = Arc::from(id.to_string());
        let task =
            self.environments
                .spawn(generation::with_log_tag(Arc::clone(&tag), async move {
                    let (shared, retire, status) = spec_parts;
                    // Blocking work, off the control thread (one start per slot
                    // at a time).
                    let ready = generation::spawn_blocking_env(move || prepared.prepare())
                        .await
                        .map_err(|error| anyhow::anyhow!("the start failed: {error}"))??;
                    // Retired while starting: nothing more is done.
                    let Some(ready) = ready else {
                        return Ok(());
                    };
                    generation::serve(GenerationSpec {
                        cfg: ready.cfg,
                        profiles: ready.profiles,
                        env: ready.env,
                        managed: ready.managed,
                        reserved_ports: ready.reserved_ports,
                        shared,
                        generation: number,
                        retire,
                        status,
                    })
                    .await
                }));
        env_log(&tag, &format!("starting generation {number}"));
        slot.current = Some(Gen {
            number,
            retire,
            status,
            task,
        });
    }

    fn write_receipt(&mut self) {
        let registry_state = RegistryState {
            instance: self
                .observed
                .registry
                .as_ref()
                .map(|registry| registry.instance.clone()),
            observed_revision: self
                .observed
                .registry
                .as_ref()
                .map(|registry| registry.revision),
            status: if self.observed.status.is_some() {
                "error"
            } else {
                "ok"
            }
            .to_string(),
            reason: self.observed.status.map(str::to_string),
        };
        let receipt = ServiceReceipt {
            schema: registry::SCHEMA,
            run: Some(self.run.clone()),
            registry: registry_state,
            environments: self
                .slots
                .iter()
                .map(|(id, slot)| (id.to_string(), slot.receipt()))
                .collect(),
        };
        if self.written.as_ref() == Some(&receipt) {
            return;
        }
        match registry::write_receipt(&self.root, &receipt) {
            Ok(()) => self.written = Some(receipt),
            Err(error) => log(&format!("cannot write the receipt: {error:#}")),
        }
    }

    /// Retires every slot in parallel and waits (until `deadline`) for
    /// their generations to end.
    async fn stop_all(&mut self, deadline: Instant) {
        let deadline = tokio::time::Instant::from_std(deadline);
        let mut tasks = Vec::new();
        for slot in self.slots.values_mut() {
            slot.retire_current();
            tasks.append(&mut slot.draining);
        }
        // The environments' runtime is driven by its own threads; this
        // thread only waits.
        for task in &tasks {
            while !task.task.is_finished() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        for task in tasks {
            if !task.task.is_finished() {
                task.task.abort();
            }
        }
    }

    /// After `serve`: the environments' runtime is shut down, and the
    /// receipt no longer names a run.
    /// Everything within `deadline` (the waits shrink to what is left).
    pub(crate) fn finish(self, deadline: Instant) {
        let Self {
            root,
            environments,
            observed,
            slots,
            ..
        } = self;
        // A little is kept for the receipt and the state file.
        let reserve = Duration::from_millis(300);
        environments.shutdown_timeout(
            deadline
                .saturating_duration_since(Instant::now())
                .saturating_sub(reserve),
        );
        if let Some(dropped) = generation::flush_trace(deadline - reserve)
            && dropped > 0
        {
            log(&format!(
                "{dropped} trace records were dropped (the queue was full)"
            ));
        }
        let receipt = ServiceReceipt {
            schema: registry::SCHEMA,
            run: None,
            registry: RegistryState {
                instance: observed.registry.as_ref().map(|r| r.instance.clone()),
                observed_revision: observed.registry.as_ref().map(|r| r.revision),
                status: "ok".to_string(),
                reason: None,
            },
            environments: slots
                .keys()
                .map(|id| {
                    (
                        id.to_string(),
                        EnvReceipt {
                            generation: 0,
                            profile_run_id: None,
                            enabled_seen: false,
                            applied_restart: 0,
                            state: SlotState::Stopped,
                            reason: None,
                            listen: None,
                            desktop: DesktopState::None,
                            desktop_listen: None,
                            since: now(),
                        },
                    )
                })
                .collect(),
        };
        if let Err(error) = registry::write_receipt(&root, &receipt) {
            log(&format!("cannot clear the receipt: {error:#}"));
        }
    }
}

// ------------------------------------------------------------------ Starting a generation

/// The blocking start of one generation, on the environments' blocking
/// pool: verify the environment, read its configuration and CA, recover
/// and load its provider store, run the startup migrations, and snapshot
/// the other managed environments.
struct Prepare {
    root: PathBuf,
    home: PathBuf,
    id: EnvId,
    /// The other registered environments, with the listener and CA their
    /// running generation serves with now (if any).
    others: Vec<(EnvId, Option<(String, String)>)>,
    /// This generation's retirement: nothing with an effect is done once
    /// it is retired.
    retire: Arc<Retire>,
}

struct Ready {
    cfg: crate::local_proxy::Config,
    profiles: Option<crate::provider_profiles::ProfileRuntime>,
    env: Arc<EnvContext>,
    managed: ManagedSet,
    reserved_ports: Option<Vec<u16>>,
}

fn start_failure(reason: &'static str, error: anyhow::Error) -> anyhow::Error {
    generation::start_failure(reason, error)
}

impl Prepare {
    /// `Ok(None)`: retired before it finished (nothing more was done).
    fn prepare(self) -> Result<Option<Ready>> {
        if self.retire.is_retired() {
            return Ok(None);
        }
        let identity = EnvIdentity::verify(&self.root, &self.home, self.id);
        if identity.verified != Verified::Confirmed {
            return Err(start_failure(
                reason::IDENTITY_UNCONFIRMED,
                anyhow::anyhow!("environment {} is {:?}", self.id, identity.verified),
            ));
        }
        for (family, state) in &identity.product_dirs {
            if let ProductDir::Unusable(why) = state {
                env_log(
                    &self.id.to_string(),
                    &format!("{} is not served: {why}", family.name()),
                );
            }
        }
        let claude = matches!(identity.product_dir(FamilyKey::Claude), ProductDir::Dir(_));
        let codex = matches!(identity.product_dir(FamilyKey::Codex), ProductDir::Dir(_));
        let env = EnvContext::registered(self.root.clone(), identity);
        if self.retire.is_retired() {
            return Ok(None);
        }
        // As the foreground start: store recovery comes first.
        let retire = Arc::clone(&self.retire);
        let startup = (crate::policy().claude_routing == crate::ClaudeRouting::Store)
            .then(|| crate::provider_cli::proxy_startup_until(&env, &|| retire.is_retired()));
        if self.retire.is_retired() {
            return Ok(None);
        }
        let cfg = env
            .read_app_config()
            .map_err(|error| start_failure(reason::CONFIG_UNREADABLE, error))?;
        let (ca_cert_pem, ca_key_pem) = crate::read_runtime_ca(&cfg)
            .map_err(|error| start_failure(reason::CONFIG_UNREADABLE, error))?;
        if self.retire.is_retired() {
            return Ok(None);
        }
        if claude
            && let Err(error) = crate::claude_settings::migrate_legacy_claude_no_proxy_for_instance(
                &env,
                &cfg.listen,
            )
        {
            env_log(
                &self.id.to_string(),
                &format!("warning: could not update Claude no_proxy: {error:#}"),
            );
        }
        if cfg!(target_os = "linux")
            && codex
            && let Err(error) = crate::migrate_legacy_codex_system_proxy_for_instance(&env, &cfg)
        {
            env_log(
                &self.id.to_string(),
                &format!("warning: could not update Codex respect_system_proxy: {error:#}"),
            );
        }
        if self.retire.is_retired() {
            return Ok(None);
        }
        let (cfg, profiles) = match startup {
            Some(startup) => {
                let cfg = env
                    .read_app_config()
                    .map_err(|error| start_failure(reason::CONFIG_UNREADABLE, error))?;
                let profiles = startup
                    .context("provider store: the proxy cannot start without its store directory")?
                    .into_runtime(cfg.providers.claude.as_ref());
                (cfg, Some(profiles))
            }
            None => (cfg, None),
        };
        let (managed, reserved_ports) = self.managed();
        let route =
            |credential: &crate::app_config::ProviderCredential| crate::local_proxy::RouteConfig {
                base_url: credential.base_url.clone(),
                api_key: credential.api_key.clone(),
            };
        let proxy = crate::local_proxy::Config {
            claude: cfg.providers.claude.as_ref().map(route),
            codex: cfg.providers.codex.as_ref().map(route),
            listen: cfg.listen,
            base_url: cfg.base_url,
            api_key: cfg.api_key,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: cfg.chatgpt_chat_passthrough,
            desktop_browser_use: cfg.desktop_browser_use,
            gateway_state_dir: env.gateway_state_dir(),
            desktop_config_root: env.desktop_config_root()?,
            upstream_proxy: cfg.upstream_proxy,
        };
        Ok(Some(Ready {
            cfg: proxy,
            profiles,
            env,
            managed,
            reserved_ports,
        }))
    }

    /// The other registered environments' listeners and CAs (their
    /// configuration, and what their running generation served with), and
    /// every configured main port under the root (registered or not;
    /// `None` when not all could be read).
    fn managed(&self) -> (ManagedSet, Option<Vec<u16>>) {
        let mut managed = ManagedSet {
            env_tag: self.id.to_string(),
            complete: true,
            ..ManagedSet::default()
        };
        let add_ca = |managed: &mut ManagedSet, pem: String| {
            if ca_parses(&pem) {
                managed.ca_pems.push(pem);
                true
            } else {
                false
            }
        };
        // Complete only when every other environment's configuration names
        // a listener and a CA that parses; a running generation's listener
        // and CA are added (they may differ from a changed configuration)
        // but never make an unknown configuration known.
        for (other, serving) in &self.others {
            let path = other.dir(&self.root).join(crate::CONFIG_FILENAME.get());
            let config = crate::app_config::read_app_config_at_if_present(&path)
                .ok()
                .flatten();
            let mut known = false;
            if let Some(config) = &config {
                let listen = config.listen.parse().ok();
                if let Some(address) = listen {
                    managed.listens.push(address);
                }
                let ca = std::fs::read_to_string(&config.ca_cert_path)
                    .ok()
                    .is_some_and(|pem| add_ca(&mut managed, pem));
                known = listen.is_some() && ca;
            }
            if let Some((listen, pem)) = serving {
                if let Ok(address) = listen.parse()
                    && !managed.listens.contains(&address)
                {
                    managed.listens.push(address);
                }
                if !managed.ca_pems.contains(pem) {
                    add_ca(&mut managed, pem.clone());
                }
            }
            if !known {
                env_log(
                    &self.id.to_string(),
                    &format!(
                        "the configured listener or CA of environment {other} cannot be read; upstream TLS trusts the bundled roots only and no proxy on this machine is used"
                    ),
                );
                managed.complete = false;
            }
        }
        (managed, self.reserved_ports())
    }

    /// Every configured main port under the root; `None` when a
    /// configuration exists that cannot be read (or the directory cannot
    /// be listed).
    fn reserved_ports(&self) -> Option<Vec<u16>> {
        let mut configs = vec![self.root.join(crate::CONFIG_FILENAME.get())];
        match std::fs::read_dir(self.root.join("environments")) {
            Ok(entries) => {
                for entry in entries {
                    configs.push(entry.ok()?.path().join(crate::CONFIG_FILENAME.get()));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        let mut reserved = Vec::new();
        for path in configs {
            match crate::app_config::read_app_config_at_if_present(&path) {
                Ok(None) => {}
                Ok(Some(config)) => {
                    reserved.push(config.listen.parse::<std::net::SocketAddr>().ok()?.port())
                }
                Err(_) => return None,
            }
        }
        Some(reserved)
    }
}

/// Whether `pem` holds at least one certificate and every one parses as a
/// CA certificate on its own.
fn ca_parses(pem: &str) -> bool {
    let Ok(ders) = rustls_pemfile::certs(&mut pem.as_bytes()).collect::<Result<Vec<_>, _>>() else {
        return false;
    };
    let mut roots = rustls::RootCertStore::empty();
    !ders.is_empty() && ders.into_iter().all(|der| roots.add(der).is_ok())
}

#[cfg(test)]
#[path = "supervisor_tests.rs"]
mod tests;
