//! One generation of one environment's proxy in the single service (§2.4
//! of the single-service design): its own listener, CA, `State` and
//! provider runtime, a connection limit shared by the environment's
//! generations, and a retirement that stops it in a fixed order so the
//! next generation can take over.
//!
//! A per-environment proxy (`run_with_profiles`) never builds any of this.
use super::*;
use crate::provider_profiles::{Bound, ProfileRuntime};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::{Semaphore, watch};

/// Connections one environment serves at a time (§3.3); one more is
/// closed at once.
pub(crate) const CONNECTION_LIMIT: usize = 512;
/// Costly blocking work of one environment at a time (store reads).
pub(crate) const BLOCKING_LIMIT: usize = 2;
/// How long a retired generation's dispatched requests may still run.
pub(crate) const DRAIN_GRACE: Duration = Duration::from_secs(5);
/// How often a generation waiting for the provider writer lock asks again.
const WRITER_RECHECK: Duration = Duration::from_millis(500);

tokio::task_local! {
    /// The environment of the task whose lines the proxy logs.
    static LOG_TAG: Arc<str>;
}

std::thread_local! {
    /// The environment of the blocking call running on this thread.
    static BLOCKING_TAG: std::cell::RefCell<Option<Arc<str>>> =
        const { std::cell::RefCell::new(None) };
}

/// The environment the current task or blocking call serves (single
/// service), for the log; `None` everywhere else.
pub(crate) fn log_tag() -> Option<Arc<str>> {
    LOG_TAG
        .try_with(Arc::clone)
        .ok()
        .or_else(|| BLOCKING_TAG.with(|tag| tag.borrow().clone()))
}

/// `tokio::task::spawn_blocking` that keeps the caller's log tag.
pub(crate) fn spawn_blocking_env<F, R>(work: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let tag = log_tag();
    tokio::task::spawn_blocking(move || {
        let _tag = BlockingTag::set(tag);
        work()
    })
}

/// The blocking log tag of this thread until dropped (also on a panic).
struct BlockingTag(Option<Arc<str>>);

impl BlockingTag {
    fn set(tag: Option<Arc<str>>) -> Self {
        Self(BLOCKING_TAG.with(|cell| cell.replace(tag)))
    }
}

impl Drop for BlockingTag {
    fn drop(&mut self) {
        let previous = self.0.take();
        BLOCKING_TAG.with(|cell| *cell.borrow_mut() = previous);
    }
}

/// `tokio::spawn` that keeps the caller's log tag.
pub(crate) fn spawn_env<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    match log_tag() {
        Some(tag) => tokio::spawn(LOG_TAG.scope(tag, future)),
        None => tokio::spawn(future),
    }
}

/// Runs `future` with the log tag `tag`.
pub(crate) async fn with_log_tag<F: std::future::Future>(tag: Arc<str>, future: F) -> F::Output {
    LOG_TAG.scope(tag, future).await
}

/// The process-level inputs present now (names only): the upstream proxy
/// and TLS trust variables and the switches every environment shares.
pub(crate) fn process_inputs() -> Vec<String> {
    let mut names = vec![
        crate::upstream_proxy::UPSTREAM_PROXY_ENV.get().to_string(),
        BRAND.env.proxy_verbose.to_string(),
        BRAND.env.openai_trace.to_string(),
        BRAND.env.openai_trace_path.to_string(),
        CHATGPT_CHAT_PASSTHROUGH_ENV.get().to_string(),
        DESKTOP_BROWSER_USE_ENV.get().to_string(),
    ];
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        names.push(name.to_string());
        names.push(name.to_ascii_lowercase());
    }
    names.retain(|name| std::env::var_os(name).is_some());
    // Windows variable names ignore case: one name each.
    if cfg!(windows) {
        for name in &mut names {
            *name = name.to_ascii_uppercase();
        }
    }
    names.sort();
    names.dedup();
    names
}

/// The trace queue's capacity (records); more are dropped and counted.
const TRACE_QUEUE: usize = 4096;

/// The process's one trace writer: a thread of its own fed through a
/// bounded queue, so a slow disk never holds up a request; flush requests
/// travel apart from the records (they never wait for queue room).
struct TraceWriter {
    sender: std::sync::mpsc::SyncSender<Vec<u8>>,
    flush: Mutex<std::sync::mpsc::Sender<std::sync::mpsc::Sender<()>>>,
    dropped: AtomicU64,
}

static TRACE_WRITER: std::sync::OnceLock<std::result::Result<TraceWriter, String>> =
    std::sync::OnceLock::new();

fn trace_writer() -> Result<&'static TraceWriter> {
    TRACE_WRITER
        .get_or_init(|| {
            let path = env::var(BRAND.env.openai_trace_path)
                .unwrap_or_else(|_| format!("/tmp/{}-openai-trace.jsonl", BRAND.binary_name));
            let path = std::path::PathBuf::from(path);
            let open = || -> Result<fs::File> {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).with_context(|| {
                        format!(
                            "failed to create OpenAI trace directory {}",
                            parent.display()
                        )
                    })?;
                }
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .with_context(|| format!("failed to open OpenAI trace {}", path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).with_context(
                        || format!("failed to protect OpenAI trace {}", path.display()),
                    )?;
                }
                Ok(file)
            };
            let mut file = open().map_err(|error| format!("{error:#}"))?;
            let (sender, receiver) = std::sync::mpsc::sync_channel::<Vec<u8>>(TRACE_QUEUE);
            let (flush, flushes) = std::sync::mpsc::channel::<std::sync::mpsc::Sender<()>>();
            std::thread::Builder::new()
                .name(format!("{}-trace", BRAND.binary_name))
                .spawn(move || {
                    loop {
                        match receiver.recv_timeout(Duration::from_millis(50)) {
                            Ok(bytes) => {
                                let _ = file.write_all(&bytes);
                            }
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                        }
                        while let Ok(done) = flushes.try_recv() {
                            // Everything queued so far, then the file.
                            while let Ok(bytes) = receiver.try_recv() {
                                let _ = file.write_all(&bytes);
                            }
                            let _ = file.flush();
                            let _ = done.send(());
                        }
                    }
                })
                .map_err(|error| error.to_string())?;
            eprintln!("OpenAI trace enabled path={}", path.display());
            Ok(TraceWriter {
                sender,
                flush: Mutex::new(flush),
                dropped: AtomicU64::new(0),
            })
        })
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error}"))
}

/// Writes out every queued trace record, waiting at most until
/// `deadline` (a writer stuck on its file is left behind); reports how
/// many records were dropped. Nothing when tracing never started.
pub(crate) fn flush_trace(deadline: Instant) -> Option<u64> {
    let writer = TRACE_WRITER.get()?.as_ref().ok()?;
    let (done, flushed) = std::sync::mpsc::channel();
    let sent = writer
        .flush
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .send(done)
        .is_ok();
    if sent {
        let _ = flushed.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
    Some(writer.dropped.load(Ordering::SeqCst))
}

/// One environment's records to the process's trace writer.
pub(crate) struct SharedTrace {
    env: String,
    writer: &'static TraceWriter,
}

impl SharedTrace {
    /// `None` unless tracing is turned on (the same variable as a
    /// per-environment proxy reads).
    pub(crate) fn from_env(env_tag: &str) -> Result<Option<Self>> {
        if env::var(BRAND.env.openai_trace).ok().as_deref() != Some("1") {
            return Ok(None);
        }
        Ok(Some(Self {
            env: env_tag.to_string(),
            writer: trace_writer()?,
        }))
    }

    pub(crate) fn write(&self, mut record: Value) {
        if let Value::Object(fields) = &mut record {
            fields.insert("env".to_string(), Value::String(self.env.clone()));
        }
        let Ok(mut bytes) = serde_json::to_vec(&record) else {
            return;
        };
        bytes.push(b'\n');
        if self.writer.sender.try_send(bytes).is_err() {
            self.writer.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// A generation's retirement: set once, awaited by everything that must
/// stop with it.
pub(crate) struct Retire {
    flag: AtomicBool,
    sender: watch::Sender<bool>,
}

impl Retire {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            flag: AtomicBool::new(false),
            sender: watch::channel(false).0,
        })
    }

    pub(crate) fn retire(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.sender.send_replace(true);
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Completes once retired (at once when it already is).
    pub(crate) async fn wait(&self) {
        let mut receiver = self.sender.subscribe();
        let _ = receiver.wait_for(|retired| *retired).await;
    }

    pub(crate) fn receiver(&self) -> watch::Receiver<bool> {
        self.sender.subscribe()
    }
}

/// What an environment's slot keeps across generations.
pub(crate) struct EnvShared {
    /// The generation currently allowed to write Desktop state.
    pub(crate) current_generation: AtomicU64,
    desktop: Mutex<()>,
    pub(crate) connections: Arc<Semaphore>,
    pub(crate) blocking: Arc<Semaphore>,
}

impl EnvShared {
    #[cfg(test)]
    pub(crate) fn new() -> Arc<Self> {
        Self::with_limit(CONNECTION_LIMIT)
    }

    pub(crate) fn with_limit(connections: usize) -> Arc<Self> {
        Arc::new(Self {
            current_generation: AtomicU64::new(0),
            desktop: Mutex::new(()),
            connections: Arc::new(Semaphore::new(connections)),
            blocking: Arc::new(Semaphore::new(BLOCKING_LIMIT)),
        })
    }
}

/// Desktop state writes of one generation (§2.4 step 4).
#[derive(Clone)]
pub(crate) struct DesktopGuard {
    shared: Arc<EnvShared>,
    generation: u64,
    retire: Arc<Retire>,
}

impl DesktopGuard {
    /// Writes under the environment's Desktop lock, only while this is the
    /// current generation and it is not retired (a draining generation is
    /// still current).
    pub(crate) fn write(&self, path: &std::path::Path, bytes: &[u8]) -> Result<()> {
        self.guarded(|| crate::claude_desktop::private_write(path, bytes))
    }

    /// Runs the state write `write` under the same lock and checks (the
    /// agy listener's published address uses it too).
    pub(crate) fn guarded<T>(&self, write: impl FnOnce() -> Result<T>) -> Result<T> {
        let _lock = self
            .shared
            .desktop
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if self.shared.current_generation.load(Ordering::SeqCst) != self.generation
            || self.retire.is_retired()
        {
            bail!("this proxy generation was retired; its state is not written");
        }
        write()
    }
}

impl EnvShared {
    /// Tests: holds the Desktop lock (as a Desktop write under way does).
    #[cfg(test)]
    pub(crate) fn hold_desktop(&self) -> std::sync::MutexGuard<'_, ()> {
        self.desktop.lock().unwrap()
    }

    /// Waits for a Desktop write under way (blocking): after a generation
    /// was retired, this returns once none of its writes can still commit.
    fn desktop_barrier(&self) {
        drop(
            self.desktop
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
    }
}

/// The single service's managed listeners and CAs when a generation starts
/// (a snapshot: an environment added later is included from the next
/// generation on).
#[derive(Clone, Debug, Default)]
pub(crate) struct ManagedSet {
    /// This environment's id (log and trace records name it).
    pub(crate) env_tag: String,
    /// Every other managed main listener.
    pub(crate) listens: Vec<SocketAddr>,
    /// Every other managed environment's CA certificate (PEM, each one
    /// checked to parse on its own).
    pub(crate) ca_pems: Vec<String>,
    /// The environment's blocking-work limit (proxy auto-configuration
    /// and prewarming hold it too).
    pub(crate) blocking: Option<Arc<Semaphore>>,
    /// Every managed environment's listener and CA could be read. When not,
    /// upstream TLS trusts only the bundled roots (no system root can be
    /// a managed CA then).
    pub(crate) complete: bool,
}

impl ManagedSet {
    /// The CA certificates never trusted upstream: this environment's and
    /// every other managed one's.
    /// An incomplete set gives no certificate: upstream TLS then trusts
    /// the bundled roots only.
    pub(crate) fn excluded_ca_pem(&self, own: &str) -> String {
        if !self.complete {
            return String::new();
        }
        let mut pem = own.to_string();
        for other in &self.ca_pems {
            if !pem.ends_with('\n') {
                pem.push('\n');
            }
            pem.push_str(other);
        }
        pem
    }
}

/// Where a generation is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Starting,
    Running,
    Draining,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Desktop {
    Ok,
    Degraded,
    None,
}

/// What a generation reports to its slot.
#[derive(Clone, Debug)]
pub(crate) struct GenStatus {
    pub(crate) phase: Phase,
    pub(crate) reason: Option<String>,
    pub(crate) listen: Option<String>,
    pub(crate) desktop: Desktop,
    pub(crate) desktop_listen: Option<String>,
    pub(crate) profile_run_id: Option<String>,
    /// The CA certificate this generation serves with (PEM), once bound:
    /// the supervisor keeps it for the other environments' managed set.
    pub(crate) ca_pem: Option<String>,
    /// Retired, but blocking work that holds the provider writer lock or a
    /// Desktop write outlived the grace: the slot reports it and starts no
    /// new generation until it ends.
    pub(crate) stuck: bool,
}

impl GenStatus {
    pub(crate) fn starting() -> Self {
        Self {
            phase: Phase::Starting,
            reason: None,
            listen: None,
            desktop: Desktop::None,
            desktop_listen: None,
            profile_run_id: None,
            ca_pem: None,
            stuck: false,
        }
    }
}

pub(crate) type StatusCell = Arc<Mutex<GenStatus>>;

fn update(status: &StatusCell, change: impl FnOnce(&mut GenStatus)) {
    change(&mut status.lock().unwrap_or_else(|error| error.into_inner()));
}

/// Everything one generation is started with.
pub(crate) struct GenerationSpec {
    pub(crate) cfg: Config,
    pub(crate) profiles: Option<ProfileRuntime>,
    pub(crate) env: Arc<EnvContext>,
    pub(crate) managed: ManagedSet,
    /// Every environment's configured main port (the Desktop listener
    /// never takes one); `None` when they could not all be read (Desktop
    /// is then degraded rather than risk one).
    pub(crate) reserved_ports: Option<Vec<u16>>,
    pub(crate) shared: Arc<EnvShared>,
    pub(crate) generation: u64,
    pub(crate) retire: Arc<Retire>,
    pub(crate) status: StatusCell,
}

/// Why a generation could not start.
#[derive(Debug)]
pub(crate) struct StartFailure {
    pub(crate) reason: &'static str,
    pub(crate) error: anyhow::Error,
}

impl std::fmt::Display for StartFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {:#}", self.reason, self.error)
    }
}

impl std::error::Error for StartFailure {}

/// `error` as a start failure with the receipt reason `reason`.
pub(crate) fn start_failure(reason: &'static str, error: anyhow::Error) -> anyhow::Error {
    anyhow::Error::new(StartFailure { reason, error })
}

/// The receipt reason of a generation's error.
pub(crate) fn failure_reason(error: &anyhow::Error) -> &'static str {
    error
        .downcast_ref::<StartFailure>()
        .map_or(crate::service_registry::reason::START_FAILED, |failure| {
            failure.reason
        })
}

/// What a generation runs besides its listeners.
struct Tasks {
    refresh: Option<tokio::task::JoinHandle<()>>,
    poller: Option<tokio::task::JoinHandle<std::result::Result<(), String>>>,
    codex_poller: Option<tokio::task::JoinHandle<std::result::Result<(), String>>>,
    agy_poller: Option<tokio::task::JoinHandle<std::result::Result<(), String>>>,
    grok_poller: Option<tokio::task::JoinHandle<std::result::Result<(), String>>>,
    connections: tokio::task::JoinSet<()>,
}

/// Serves one generation until it is retired, then retires it in the fixed
/// order (§2.4) and returns once every one of its tasks ended (bounded by
/// the grace). An error is a failure of the generation; its tasks and
/// descriptors are released the same way by the time it returns.
pub(crate) async fn serve(spec: GenerationSpec) -> Result<()> {
    // A generation retired before it started does nothing at all.
    if spec.retire.is_retired() {
        return Ok(());
    }
    let GenerationSpec {
        cfg,
        profiles,
        env,
        managed,
        reserved_ports,
        shared,
        generation,
        retire,
        status,
    } = spec;
    let mut managed = ManagedSet {
        blocking: Some(Arc::clone(&shared.blocking)),
        ..managed
    };
    let desktop_guard = DesktopGuard {
        shared: Arc::clone(&shared),
        generation,
        retire: Arc::clone(&retire),
    };
    // AITP's agy listener (default environment, once enabled) is resolved
    // and bound before `State::build_with_agy`, so the egress policy counts
    // it among this program's listeners and stale endpoints are cleaned up
    // even if `State::build_with_agy` fails (B4).
    let (agy_init, agy_publish) = match agy::prepare_activation(&env) {
        agy::PreparedAgy::None => (None, None),
        agy::PreparedAgy::CleanupStale { dir } => {
            crate::agy_gateway::cleanup_stale_endpoint(&dir, Some(&desktop_guard));
            (None, None)
        }
        agy::PreparedAgy::Active { dir, activation } => match reserved_ports.as_deref() {
            None => {
                crate::agy_gateway::cleanup_stale_endpoint(&dir, Some(&desktop_guard));
                eprintln!(
                    "agy listener unavailable: the configured ports of every environment could not be read"
                );
                (None, None)
            }
            Some(reserved) => {
                let mut reserved = reserved.to_vec();
                reserved.extend(crate::claude_desktop::preferred_port(
                    cfg.desktop_config_root.as_deref(),
                    &cfg.listen,
                ));
                match agy::bind_listener(&dir, &reserved).await {
                    Ok(listener) => {
                        let desired = agy::desired_endpoint(&activation);
                        if let Some(desired) = desired {
                            (
                                Some((dir.clone(), activation)),
                                Some((dir, listener, desired)),
                            )
                        } else {
                            crate::agy_gateway::cleanup_stale_endpoint(&dir, Some(&desktop_guard));
                            (None, None)
                        }
                    }
                    Err(error) => {
                        crate::agy_gateway::cleanup_stale_endpoint(&dir, Some(&desktop_guard));
                        eprintln!("agy listener unavailable: {error:#}");
                        (None, None)
                    }
                }
            }
        },
    };
    let agy_address = agy_publish
        .as_ref()
        .and_then(|(_, listener, _)| listener.local_addr().ok());
    managed.listens.extend(agy_address);
    let (grok_init, grok_publish) = match grok::prepare_activation(&env) {
        grok::PreparedGrok::None => (None, None),
        grok::PreparedGrok::CleanupStale { dir } => {
            crate::grok_gateway::cleanup_stale_endpoint(&dir, Some(&desktop_guard));
            (None, None)
        }
        grok::PreparedGrok::Active { dir, activation } => match reserved_ports.as_deref() {
            None => {
                crate::grok_gateway::cleanup_stale_endpoint(&dir, Some(&desktop_guard));
                eprintln!(
                    "grok listener unavailable: the configured ports of every environment could not be read"
                );
                (None, None)
            }
            Some(reserved) => {
                let mut reserved = reserved.to_vec();
                reserved.extend(crate::claude_desktop::preferred_port(
                    cfg.desktop_config_root.as_deref(),
                    &cfg.listen,
                ));
                reserved.extend(agy_address.map(|a| a.port()));
                match grok::bind_listener(&dir, &reserved).await {
                    Ok(listener) => {
                        if let Some(desired) = grok::desired_endpoint(&activation) {
                            (
                                Some((dir.clone(), activation)),
                                Some((dir, listener, desired)),
                            )
                        } else {
                            crate::grok_gateway::cleanup_stale_endpoint(&dir, Some(&desktop_guard));
                            (None, None)
                        }
                    }
                    Err(error) => {
                        crate::grok_gateway::cleanup_stale_endpoint(&dir, Some(&desktop_guard));
                        eprintln!("grok listener unavailable: {error:#}");
                        (None, None)
                    }
                }
            }
        },
    };
    let grok_address = grok_publish
        .as_ref()
        .and_then(|(_, listener, _)| listener.local_addr().ok());
    managed.listens.extend(grok_address);
    if !managed.complete {
        eprintln!(
            "the other environments' listeners or CAs could not all be read; upstream TLS trusts the bundled root certificates only"
        );
    }
    let ca_pem = cfg.ca_cert_pem.clone();
    let mut state =
        State::build_with_agy_and_grok(cfg, env, Some(&managed), &[], agy_init, grok_init)
            .map_err(|error| {
                start_failure(crate::service_registry::reason::CONFIG_UNREADABLE, error)
            })?;
    state.profiles = profiles.map(Arc::new);
    if let Some(profiles) = &state.profiles {
        let retire = Arc::clone(&retire);
        profiles.watch_retirement(move || retire.is_retired());
    }
    if crate::policy().cli == crate::Cli::Multi
        && let Ok(codex_rt) = crate::codex_providers::CodexRouteRuntime::for_env(
            &state.env,
            state.listen.parse().ok(),
        )
    {
        if let Some(profiles) = &state.profiles {
            codex_rt.set_run_id(profiles.run_id().to_string());
        }
        let retire = Arc::clone(&retire);
        codex_rt.watch_retirement(move || retire.is_retired());
        state.codex_runtime = Some(Arc::new(codex_rt));
    }
    if let Some(agy_rt) = state.agy_route_runtime() {
        if let Some(profiles) = &state.profiles {
            agy_rt.set_run_id(profiles.run_id().to_string());
        }
        let retire = Arc::clone(&retire);
        agy_rt.watch_retirement(move || retire.is_retired());
    }
    if let Some(grok_rt) = state.grok_route_runtime() {
        if let Some(profiles) = &state.profiles {
            grok_rt.set_run_id(profiles.run_id().to_string());
        }
        let retire = Arc::clone(&retire);
        grok_rt.watch_retirement(move || retire.is_retired());
    }
    state.retire = Some(Arc::clone(&retire));
    state.desktop_guard = Some(desktop_guard);
    let state = Arc::new(state);
    let (agy_poller_stop_tx, agy_poller_stop_rx) = watch::channel(false);
    let (grok_poller_stop_tx, grok_poller_stop_rx) = watch::channel(false);
    let mut tasks = Tasks {
        refresh: None,
        poller: None,
        codex_poller: None,
        agy_poller: None,
        grok_poller: None,
        connections: tokio::task::JoinSet::new(),
    };
    let outcome = run(
        &state,
        &mut tasks,
        reserved_ports.as_deref(),
        &shared,
        generation,
        &retire,
        &status,
        ca_pem,
        agy_publish,
        grok_publish,
        &agy_poller_stop_tx,
        agy_poller_stop_rx,
        &grok_poller_stop_tx,
        grok_poller_stop_rx,
    )
    .await;
    // Retirement (§2.4). 1: retired; the listeners closed with `run`, and
    // the slot no longer counts it as running.
    retire.retire();
    let _ = agy_poller_stop_tx.send(true);
    let _ = grok_poller_stop_tx.send(true);
    update(&status, |status| status.phase = Phase::Draining);
    let deadline = tokio::time::Instant::now() + DRAIN_GRACE;
    // 3: the provider runtime never applies or writes again and releases
    // its lock (the ledger lock may be held by a tick doing file I/O: off
    // the async workers). 4: no Desktop write commits after this.
    let profiles = state.profiles.clone();
    let codex_runtime = state.codex_runtime.clone();
    let agy_runtime = state.agy_route_runtime().cloned();
    let grok_runtime = state.grok_route_runtime().cloned();
    let barrier = Arc::clone(&shared);
    let mut retired = Some(spawn_blocking_env(move || {
        if let Some(profiles) = profiles {
            profiles.retire();
        }
        if let Some(codex_rt) = codex_runtime {
            codex_rt.retire();
        }
        if let Some(agy_rt) = agy_runtime {
            agy_rt.retire();
        }
        if let Some(grok_rt) = grok_runtime {
            grok_rt.retire();
        }
        barrier.desktop_barrier();
    }));
    // 2, 3, 5 in parallel, all bounded by the same deadline: dispatched
    // requests, the pollers' last tick, the refresh task.
    let mut poller = tasks.poller.take();
    let mut codex_poller = tasks.codex_poller.take();
    let mut agy_poller = tasks.agy_poller.take();
    let mut grok_poller = tasks.grok_poller.take();
    let refresh = tasks.refresh.take();
    let mut connections = std::mem::take(&mut tasks.connections);
    let (barrier_done, poller_done, codex_poller_done, agy_poller_done, grok_poller_done, (), ()) = tokio::join!(
        wait_by(deadline, &mut retired),
        wait_by(deadline, &mut poller),
        wait_by(deadline, &mut codex_poller),
        wait_by(deadline, &mut agy_poller),
        wait_by(deadline, &mut grok_poller),
        finish_by(deadline, refresh),
        drain(deadline, &mut connections),
    );
    // Blocking work cannot be stopped: the lock it may hold and a Desktop
    // write under way are waited out, however long; the slot meanwhile
    // reports the generation as stuck and starts none. `wait_by` already
    // cleared every handle that finished before the deadline, so nothing is
    // ever awaited twice.
    if !(barrier_done && poller_done && codex_poller_done && agy_poller_done && grok_poller_done) {
        eprintln!(
            "generation {generation} is still finishing blocking work after its grace; no new generation starts until it ends"
        );
        update(&status, |status| status.stuck = true);
        if let Some(retired) = retired {
            let _ = retired.await;
        }
        if let Some(poller) = poller {
            let _ = poller.await;
        }
        if let Some(codex_poller) = codex_poller {
            let _ = codex_poller.await;
        }
        if let Some(agy_poller) = agy_poller {
            let _ = agy_poller.await;
        }
        if let Some(grok_poller) = grok_poller {
            let _ = grok_poller.await;
        }
        update(&status, |status| status.stuck = false);
    }
    eprintln!(
        "{brand_binary} local proxy generation {generation} stopped",
        brand_binary = BRAND.binary_name
    );
    outcome
}

/// Waits for `task` until `deadline`, then stops waiting (and aborts it).
async fn finish_by<T>(deadline: tokio::time::Instant, task: Option<tokio::task::JoinHandle<T>>) {
    let Some(mut task) = task else {
        return;
    };
    if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
        task.abort();
    }
}

/// Waits for `task` until `deadline` (never aborting it), clearing `task` once
/// it completes so a later recovery branch never awaits a completed handle
/// twice. Returns whether it ended before `deadline`.
async fn wait_by<T>(
    deadline: tokio::time::Instant,
    task: &mut Option<tokio::task::JoinHandle<T>>,
) -> bool {
    let Some(handle) = task.as_mut() else {
        return true;
    };
    if tokio::time::timeout_at(deadline, handle).await.is_ok() {
        *task = None;
        true
    } else {
        false
    }
}

/// Lets dispatched connections finish until `deadline`, then aborts the
/// rest; a connection that panicked is logged.
async fn drain(deadline: tokio::time::Instant, connections: &mut tokio::task::JoinSet<()>) {
    loop {
        match tokio::time::timeout_at(deadline, connections.join_next()).await {
            Ok(None) => return,
            Ok(Some(Err(error))) if error.is_panic() => {
                eprintln!("a local proxy connection panicked: {error}");
            }
            Ok(Some(_)) => {}
            Err(_) => {
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                return;
            }
        }
    }
}

/// The first apply after the bind, behind the environment's blocking
/// limit; `None` when the generation was retired while it queued or before
/// it started (then no lock is taken and no receipt is written; one
/// retired while it runs stops at its next step, see
/// `ProfileRuntime::watch_retirement`).
pub(crate) async fn first_apply(
    profiles: &Arc<ProfileRuntime>,
    blocking: &Arc<Semaphore>,
    retire: &Arc<Retire>,
    bound: String,
) -> Result<Option<Bound>> {
    let permit = Arc::clone(blocking).acquire_owned().await?;
    let profiles = Arc::clone(profiles);
    let retire = Arc::clone(retire);
    spawn_blocking_env(move || {
        let _permit = permit;
        (!retire.is_retired()).then(|| profiles.bound(&bound))
    })
    .await
    .map_err(|error| anyhow::anyhow!("the first provider apply failed: {error}"))
}

/// The generation from the bind to its retirement (or failure); every
/// step with an effect first checks it is not retired.
#[allow(clippy::too_many_arguments)]
async fn run(
    state: &Arc<State>,
    tasks: &mut Tasks,
    reserved_ports: Option<&[u16]>,
    shared: &Arc<EnvShared>,
    generation: u64,
    retire: &Arc<Retire>,
    status: &StatusCell,
    ca_pem: String,
    agy: Option<(
        std::path::PathBuf,
        TcpListener,
        crate::agy_gateway::DesiredEndpoint,
    )>,
    grok_publish: Option<(
        std::path::PathBuf,
        TcpListener,
        crate::grok_gateway::GrokDesiredEndpoint,
    )>,
    agy_poller_stop_tx: &watch::Sender<bool>,
    agy_poller_stop_rx: watch::Receiver<bool>,
    grok_poller_stop_tx: &watch::Sender<bool>,
    grok_poller_stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    eprintln!(
        "upstream proxy: {}",
        state.http.upstream().snapshot().description()
    );
    if retire.is_retired() {
        return Ok(());
    }
    state.start_gateway_session();
    let listener = match TcpListener::bind(&state.listen).await {
        Ok(listener) => listener,
        Err(error) => {
            let reason = if error.kind() == std::io::ErrorKind::AddrInUse {
                crate::service_registry::reason::PORT_IN_USE
            } else {
                crate::service_registry::reason::START_FAILED
            };
            return Err(start_failure(
                reason,
                anyhow::Error::new(error)
                    .context(format!("failed to bind local proxy on {}", state.listen)),
            ));
        }
    };
    if retire.is_retired() {
        return Ok(());
    }
    let bound = listener
        .local_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| state.listen.clone());
    update(status, |status| {
        status.listen = Some(bound.clone());
        status.ca_pem = Some(ca_pem);
    });
    // Only after the bind (a failed start leaves no refresh task behind).
    tasks.refresh = Some(state.http.upstream().spawn_refresh_until(retire.receiver()));
    let first = match &state.profiles {
        Some(profiles) => {
            update(status, |status| {
                status.profile_run_id = Some(profiles.run_id().to_string())
            });
            match first_apply(profiles, &shared.blocking, retire, bound.clone()).await? {
                Some(first) => first,
                None => return Ok(()),
            }
        }
        None => Bound::Active,
    };
    if retire.is_retired() {
        return Ok(());
    }
    let mut waiting_for_writer = false;
    let mut defer_running = false;
    match first {
        Bound::Active | Bound::Inactive => {
            if state.agy_required || state.grok_required {
                // Keep Phase::Starting until required Agy/Grok endpoint publication
                // succeeds (B5).
                defer_running = true;
            } else {
                update(status, |status| {
                    status.phase = Phase::Running;
                    status.reason = None;
                });
            }
        }
        Bound::WriterWait => {
            waiting_for_writer = true;
            update(status, |status| {
                status.reason = Some(crate::service_registry::reason::WRITER_WAIT.to_string())
            });
        }
        Bound::Refused(reason) => bail!("provider store: {reason}"),
    }
    tasks.poller = state.profiles.as_ref().and_then(|profiles| {
        profiles.spawn_poller_until(retire.receiver(), Arc::clone(&shared.blocking))
    });
    if let Some(codex_rt) = &state.codex_runtime {
        let permit = Arc::clone(&shared.blocking).acquire_owned().await?;
        let first = Arc::clone(codex_rt);
        let retire_check = Arc::clone(retire);
        let bound_copy = bound.clone();
        spawn_blocking_env(move || {
            let _permit = permit;
            if !retire_check.is_retired() {
                first.bound(&bound_copy);
            }
        })
        .await
        .map_err(|error| anyhow::anyhow!("the first codex store apply failed: {error}"))?;
        if retire.is_retired() {
            return Ok(());
        }
        tasks.codex_poller =
            Some(codex_rt.spawn_poller_until(retire.receiver(), Arc::clone(&shared.blocking)));
    }
    if retire.is_retired() {
        return Ok(());
    }
    let mut desktop_listener = match reserved_ports {
        // The reserved ports are not all known: Desktop could take one.
        None if state.desktop_config_root.is_some() => {
            eprintln!(
                "Claude Desktop listener unavailable: the configured ports of every environment could not be read"
            );
            update(status, |status| status.desktop = Desktop::Degraded);
            None
        }
        reserved => {
            let mut reserved = reserved.unwrap_or_default().to_vec();
            reserved.extend(
                agy.as_ref()
                    .and_then(|(_, listener, _)| listener.local_addr().ok())
                    .map(|address| address.port()),
            );
            reserved.extend(
                grok_publish
                    .as_ref()
                    .and_then(|(_, listener, _)| listener.local_addr().ok())
                    .map(|address| address.port()),
            );
            match crate::claude_desktop::bind_if_initialized_avoiding(
                state.desktop_config_root.as_deref(),
                &state.listen,
                &reserved,
                &|path, bytes| state.desktop_write(path, bytes),
            )
            .await
            {
                Ok(Some(listener)) => {
                    let address = listener
                        .local_addr()
                        .ok()
                        .map(|address| address.to_string());
                    update(status, |status| {
                        status.desktop = Desktop::Ok;
                        status.desktop_listen = address;
                    });
                    Some(listener)
                }
                Ok(None) => None,
                Err(error) => {
                    eprintln!("Claude Desktop listener unavailable: {error:#}");
                    update(status, |status| status.desktop = Desktop::Degraded);
                    None
                }
            }
        }
    };
    // The agy address is published only once both main and agy listeners are
    // bound, serialized against marker commits under `agy-endpoint.lock` (B3).
    // In standalone Antigravity-only mode (`state.agy_required`), publication
    // failure or supersession fails startup instead of running with zero
    // usable listeners (B5).
    let mut agy_listener = None;
    let mut agy_lease: Option<agy::EndpointLease> = None;
    if let Some((dir, listener, desired)) = agy {
        let address = listener
            .local_addr()
            .context("failed to read bound agy listener address")?;
        if let Some(lease) = agy::publish_or_degrade(
            &dir,
            address,
            &state.listen,
            &desired,
            state.desktop_guard.as_ref(),
            state.agy_required,
        )? {
            if let Some(agy_rt) = state.agy_route_runtime() {
                agy_rt
                    .set_endpoint_owner(lease.owner_id().to_string(), state.desktop_guard.clone());
                let permit = Arc::clone(&shared.blocking).acquire_owned().await?;
                let first = Arc::clone(agy_rt);
                let retire_check = Arc::clone(retire);
                let agy_bound = address.to_string();
                spawn_blocking_env(move || {
                    let _permit = permit;
                    if !retire_check.is_retired() {
                        first.bound(&agy_bound);
                    }
                })
                .await
                .map_err(|error| anyhow::anyhow!("the first agy store apply failed: {error}"))?;
                if retire.is_retired() {
                    return Ok(());
                }
                tasks.agy_poller = Some(
                    agy_rt.spawn_poller_until(agy_poller_stop_rx, Arc::clone(&shared.blocking)),
                );
            }
            agy_listener = Some(listener);
            agy_lease = Some(lease);
        }
    } else if state.agy_required {
        bail!("agy listener is required because no other usable route is configured");
    }
    let mut grok_listener = None;
    let mut grok_lease: Option<grok::EndpointLease> = None;
    if let Some((dir, listener, desired)) = grok_publish {
        let address = listener
            .local_addr()
            .context("failed to read bound grok listener address")?;
        if let Some(lease) = grok::publish_or_degrade(
            &dir,
            address,
            &state.listen,
            &desired,
            state.desktop_guard.as_ref(),
            state.grok_required,
        )? {
            if let Some(grok_rt) = state.grok_route_runtime() {
                grok_rt
                    .set_endpoint_owner(lease.owner_id().to_string(), state.desktop_guard.clone());
                let permit = Arc::clone(&shared.blocking).acquire_owned().await?;
                let first = Arc::clone(grok_rt);
                let retire_check = Arc::clone(retire);
                let grok_bound = address.to_string();
                spawn_blocking_env(move || {
                    let _permit = permit;
                    if !retire_check.is_retired() {
                        first.bound(&grok_bound);
                    }
                })
                .await
                .map_err(|error| anyhow::anyhow!("the first grok store apply failed: {error}"))?;
                if retire.is_retired() {
                    return Ok(());
                }
                tasks.grok_poller = Some(
                    grok_rt.spawn_poller_until(grok_poller_stop_rx, Arc::clone(&shared.blocking)),
                );
            }
            eprintln!("grok listener on http://{address}");
            grok_listener = Some(listener);
            grok_lease = Some(lease);
        }
    } else if state.grok_required {
        bail!("grok listener is required because no other usable route is configured");
    }
    if defer_running {
        update(status, |status| {
            status.phase = Phase::Running;
            status.reason = None;
        });
    }
    eprintln!(
        "{brand_binary} local proxy listening on http://{bound} (generation {generation})",
        brand_binary = BRAND.binary_name
    );
    let mut writer_check = tokio::time::interval(WRITER_RECHECK);
    writer_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let tag = log_tag();
    let spawn_connection = |connections: &mut tokio::task::JoinSet<()>,
                            stream: TcpStream,
                            remote: SocketAddr,
                            entry: EntryPoint| {
        let Ok(permit) = Arc::clone(&shared.connections).try_acquire_owned() else {
            // The environment is at its limit: closed at once.
            drop(stream);
            return;
        };
        let state = Arc::clone(state);
        let verbose = state.verbose;
        let task = async move {
            let _permit = permit;
            match handle_client_on(state, stream, remote, entry).await {
                Err(error) if entry == EntryPoint::ClaudeDesktop => {
                    eprintln!("Claude Desktop proxy connection failed: {error:#}");
                }
                Err(error) if verbose || !is_benign_client_error(&error) => {
                    eprintln!("local proxy client {remote} error: {error:#}");
                }
                _ => {}
            }
        };
        match &tag {
            Some(tag) => connections.spawn(with_log_tag(Arc::clone(tag), task)),
            None => connections.spawn(task),
        };
    };
    loop {
        tokio::select! {
            biased;
            _ = retire.wait() => {
                if let Some(mut lease) = agy_lease.take() {
                    lease.release();
                }
                if let Some(mut lease) = grok_lease.take() {
                    lease.release();
                }
                return Ok(());
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, remote)) => {
                    spawn_connection(&mut tasks.connections, stream, remote, EntryPoint::Main);
                }
                Err(error) => {
                    return Err(anyhow::Error::new(error).context("failed to accept local proxy connection"));
                }
            },
            accepted = async {
                match &desktop_listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => match accepted {
                Ok((stream, remote)) => {
                    spawn_connection(&mut tasks.connections, stream, remote, EntryPoint::ClaudeDesktop);
                }
                Err(error) => {
                    // Desktop is degraded; the main listener goes on.
                    eprintln!("Claude Desktop listener stopped after accept error: {error}");
                    desktop_listener = None;
                    update(status, |status| status.desktop = Desktop::Degraded);
                }
            },
            accepted = async {
                match &agy_listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => match accepted {
                Ok((stream, remote)) => {
                    spawn_connection(&mut tasks.connections, stream, remote, EntryPoint::Agy);
                }
                Err(error) => {
                    eprintln!("agy listener stopped after accept error: {error}");
                    agy_listener = None;
                    if let Some(mut lease) = agy_lease.take() {
                        lease.release();
                    }
                    // P2 #10: stop & join agy_poller and retire agy_rt so
                    // `agy-providers.applied.lock` is released immediately.
                    let _ = agy_poller_stop_tx.send(true);
                    if let Some(poller) = tasks.agy_poller.take() {
                        let _ = poller.await;
                    }
                    if let Some(agy_rt) = state.agy_route_runtime().cloned() {
                        let _ = spawn_blocking_env(move || agy_rt.retire()).await;
                    }
                    if state.agy_required {
                        return Err(anyhow::Error::new(error).context(
                            "standalone Antigravity listener stopped after accept error",
                        ));
                    }
                }
            },
            accepted = async {
                match &grok_listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => match accepted {
                Ok((stream, remote)) => {
                    spawn_connection(&mut tasks.connections, stream, remote, EntryPoint::Grok);
                }
                Err(error) => {
                    eprintln!("grok listener stopped after accept error: {error}");
                    grok_listener = None;
                    if let Some(mut lease) = grok_lease.take() {
                        lease.release();
                    }
                    // Stop & join grok_poller and retire grok_rt so
                    // `grok-providers.applied.lock` is released immediately.
                    let _ = grok_poller_stop_tx.send(true);
                    if let Some(poller) = tasks.grok_poller.take() {
                        let _ = poller.await;
                    }
                    if let Some(grok_rt) = state.grok_route_runtime().cloned() {
                        let _ = spawn_blocking_env(move || grok_rt.retire()).await;
                    }
                    if state.grok_required {
                        return Err(anyhow::Error::new(error).context(
                            "standalone Grok listener stopped after accept error",
                        ));
                    }
                }
            },
            ended = async {
                match tasks.poller.as_mut() {
                    Some(poller) => poller.await,
                    None => std::future::pending().await,
                }
            } => {
                tasks.poller = None;
                return Err(match ended {
                    Ok(Ok(())) => anyhow::anyhow!("the provider store poller stopped"),
                    Ok(Err(error)) => anyhow::anyhow!(error),
                    Err(error) => anyhow::anyhow!("the provider store poller failed: {error}"),
                });
            }
            ended = async {
                match tasks.codex_poller.as_mut() {
                    Some(poller) => poller.await,
                    None => std::future::pending().await,
                }
            } => {
                tasks.codex_poller = None;
                return Err(match ended {
                    Ok(Ok(())) => anyhow::anyhow!("the codex provider store poller stopped"),
                    Ok(Err(error)) => anyhow::anyhow!(error),
                    Err(error) => anyhow::anyhow!("the codex provider store poller failed: {error}"),
                });
            }
            ended = async {
                match tasks.agy_poller.as_mut() {
                    Some(poller) => poller.await,
                    None => std::future::pending().await,
                }
            } => {
                tasks.agy_poller = None;
                return Err(match ended {
                    Ok(Ok(())) => anyhow::anyhow!("the agy provider store poller stopped"),
                    Ok(Err(error)) => anyhow::anyhow!(error),
                    Err(error) => anyhow::anyhow!("the agy provider store poller failed: {error}"),
                });
            }
            ended = async {
                match tasks.grok_poller.as_mut() {
                    Some(poller) => poller.await,
                    None => std::future::pending().await,
                }
            } => {
                tasks.grok_poller = None;
                return Err(match ended {
                    Ok(Ok(())) => anyhow::anyhow!("the grok provider store poller stopped"),
                    Ok(Err(error)) => anyhow::anyhow!(error),
                    Err(error) => anyhow::anyhow!("the grok provider store poller failed: {error}"),
                });
            }
            ended = async {
                match tasks.refresh.as_mut() {
                    Some(refresh) => refresh.await,
                    None => std::future::pending().await,
                }
            } => {
                // Recoverable on its own: restarted.
                if let Err(error) = ended {
                    eprintln!("upstream proxy refresh failed: {error}; restarting it");
                }
                tasks.refresh = Some(state.http.upstream().spawn_refresh_until(retire.receiver()));
            }
            Some(joined) = tasks.connections.join_next(), if !tasks.connections.is_empty() => {
                if let Err(error) = joined
                    && error.is_panic()
                {
                    eprintln!("a local proxy connection panicked: {error}");
                }
            }
            _ = writer_check.tick(), if waiting_for_writer => {
                if let Some(profiles) = &state.profiles {
                    match profiles.bound_state() {
                        Bound::Active | Bound::Inactive => {
                            waiting_for_writer = false;
                            update(status, |status| {
                                status.phase = Phase::Running;
                                status.reason = None;
                            });
                        }
                        Bound::WriterWait => {}
                        Bound::Refused(reason) => bail!("provider store: {reason}"),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excluded_cas_are_this_and_every_other_managed_one() {
        let mut managed = ManagedSet {
            env_tag: String::new(),
            listens: Vec::new(),
            ca_pems: vec!["B".to_string(), "C\n".to_string()],
            blocking: None,
            complete: true,
        };
        assert_eq!(managed.excluded_ca_pem("A"), "A\nB\nC\n");
        // Not every CA known: none at all (bundled roots only upstream).
        managed.complete = false;
        assert_eq!(managed.excluded_ca_pem("A"), "");
    }

    #[test]
    fn a_desktop_write_needs_the_current_unretired_generation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("desktop/claude/state/model.json");
        let shared = EnvShared::new();
        let retire = Retire::new();
        shared.current_generation.store(1, Ordering::SeqCst);
        let guard = DesktopGuard {
            shared: Arc::clone(&shared),
            generation: 1,
            retire: Arc::clone(&retire),
        };
        guard.write(&path, b"one").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"one");
        // Draining: still the current generation, but retired.
        retire.retire();
        assert!(guard.write(&path, b"two").is_err());
        // A later generation took over (an old one that was never retired).
        let old = DesktopGuard {
            shared: Arc::clone(&shared),
            generation: 1,
            retire: Retire::new(),
        };
        shared.current_generation.store(2, Ordering::SeqCst);
        assert!(old.write(&path, b"three").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"one");
    }

    /// The agy endpoint published by a new generation is never removed by
    /// a retired or superseded one.
    #[test]
    fn a_retired_generation_never_removes_the_agy_endpoint() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(crate::agy_credentials::ENDPOINT_FILE);
        let shared = EnvShared::new();
        shared.current_generation.store(2, Ordering::SeqCst);
        let old = DesktopGuard {
            shared: Arc::clone(&shared),
            generation: 1,
            retire: Retire::new(),
        };
        fs::write(&path, b"new").unwrap();
        assert!(
            old.guarded(|| crate::agy_credentials::remove_if_present(&path))
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let current = DesktopGuard {
            shared: Arc::clone(&shared),
            generation: 2,
            retire: Retire::new(),
        };
        current
            .guarded(|| crate::agy_credentials::remove_if_present(&path))
            .unwrap();
        assert!(!path.exists());
        // Already gone: no error.
        current
            .guarded(|| crate::agy_credentials::remove_if_present(&path))
            .unwrap();
    }

    /// Log lines carry the environment only inside its tasks and blocking
    /// calls (`svc_log!` in a plain process prints as `eprintln!` did).
    #[tokio::test]
    async fn the_log_tag_follows_tasks_and_blocking_calls() {
        assert_eq!(log_tag(), None);
        let tag: Arc<str> = Arc::from("codex-0123456789abcdef01234567");
        let seen = with_log_tag(Arc::clone(&tag), async {
            let task = log_tag();
            let blocking = spawn_blocking_env(log_tag).await.unwrap();
            (task, blocking)
        })
        .await;
        assert_eq!(seen, (Some(Arc::clone(&tag)), Some(Arc::clone(&tag))));
        assert_eq!(spawn_blocking_env(log_tag).await.unwrap(), None);
        assert_eq!(log_tag(), None);
        // Tasks spawned from a tagged task keep the tag (the poller, the
        // refresh task); a blocking call that panicked leaves no tag behind
        // on its thread.
        let spawned = with_log_tag(Arc::clone(&tag), async {
            spawn_env(async { log_tag() }).await.unwrap()
        })
        .await;
        assert_eq!(spawned, Some(Arc::clone(&tag)));
    }

    #[test]
    fn a_panicking_blocking_call_leaves_no_tag_behind() {
        let tag: Arc<str> = Arc::from("codex-0123456789abcdef01234567");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let panicked = runtime.block_on(with_log_tag(Arc::clone(&tag), async {
            spawn_blocking_env(|| panic!("a blocking call that panics")).await
        }));
        assert!(panicked.is_err());
        let after = runtime.block_on(async { spawn_blocking_env(log_tag).await.unwrap() });
        assert_eq!(after, None);
        runtime.shutdown_background();
    }

    #[tokio::test]
    async fn retirement_is_seen_by_waiters_before_and_after() {
        let retire = Retire::new();
        let waiter = {
            let retire = Arc::clone(&retire);
            tokio::spawn(async move { retire.wait().await })
        };
        retire.retire();
        waiter.await.unwrap();
        // Already retired: completes at once.
        tokio::time::timeout(Duration::from_secs(1), retire.wait())
            .await
            .unwrap();
        assert!(retire.is_retired());
    }

    #[tokio::test]
    async fn wait_by_clears_completed_handles_so_timeout_recovery_never_double_awaits() {
        let mut fast = Some(tokio::spawn(async { 1u32 }));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let mut slow = Some(tokio::spawn(async move {
            let _ = rx.await;
            2u32
        }));
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let (fast_done, slow_done) =
            tokio::join!(wait_by(deadline, &mut fast), wait_by(deadline, &mut slow),);
        assert!(fast_done);
        assert!(!slow_done);
        assert!(fast.is_none());
        assert!(slow.is_some());

        // Release the slow task and run the exact recovery pattern from serve().
        let _ = tx.send(());
        if let Some(handle) = fast {
            let _ = handle.await;
        }
        if let Some(handle) = slow {
            assert_eq!(handle.await.unwrap(), 2);
        }
    }
}
