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
        let previous = BLOCKING_TAG.with(|cell| cell.replace(tag));
        let result = work();
        BLOCKING_TAG.with(|cell| *cell.borrow_mut() = previous);
        result
    })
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
    names.sort();
    names.dedup();
    names
}

/// The trace queue's capacity (records); more are dropped and counted.
const TRACE_QUEUE: usize = 4096;

enum TraceMessage {
    Record(Vec<u8>),
    Flush(std::sync::mpsc::Sender<()>),
}

/// The process's one trace writer: a thread of its own fed through a
/// bounded queue, so a slow disk never holds up a request.
struct TraceWriter {
    sender: std::sync::mpsc::SyncSender<TraceMessage>,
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
            let (sender, receiver) = std::sync::mpsc::sync_channel(TRACE_QUEUE);
            std::thread::Builder::new()
                .name(format!("{}-trace", BRAND.binary_name))
                .spawn(move || {
                    for message in receiver {
                        match message {
                            TraceMessage::Record(bytes) => {
                                let _ = file.write_all(&bytes);
                            }
                            TraceMessage::Flush(done) => {
                                let _ = file.flush();
                                let _ = done.send(());
                            }
                        }
                    }
                })
                .map_err(|error| error.to_string())?;
            eprintln!("OpenAI trace enabled path={}", path.display());
            Ok(TraceWriter {
                sender,
                dropped: AtomicU64::new(0),
            })
        })
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error}"))
}

/// Writes out every queued trace record (at most 2 s); reports how many
/// were dropped. Nothing when tracing never started.
pub(crate) fn flush_trace() -> Option<u64> {
    let writer = TRACE_WRITER.get()?.as_ref().ok()?;
    let (done, flushed) = std::sync::mpsc::channel();
    if writer.sender.send(TraceMessage::Flush(done)).is_ok() {
        let _ = flushed.recv_timeout(Duration::from_secs(2));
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
        if self
            .writer
            .sender
            .try_send(TraceMessage::Record(bytes))
            .is_err()
        {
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
        let _lock = self
            .shared
            .desktop
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if self.shared.current_generation.load(Ordering::SeqCst) != self.generation
            || self.retire.is_retired()
        {
            bail!("this proxy generation was retired; Desktop state is not written");
        }
        crate::claude_desktop::private_write(path, bytes)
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
    /// Every other managed environment's CA certificate (PEM).
    pub(crate) ca_pems: Vec<String>,
}

impl ManagedSet {
    /// The CA certificates never trusted upstream: this environment's and
    /// every other managed one's.
    pub(crate) fn excluded_ca_pem(&self, own: &str) -> String {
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
    /// Retirement step 3 is done (the provider writer lock is released):
    /// the next generation may start.
    pub(crate) released: bool,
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
            released: false,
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
    /// never takes one).
    pub(crate) reserved_ports: Vec<u16>,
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

/// Serves one generation until it is retired, then retires it in the fixed
/// order (§2.4) and returns once every one of its tasks ended. An error is
/// a failure of the generation (its tasks and descriptors are released by
/// the time it returns).
pub(crate) async fn serve(spec: GenerationSpec) -> Result<()> {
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
    let mut state = State::build(cfg, env, Some(&managed)).map_err(|error| {
        start_failure(crate::service_registry::reason::CONFIG_UNREADABLE, error)
    })?;
    state.profiles = profiles.map(Arc::new);
    state.retire = Some(Arc::clone(&retire));
    state.desktop_guard = Some(DesktopGuard {
        shared: Arc::clone(&shared),
        generation,
        retire: Arc::clone(&retire),
    });
    let state = Arc::new(state);
    eprintln!(
        "upstream proxy: {}",
        state.http.upstream().snapshot().description()
    );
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
    let bound = listener
        .local_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| state.listen.clone());
    update(&status, |status| status.listen = Some(bound.clone()));
    // Only after the bind (a failed start leaves no refresh task behind).
    let mut refresh = Some(state.http.upstream().spawn_refresh_until(retire.receiver()));
    let first = match &state.profiles {
        Some(profiles) => {
            update(&status, |status| {
                status.profile_run_id = Some(profiles.run_id().to_string())
            });
            let profiles = Arc::clone(profiles);
            let _permit = Arc::clone(&shared.blocking).acquire_owned().await?;
            let bound = bound.clone();
            spawn_blocking_env(move || profiles.bound(&bound))
                .await
                .map_err(|error| anyhow::anyhow!("the first provider apply failed: {error}"))?
        }
        None => Bound::Active,
    };
    let mut waiting_for_writer = false;
    match first {
        Bound::Active | Bound::Inactive => update(&status, |status| {
            status.phase = Phase::Running;
            status.reason = None;
        }),
        Bound::WriterWait => {
            waiting_for_writer = true;
            update(&status, |status| {
                status.reason = Some(crate::service_registry::reason::WRITER_WAIT.to_string())
            });
        }
        Bound::Refused(reason) => {
            retire.retire();
            if let Some(refresh) = refresh.take() {
                let _ = refresh.await;
            }
            bail!("provider store: {reason}");
        }
    }
    let mut poller = state.profiles.as_ref().and_then(|profiles| {
        profiles.spawn_poller_until(retire.receiver(), Arc::clone(&shared.blocking))
    });
    let mut desktop_listener = match crate::claude_desktop::bind_if_initialized_avoiding(
        state.desktop_config_root.as_deref(),
        &state.listen,
        &reserved_ports,
    )
    .await
    {
        Ok(Some(listener)) => {
            let address = listener
                .local_addr()
                .ok()
                .map(|address| address.to_string());
            update(&status, |status| {
                status.desktop = Desktop::Ok;
                status.desktop_listen = address;
            });
            Some(listener)
        }
        Ok(None) => None,
        Err(error) => {
            eprintln!("Claude Desktop listener unavailable: {error:#}");
            update(&status, |status| status.desktop = Desktop::Degraded);
            None
        }
    };
    eprintln!(
        "{brand_binary} local proxy listening on http://{bound} (generation {generation})",
        brand_binary = BRAND.binary_name
    );
    let mut connections = tokio::task::JoinSet::new();
    let mut writer_check = tokio::time::interval(WRITER_RECHECK);
    writer_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let tag = log_tag();
    let spawn_connection = |connections: &mut tokio::task::JoinSet<()>,
                            state: &Arc<State>,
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
    let outcome: Result<()> = loop {
        tokio::select! {
            biased;
            _ = retire.wait() => break Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((stream, remote)) => {
                    spawn_connection(&mut connections, &state, stream, remote, EntryPoint::Main);
                }
                Err(error) => {
                    break Err(anyhow::Error::new(error).context("failed to accept local proxy connection"));
                }
            },
            accepted = async {
                match &desktop_listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => match accepted {
                Ok((stream, remote)) => {
                    spawn_connection(&mut connections, &state, stream, remote, EntryPoint::ClaudeDesktop);
                }
                Err(error) => {
                    // Desktop is degraded; the main listener goes on.
                    eprintln!("Claude Desktop listener stopped after accept error: {error}");
                    desktop_listener = None;
                    update(&status, |status| status.desktop = Desktop::Degraded);
                }
            },
            ended = async {
                match poller.as_mut() {
                    Some(poller) => poller.await,
                    None => std::future::pending().await,
                }
            } => {
                poller = None;
                break Err(match ended {
                    Ok(Ok(())) => anyhow::anyhow!("the provider store poller stopped"),
                    Ok(Err(error)) => anyhow::anyhow!(error),
                    Err(error) => anyhow::anyhow!("the provider store poller failed: {error}"),
                });
            }
            ended = async {
                match refresh.as_mut() {
                    Some(refresh) => refresh.await,
                    None => std::future::pending().await,
                }
            } => {
                // Recoverable on its own: restarted.
                if let Err(error) = ended {
                    eprintln!("upstream proxy refresh failed: {error}; restarting it");
                }
                refresh = Some(state.http.upstream().spawn_refresh_until(retire.receiver()));
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            _ = writer_check.tick(), if waiting_for_writer => {
                if let Some(profiles) = &state.profiles {
                    match profiles.bound_state() {
                        Bound::Active | Bound::Inactive => {
                            waiting_for_writer = false;
                            update(&status, |status| {
                                status.phase = Phase::Running;
                                status.reason = None;
                            });
                        }
                        Bound::WriterWait => {}
                        Bound::Refused(reason) => break Err(anyhow::anyhow!("provider store: {reason}")),
                    }
                }
            }
        }
    };
    // Retirement, in order (§2.4). 1: retired, listeners closed.
    retire.retire();
    if outcome.is_ok() {
        update(&status, |status| status.phase = Phase::Draining);
    }
    drop(listener);
    drop(desktop_listener);
    // 3: the provider runtime never applies or writes again and releases
    // its lock; the tick under way is awaited.
    if let Some(profiles) = &state.profiles {
        profiles.retire();
    }
    if let Some(poller) = poller.take() {
        let _ = poller.await;
    }
    update(&status, |status| status.released = true);
    // 5: the refresh task ends with the generation.
    if let Some(refresh) = refresh.take() {
        let _ = refresh.await;
    }
    // 2: dispatched requests get the grace, then are stopped.
    let drained = tokio::time::timeout(DRAIN_GRACE, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    eprintln!(
        "{brand_binary} local proxy generation {generation} stopped",
        brand_binary = BRAND.binary_name
    );
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excluded_cas_are_this_and_every_other_managed_one() {
        let managed = ManagedSet {
            env_tag: String::new(),
            listens: Vec::new(),
            ca_pems: vec!["B".to_string(), "C\n".to_string()],
        };
        assert_eq!(managed.excluded_ca_pem("A"), "A\nB\nC\n");
        assert_eq!(ManagedSet::default().excluded_ca_pem("A"), "A");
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
}
