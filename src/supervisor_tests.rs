//! The supervisor's state machine in this process (no service manager is
//! involved): slots and generations driven by a registry in a temporary
//! root, observed through the receipt and the listeners.
use super::*;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

/// A temporary program root and home.
struct Root {
    _temporary: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl Root {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let base = crate::environment_scope::normalize(temporary.path()).unwrap();
        let root = base.join("root");
        let home = base.join("home");
        crate::private_file::create_state_dir(&root).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        Self {
            _temporary: temporary,
            root,
            home,
        }
    }

    /// Lays out environment `family` (`None`: the default one) listening on
    /// `listen`; its id.
    fn environment(&self, family: Option<&str>, listen: &str) -> EnvId {
        let (id, dir) = match family {
            None => (EnvId::Default, self.root.clone()),
            Some(family) => {
                let product = self.root.parent().unwrap().join(format!(
                    "project-{family}-{}",
                    uuid::Uuid::new_v4().simple()
                ));
                std::fs::create_dir_all(&product).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&product, std::fs::Permissions::from_mode(0o700))
                        .unwrap();
                }
                let product = crate::environment_scope::normalize(&product).unwrap();
                let id = EnvId::parse(&crate::environment_scope::environment_name(
                    family, &product,
                ))
                .unwrap();
                let dir = id.dir(&self.root);
                crate::private_file::create_state_dir(&self.root.join("environments")).unwrap();
                crate::private_file::create_state_dir(&dir).unwrap();
                crate::private_file::write(
                    &dir.join(crate::environment_scope::PRODUCT_DIR_FILENAME),
                    product.to_str().unwrap().as_bytes(),
                )
                .unwrap();
                (id, dir)
            }
        };
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        let ca_cert = dir.join("ca.pem");
        let ca_key = dir.join("ca.key");
        std::fs::write(&ca_cert, cert.pem()).unwrap();
        std::fs::write(&ca_key, key.serialize_pem()).unwrap();
        self.write_config(id, listen, &ca_cert, &ca_key);
        id
    }

    fn write_config(&self, id: EnvId, listen: &str, ca_cert: &Path, ca_key: &Path) {
        let config = serde_json::json!({
            "version": crate::CONFIG_VERSION.get(),
            "base_url": "http://127.0.0.1:9",
            "api_key": "sk-test-supervisor",
            "listen": listen,
            "ca_cert_path": ca_cert.to_string_lossy(),
            "ca_key_path": ca_key.to_string_lossy(),
        });
        std::fs::write(
            id.dir(&self.root).join(crate::CONFIG_FILENAME.get()),
            serde_json::to_vec_pretty(&config).unwrap(),
        )
        .unwrap();
    }

    fn registry(&self, revision: u64, entries: &[(EnvId, bool, u64)]) {
        self.registry_of("instance-1", revision, entries);
    }

    fn registry_of(&self, instance: &str, revision: u64, entries: &[(EnvId, bool, u64)]) {
        let registry = Registry {
            schema: 1,
            instance: instance.to_string(),
            revision,
            environments: entries
                .iter()
                .map(|(id, enabled, restart)| {
                    (
                        id.to_string(),
                        registry::Entry {
                            enabled: *enabled,
                            restart: *restart,
                            origin: None,
                            hold: None,
                        },
                    )
                })
                .collect(),
        };
        registry::write_registry(&self.root, &registry).unwrap();
    }

    fn supervisor(&self) -> Supervisor {
        let pid = std::process::id();
        Supervisor::new(
            self.root.clone(),
            self.home.clone(),
            RunInfo {
                id: uuid::Uuid::new_v4().to_string(),
                pid,
                started: registry::process_start(pid).unwrap(),
                program: String::new(),
                version: crate::runtime::version().to_string(),
                inputs: Vec::new(),
            },
        )
        .unwrap()
    }

    fn receipt(&self) -> Option<ServiceReceipt> {
        registry::read_receipt(&self.root)
    }

    /// Waits (at most 20 s) for a receipt that satisfies `ready`.
    fn wait(&self, what: &str, ready: impl Fn(&ServiceReceipt) -> bool) -> ServiceReceipt {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(receipt) = self.receipt()
                && ready(&receipt)
            {
                return receipt;
            }
            assert!(Instant::now() < deadline, "{what}: {:#?}", self.receipt());
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// A supervisor serving on its own thread until dropped.
struct Running {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Running {
    fn start(supervisor: Supervisor) -> Self {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let mut supervisor = supervisor;
            let control = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let deadline = control.block_on(supervisor.serve(async {
                let _ = stopped.await;
            }));
            supervisor.finish(deadline);
        });
        Self {
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// Stops it; how long that took.
    fn stop(&mut self) -> Duration {
        let started = Instant::now();
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
        started.elapsed()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
    }
}

fn slot(receipt: &ServiceReceipt, id: EnvId) -> Option<&EnvReceipt> {
    receipt.environments.get(&id.to_string())
}

fn state_of(receipt: &ServiceReceipt, id: EnvId) -> Option<SlotState> {
    slot(receipt, id).map(|slot| slot.state)
}

fn listen_of(receipt: &ServiceReceipt, id: EnvId) -> SocketAddr {
    slot(receipt, id)
        .and_then(|slot| slot.listen.as_deref())
        .unwrap()
        .parse()
        .unwrap()
}

/// `CONNECT api.anthropic.com:443` on `address`: the proxy's answer line,
/// or `None` when the connection was closed without one.
fn connect_answer(address: SocketAddr) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        .ok()?;
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return None,
        }
    }
    Some(String::from_utf8_lossy(&head).trim().to_string())
}

/// Whether the peer closed `stream` within `within` (no data).
fn closed_within(stream: &mut TcpStream, within: Duration) -> bool {
    stream.set_read_timeout(Some(within)).unwrap();
    let mut byte = [0_u8; 1];
    match stream.read(&mut byte) {
        Ok(read) => read == 0,
        Err(error) => !matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// A TLS connection to `api.anthropic.com` through `address`, trusting
/// only `ca`, that answered one request and stays open (keep-alive).
fn keep_alive(address: SocketAddr, ca: &Path) -> Tls {
    let mut tcp = TcpStream::connect(address).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
        .unwrap();
    let mut answer = [0_u8; 39];
    tcp.read_exact(&mut answer).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::fs::read(ca).unwrap().as_slice()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connection = rustls::ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from("api.anthropic.com").unwrap(),
    )
    .unwrap();
    let mut tls = rustls::StreamOwned::new(connection, tcp);
    tls.write_all(b"GET /api/hello HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tls.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_string();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    tls.read_exact(&mut body).unwrap();
    tls
}

/// Whether the peer ended the TLS connection within `within`.
fn tls_closed_within(tls: &mut Tls, within: Duration) -> bool {
    tls.sock.set_read_timeout(Some(within)).unwrap();
    let mut byte = [0_u8; 1];
    match tls.read(&mut byte) {
        Ok(read) => read == 0,
        Err(error) => !matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

/// Each registered environment gets its own generation on its own
/// listener; stopping, restarting and removing one leaves the other alone,
/// and the receipt records every step.
#[test]
fn environments_start_stop_and_restart_independently() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    let b = root.environment(Some("claude"), "127.0.0.1:0");
    root.registry(1, &[(a, true, 0), (b, true, 0)]);
    let mut running = Running::start(root.supervisor());
    let receipt = root.wait("both running", |receipt| {
        state_of(receipt, a) == Some(SlotState::Running)
            && state_of(receipt, b) == Some(SlotState::Running)
    });
    assert_eq!(receipt.registry.observed_revision, Some(1));
    assert_eq!(receipt.registry.instance.as_deref(), Some("instance-1"));
    let (listen_a, listen_b) = (listen_of(&receipt, a), listen_of(&receipt, b));
    assert_ne!(listen_a, listen_b);
    assert_eq!(slot(&receipt, b).unwrap().generation, 1);
    // A connection to A waiting for its first request.
    let mut idle_a = TcpStream::connect(listen_a).unwrap();
    // B stops: its listener closes, A keeps serving (and keeps its
    // connection).
    root.registry(2, &[(a, true, 0), (b, false, 0)]);
    let receipt = root.wait("B stopped", |receipt| {
        receipt.registry.observed_revision == Some(2)
            && state_of(receipt, b) == Some(SlotState::Stopped)
    });
    assert!(!slot(&receipt, b).unwrap().enabled_seen);
    assert!(slot(&receipt, b).unwrap().listen.is_none());
    assert!(TcpStream::connect(listen_b).is_err());
    assert_eq!(state_of(&receipt, a), Some(SlotState::Running));
    assert_eq!(
        connect_answer(listen_a).as_deref(),
        Some("HTTP/1.1 200 Connection Established")
    );
    idle_a
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
        .unwrap();
    let mut answer = [0_u8; 12];
    idle_a.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"HTTP/1.1 200");
    // B starts again (a new generation), then restarts.
    root.registry(3, &[(a, true, 0), (b, true, 0)]);
    let receipt = root.wait("B running again", |receipt| {
        state_of(receipt, b) == Some(SlotState::Running)
    });
    assert_eq!(slot(&receipt, b).unwrap().generation, 2);
    let generation_a = slot(&receipt, a).unwrap().generation;
    root.registry(4, &[(a, true, 0), (b, true, 1)]);
    let receipt = root.wait("B restarted", |receipt| {
        slot(receipt, b).is_some_and(|slot| {
            slot.state == SlotState::Running && slot.applied_restart == 1 && slot.generation == 3
        })
    });
    assert_eq!(slot(&receipt, a).unwrap().generation, generation_a);
    // B unregistered: stopped, reported as such.
    root.registry(5, &[(a, true, 0)]);
    let receipt = root.wait("B unregistered", |receipt| {
        slot(receipt, b).is_some_and(|slot| {
            slot.state == SlotState::Stopped && slot.reason.as_deref() == Some(reason::UNREGISTERED)
        })
    });
    assert_eq!(state_of(&receipt, a), Some(SlotState::Running));
    // The service stops within its budget and leaves no run behind.
    let took = running.stop();
    assert!(took < STOP_BUDGET + Duration::from_secs(2), "{took:?}");
    let receipt = root.receipt().unwrap();
    assert!(receipt.run.is_none());
    assert!(TcpStream::connect(listen_a).is_err());
}

/// A retired generation closes the connections that wait for a request
/// (an old keep-alive connection, a first request, a TLS handshake after
/// CONNECT) at once instead of after the grace, and the next generation
/// serves.
#[test]
fn a_restart_closes_idle_connections_at_once() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    root.registry(1, &[(a, true, 0)]);
    let _running = Running::start(root.supervisor());
    let receipt = root.wait("running", |receipt| {
        state_of(receipt, a) == Some(SlotState::Running)
    });
    let listen = listen_of(&receipt, a);
    let mut idle = keep_alive(listen, &root.root.join("ca.pem"));
    let mut waiting = TcpStream::connect(listen).unwrap();
    let mut handshake = TcpStream::connect(listen).unwrap();
    handshake
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
        .unwrap();
    let mut answer = [0_u8; 39];
    handshake.read_exact(&mut answer).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let restarted = Instant::now();
    root.registry(2, &[(a, true, 1)]);
    assert!(tls_closed_within(&mut idle, Duration::from_secs(4)));
    assert!(closed_within(&mut waiting, Duration::from_secs(4)));
    assert!(closed_within(&mut handshake, Duration::from_secs(4)));
    assert!(
        restarted.elapsed() < generation::DRAIN_GRACE,
        "{:?}",
        restarted.elapsed()
    );
    root.wait("the next generation", |receipt| {
        slot(receipt, a)
            .is_some_and(|slot| slot.generation == 2 && slot.state == SlotState::Running)
    });
}

/// A connection-limited environment refuses its next connection at once;
/// another environment answers, and the limited one still answers on the
/// connections it holds.
#[test]
fn a_full_environment_leaves_the_others_usable() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    let b = root.environment(Some("codex"), "127.0.0.1:0");
    root.registry(1, &[(a, true, 0), (b, true, 0)]);
    let mut supervisor = root.supervisor();
    supervisor.connection_limit = 4;
    let _running = Running::start(supervisor);
    let receipt = root.wait("both running", |receipt| {
        state_of(receipt, a) == Some(SlotState::Running)
            && state_of(receipt, b) == Some(SlotState::Running)
    });
    let (listen_a, listen_b) = (listen_of(&receipt, a), listen_of(&receipt, b));
    let mut held = (0..4)
        .map(|_| TcpStream::connect(listen_a).unwrap())
        .collect::<Vec<_>>();
    std::thread::sleep(Duration::from_millis(300));
    // A is full: closed without an answer.
    assert_eq!(connect_answer(listen_a), None);
    // B is not affected.
    assert_eq!(
        connect_answer(listen_b).as_deref(),
        Some("HTTP/1.1 200 Connection Established")
    );
    // A still serves the connections it holds.
    held[0]
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
        .unwrap();
    let mut answer = [0_u8; 12];
    held[0].read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"HTTP/1.1 200");
    // A connection given back frees a place.
    held.truncate(2);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        connect_answer(listen_a).as_deref(),
        Some("HTTP/1.1 200 Connection Established")
    );
}

/// Damaged or surprising registries never stop what runs: an unreadable
/// one is reported and the last good state kept, a future schema is not
/// downgraded, a restored backup (same instance, lower revision) is
/// reported and ignored; a damaged config keeps the generation running
/// until a restart, which then fails.
#[test]
fn registry_and_config_damage_keep_the_last_good_state() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    root.registry(5, &[(a, true, 3)]);
    let _running = Running::start(root.supervisor());
    root.wait("running", |receipt| {
        state_of(receipt, a) == Some(SlotState::Running)
    });
    let path = registry::registry_path(&root.root);
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"{\"schema\":1,").unwrap();
    let receipt = root.wait("unreadable", |receipt| {
        receipt.registry.reason.as_deref() == Some(reason::REGISTRY_UNREADABLE)
    });
    assert_eq!(receipt.registry.observed_revision, Some(5));
    assert_eq!(state_of(&receipt, a), Some(SlotState::Running));
    std::fs::write(&path, br#"{"schema":9,"anything":true}"#).unwrap();
    root.wait("future schema", |receipt| {
        receipt.registry.reason.as_deref() == Some(reason::FUTURE_SCHEMA)
            && state_of(receipt, a) == Some(SlotState::Running)
    });
    std::fs::write(&path, &good).unwrap();
    root.wait("readable again", |receipt| receipt.registry.status == "ok");
    // A new registry (another instance) is accepted whatever its revision;
    // its restart counts are a new baseline (no restart from 0 < 5's).
    let generation = slot(&root.receipt().unwrap(), a).unwrap().generation;
    root.registry_of("instance-2", 1, &[(a, true, 0)]);
    let receipt = root.wait("another registry", |receipt| {
        receipt.registry.instance.as_deref() == Some("instance-2")
            && receipt.registry.status == "ok"
    });
    assert_eq!(slot(&receipt, a).unwrap().generation, generation);
    assert_eq!(slot(&receipt, a).unwrap().applied_restart, 0);
    // config.json damaged: still running, reported.
    let config = root.root.join(crate::CONFIG_FILENAME.get());
    let saved = std::fs::read(&config).unwrap();
    std::fs::write(&config, b"{not json").unwrap();
    let receipt = root.wait("config unreadable", |receipt| {
        slot(receipt, a).is_some_and(|slot| {
            slot.state == SlotState::Running
                && slot.reason.as_deref() == Some(reason::CONFIG_UNREADABLE)
        })
    });
    let listen = listen_of(&receipt, a);
    assert!(connect_answer(listen).is_some());
    // A restart now fails (and says why).
    root.registry_of("instance-2", 2, &[(a, true, 1)]);
    root.wait("restart failed", |receipt| {
        slot(receipt, a).is_some_and(|slot| {
            slot.state == SlotState::Failed
                && slot.reason.as_deref() == Some(reason::CONFIG_UNREADABLE)
        })
    });
    // Repaired: the next revision retries at once.
    std::fs::write(&config, saved).unwrap();
    root.registry_of("instance-2", 3, &[(a, true, 1)]);
    root.wait("running again", |receipt| {
        state_of(receipt, a) == Some(SlotState::Running)
    });
}

/// An environment whose directory disappears stops and is reported
/// missing; one whose identity cannot be confirmed never starts (and never
/// falls back to another directory); a held one does not run.
#[test]
fn missing_unconfirmed_and_held_environments_do_not_run() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    let b = root.environment(Some("claude"), "127.0.0.1:0");
    let c = root.environment(Some("codex"), "127.0.0.1:0");
    // C's record names another directory.
    crate::private_file::write(
        &c.dir(&root.root)
            .join(crate::environment_scope::PRODUCT_DIR_FILENAME),
        root.home.to_str().unwrap().as_bytes(),
    )
    .unwrap();
    let registry = Registry {
        schema: 1,
        instance: "instance-1".to_string(),
        revision: 1,
        environments: [
            (a, None),
            (
                b,
                Some(registry::Hold {
                    pid: 1,
                    started: "x".to_string(),
                }),
            ),
            (c, None),
        ]
        .into_iter()
        .map(|(id, hold)| {
            (
                id.to_string(),
                registry::Entry {
                    enabled: true,
                    restart: 0,
                    origin: None,
                    hold,
                },
            )
        })
        .collect(),
    };
    registry::write_registry(&root.root, &registry).unwrap();
    let _running = Running::start(root.supervisor());
    let receipt = root.wait("settled", |receipt| {
        state_of(receipt, a) == Some(SlotState::Running)
            && state_of(receipt, b) == Some(SlotState::Held)
            && state_of(receipt, c) == Some(SlotState::Failed)
    });
    assert_eq!(
        slot(&receipt, c).unwrap().reason.as_deref(),
        Some(reason::IDENTITY_UNCONFIRMED)
    );
    // B released and A's directory removed under it.
    let mut released = registry.clone();
    released.revision = 2;
    released.environments.get_mut(&b.to_string()).unwrap().hold = None;
    registry::write_registry(&root.root, &released).unwrap();
    root.wait("B running", |receipt| {
        state_of(receipt, b) == Some(SlotState::Running)
    });
    std::fs::remove_dir_all(b.dir(&root.root)).unwrap();
    root.wait("B missing", |receipt| {
        slot(receipt, b).is_some_and(|slot| {
            slot.state == SlotState::Failed && slot.reason.as_deref() == Some(reason::MISSING)
        })
    });
}

/// A generation retired before its start finished never becomes the
/// slot's generation: it ends without serving, and the next generation
/// takes the address.
#[test]
fn a_late_start_result_is_only_cleaned_up() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    root.registry(1, &[(a, true, 0)]);
    let mut supervisor = root.supervisor();
    supervisor.observe_registry();
    supervisor.reconcile(
        Change {
            revision: true,
            instance: false,
        },
        false,
    );
    let slot = supervisor.slots.get_mut(&a).unwrap();
    let first = slot.current.as_ref().unwrap().number;
    slot.retire_current();
    // Its retirement wins whatever point the start reached.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !supervisor.slots[&a]
        .draining
        .iter()
        .all(|old| old.task.is_finished())
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(supervisor.slots[&a].current.is_none());
    supervisor.reconcile(Change::default(), false);
    let slot = &supervisor.slots[&a];
    let second = slot.current.as_ref().unwrap();
    assert_eq!(second.number, first + 1);
    assert_eq!(
        slot.shared
            .current_generation
            .load(std::sync::atomic::Ordering::SeqCst),
        second.number
    );
}

const LEAK_CHILD: &str = "SUPERVISOR_TEST_LEAK_CHILD";

/// The open descriptors of this process.
#[cfg(target_os = "linux")]
fn open_descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

/// 100 failed starts in a row (the address is taken) leave the task count
/// and the descriptors where they were: every generation releases what it
/// opened. Runs in a child process of its own (other tests open files).
#[test]
fn repeated_start_failures_release_their_tasks_and_descriptors() {
    if std::env::var_os(LEAK_CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor::tests::repeated_start_failures_release_their_tasks_and_descriptors",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(LEAK_CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    let root = Root::new();
    let a = root.environment(None, &address);
    root.registry(1, &[(a, true, 0)]);
    let mut supervisor = root.supervisor();
    supervisor.observe_registry();
    supervisor.slots.insert(
        a,
        Slot::new(EnvShared::with_limit(generation::CONNECTION_LIMIT)),
    );
    let attempt = |supervisor: &mut Supervisor| {
        supervisor.start_slot(a);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !supervisor.slots[&a]
            .current
            .as_ref()
            .unwrap()
            .task
            .is_finished()
        {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let slot = supervisor.slots.get_mut(&a).unwrap();
        let ended = slot.current.take().unwrap();
        let outcome = futures_util::FutureExt::now_or_never(ended.task)
            .unwrap()
            .unwrap();
        assert_eq!(
            generation::failure_reason(&outcome.unwrap_err()),
            reason::PORT_IN_USE
        );
    };
    // Warm-up: one-time process state (roots, the crypto provider).
    for _ in 0..3 {
        attempt(&mut supervisor);
    }
    std::thread::sleep(Duration::from_millis(200));
    let tasks = supervisor.environments.metrics().num_alive_tasks();
    #[cfg(target_os = "linux")]
    let descriptors = open_descriptors();
    for _ in 0..100 {
        attempt(&mut supervisor);
    }
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(supervisor.environments.metrics().num_alive_tasks(), tasks);
    // Descriptors are counted on Linux only (no portable count).
    #[cfg(target_os = "linux")]
    assert_eq!(open_descriptors(), descriptors);
    drop(taken);
}

/// With one service per environment (the plain distribution), the
/// service's entry is no command: the same refusal as any unknown word.
#[test]
fn the_service_entry_is_an_unknown_command_with_one_service_per_environment() {
    assert_eq!(
        crate::policy().service_topology,
        crate::ServiceTopology::PerEnvironment
    );
    let refusal = |word: &str| {
        format!(
            "{:#}",
            crate::parse_command(&[word.to_string()]).unwrap_err()
        )
    };
    assert_eq!(
        refusal("__service"),
        refusal("__not-a-command").replace("__not-a-command", "__service")
    );
    assert!(refusal("__service").starts_with("Unknown command: __service"));
}

/// With one service per environment, none of the single service's entries
/// (migration, its probe, the replacement check, the refresh) is a command:
/// each is refused like an unknown word, before anything runs.
#[test]
fn the_single_service_entries_are_unknown_commands_with_one_service_per_environment() {
    assert_eq!(
        crate::policy().service_topology,
        crate::ServiceTopology::PerEnvironment
    );
    let refusal = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        format!("{:#}", crate::parse_command(&args).unwrap_err())
    };
    let unknown = refusal(&["__not-a-command"]);
    for args in [
        &["migrate"][..],
        &["migrate", "--stop-for-update", "--installed-exe", "dummy"],
        &["__migrate-probe", "discover"],
        &["__migrate-probe", "ports"],
        &["__migrate-probe", "stop"],
        &["__migrate-probe", "scan", "--installed-exe", "dummy"],
        &["__check-replaced", "--installed-exe", "dummy"],
        &["__service"],
        &["__service-refresh", "--stop"],
    ] {
        assert_eq!(
            refusal(args),
            unknown.replace("__not-a-command", args[0]),
            "{args:?}"
        );
    }
}

/// A registry that goes back (a lower revision of the same instance, or
/// other content at the same revision) is ignored for the rest of the
/// run, even if a later write looks fine; the state stays as it was.
#[test]
fn a_registry_that_went_back_is_ignored_until_the_service_restarts() {
    for backwards in [
        &[(3_u64, false)][..],
        // Same revision, other content.
        &[(5, false)],
    ] {
        let root = Root::new();
        let a = root.environment(None, "127.0.0.1:0");
        root.registry(5, &[(a, true, 0)]);
        let _running = Running::start(root.supervisor());
        root.wait("running", |receipt| {
            state_of(receipt, a) == Some(SlotState::Running)
        });
        for (revision, enabled) in backwards {
            root.registry(*revision, &[(a, *enabled, 0)]);
        }
        let receipt = root.wait("regressed", |receipt| {
            receipt.registry.reason.as_deref() == Some(reason::REVISION_REGRESSED)
        });
        assert_eq!(receipt.registry.observed_revision, Some(5));
        assert_eq!(state_of(&receipt, a), Some(SlotState::Running));
        // A later revision (or another instance) is not taken either.
        root.registry_of("instance-2", 9, &[(a, false, 0)]);
        std::thread::sleep(FULL_INTERVAL + Duration::from_millis(500));
        let receipt = root.receipt().unwrap();
        assert_eq!(
            receipt.registry.reason.as_deref(),
            Some(reason::REVISION_REGRESSED)
        );
        assert_eq!(state_of(&receipt, a), Some(SlotState::Running));
    }
}

/// An environment whose identity changes while it runs (its record now
/// names another directory) is stopped; a receipt removed from disk is
/// written again.
#[test]
fn a_running_environment_is_rechecked() {
    let root = Root::new();
    let b = root.environment(Some("claude"), "127.0.0.1:0");
    root.registry(1, &[(b, true, 0)]);
    let _running = Running::start(root.supervisor());
    root.wait("running", |receipt| {
        state_of(receipt, b) == Some(SlotState::Running)
    });
    std::fs::remove_file(registry::receipt_path(&root.root)).unwrap();
    root.wait("rewritten", |receipt| {
        state_of(receipt, b) == Some(SlotState::Running)
    });
    crate::private_file::write(
        &b.dir(&root.root)
            .join(crate::environment_scope::PRODUCT_DIR_FILENAME),
        root.home.to_str().unwrap().as_bytes(),
    )
    .unwrap();
    root.wait("identity no longer confirmed", |receipt| {
        slot(receipt, b).is_some_and(|slot| {
            slot.state == SlotState::Failed
                && slot.reason.as_deref() == Some(reason::IDENTITY_UNCONFIRMED)
        })
    });
}

/// A generation retired before its start: nothing is prepared (no file
/// written), nothing bound, no status reported.
#[test]
fn a_retired_start_has_no_effect() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    let before = tree(&root.root);
    let retire = Retire::new();
    retire.retire();
    let prepared = Prepare {
        root: root.root.clone(),
        home: root.home.clone(),
        id: a,
        others: Vec::new(),
        retire: Arc::clone(&retire),
    };
    assert!(prepared.prepare().unwrap().is_none());
    assert_eq!(tree(&root.root), before);
    // Prepared while still current, then retired before serving.
    let live = Retire::new();
    let ready = Prepare {
        root: root.root.clone(),
        home: root.home.clone(),
        id: a,
        others: Vec::new(),
        retire: Arc::clone(&live),
    }
    .prepare()
    .unwrap()
    .unwrap();
    let before = tree(&root.root);
    let status: StatusCell = Arc::new(Mutex::new(GenStatus::starting()));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime
        .block_on(generation::serve(GenerationSpec {
            cfg: ready.cfg,
            profiles: ready.profiles,
            env: ready.env,
            managed: ready.managed,
            reserved_ports: ready.reserved_ports,
            shared: EnvShared::with_limit(4),
            generation: 1,
            retire,
            status: Arc::clone(&status),
        }))
        .unwrap();
    let status = status.lock().unwrap().clone();
    assert!(status.listen.is_none());
    assert_eq!(status.phase, Phase::Starting);
    assert_eq!(tree(&root.root), before);
}

/// Everything under `root` (sorted), with sizes.
fn tree(root: &Path) -> Vec<(PathBuf, u64)> {
    let mut entries = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            if metadata.is_dir() {
                pending.push(path.clone());
            }
            entries.push((path, metadata.len()));
        }
    }
    entries.sort();
    entries
}

/// The managed set of a generation: complete only when every other
/// environment's configuration names a listener and a CA that parses on
/// its own; what a running generation serves with is added but never
/// completes it. Unreadable configurations make the reserved ports
/// unknown.
#[test]
fn the_managed_set_is_complete_only_with_every_listener_and_ca() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:41001");
    let b = root.environment(Some("claude"), "127.0.0.1:41002");
    let prepare = |served: Option<(String, String)>| Prepare {
        root: root.root.clone(),
        home: root.home.clone(),
        id: a,
        others: vec![(b, served)],
        retire: Retire::new(),
    };
    let (managed, reserved) = prepare(None).managed();
    assert!(managed.complete);
    assert_eq!(managed.listens, ["127.0.0.1:41002".parse().unwrap()]);
    assert_eq!(managed.ca_pems.len(), 1);
    assert_eq!(reserved, Some(vec![41001, 41002]));
    let b_ca = managed.ca_pems[0].clone();
    // B's config damaged: incomplete, unless B's running generation is
    // known; the reserved ports are not known any more.
    let config = b.dir(&root.root).join(crate::CONFIG_FILENAME.get());
    let saved = std::fs::read(&config).unwrap();
    std::fs::write(&config, b"{damaged").unwrap();
    let (managed, reserved) = prepare(None).managed();
    assert!(!managed.complete);
    assert_eq!(managed.excluded_ca_pem("own"), "");
    assert_eq!(reserved, None);
    // A running generation of B does not make its unreadable configuration
    // known (its listener and CA are still excluded).
    let (managed, _) = prepare(Some(("127.0.0.1:41002".to_string(), b_ca.clone()))).managed();
    assert!(!managed.complete);
    assert_eq!(managed.ca_pems, std::slice::from_ref(&b_ca));
    assert_eq!(managed.listens, ["127.0.0.1:41002".parse().unwrap()]);
    // A CA file that is not a certificate.
    std::fs::write(&config, saved).unwrap();
    std::fs::write(b.dir(&root.root).join("ca.pem"), b"not a certificate").unwrap();
    let (managed, _) = prepare(None).managed();
    assert!(!managed.complete);
    // A new CA unreadable: the running generation's CA does not stand in.
    let (managed, _) = prepare(Some(("127.0.0.1:41002".to_string(), b_ca.clone()))).managed();
    assert!(!managed.complete);
    assert!(!ca_parses(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    ));
    assert!(ca_parses(&b_ca));
}

const DISPATCH_CHILD: &str = "SUPERVISOR_TEST_DISPATCH_CHILD";
const DISPATCH_MARKER: &str = "dispatch-result ";

/// The real entry of a distribution with one service per environment
/// (`Features::none()`, in one child process of its own): `__service`,
/// `__service --detached` and an unknown word get the same refusal (the
/// same error, no output) and nothing is written in the home.
#[test]
fn the_service_entry_is_dispatched_as_an_unknown_command_without_the_single_service() {
    const CASES: [&str; 3] = ["__not-a-command", "__service", "__service --detached"];
    if std::env::var_os(DISPATCH_CHILD).is_some() {
        for case in CASES {
            let result = crate::run_with_args(
                &crate::brand_test::KTEST_BRAND,
                crate::RuntimeContext {
                    version: "9.9.9",
                    gateway: &crate::NoGatewayExtension,
                },
                crate::Features::none(),
                case.split(' ').map(str::to_string).collect(),
            );
            println!();
            println!(
                "{DISPATCH_MARKER}{}",
                match result {
                    Ok(()) => "ok".to_string(),
                    Err(error) => format!("error {error:#}").replace('\n', "\\n"),
                }
            );
        }
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "supervisor::tests::the_service_entry_is_dispatched_as_an_unknown_command_without_the_single_service",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(DISPATCH_CHILD, "1")
        .env("HOME", home.path())
        .env("KTEST_HOME", home.path().join(".ktest"))
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let results = stdout
        .lines()
        .filter_map(|line| line.strip_prefix(DISPATCH_MARKER))
        .collect::<Vec<_>>();
    assert_eq!(results.len(), CASES.len(), "{stdout}");
    assert!(
        results[0].starts_with("error Unknown command: __not-a-command"),
        "{}",
        results[0]
    );
    for result in &results[1..] {
        assert_eq!(*result, results[0].replace("__not-a-command", "__service"));
    }
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

/// A retired generation whose blocking work (here: a Desktop write that
/// holds the environment's Desktop lock) outlives the grace keeps the
/// next generation from starting: the slot reports it stuck, and the next
/// generation starts only once that work returned.
#[test]
fn a_new_generation_waits_for_the_old_ones_blocking_work() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    root.registry(1, &[(a, true, 0)]);
    let mut supervisor = root.supervisor();
    let shared = EnvShared::with_limit(generation::CONNECTION_LIMIT);
    supervisor.slots.insert(a, Slot::new(Arc::clone(&shared)));
    let _running = Running::start(supervisor);
    root.wait("running", |receipt| {
        state_of(receipt, a) == Some(SlotState::Running)
    });
    // A "Desktop write" under way: the lock is held until released.
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (held, holding) = std::sync::mpsc::channel::<()>();
    let holder = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            let _lock = shared.hold_desktop();
            held.send(()).unwrap();
            released.recv().unwrap();
        })
    };
    holding.recv().unwrap();
    root.registry(2, &[(a, true, 1)]);
    let receipt = root.wait("stuck", |receipt| {
        slot(receipt, a).is_some_and(|slot| {
            slot.state == SlotState::Failed
                && slot.reason.as_deref() == Some(reason::DRAINING_STUCK)
        })
    });
    // No new generation while the old one's work is under way.
    assert_eq!(slot(&receipt, a).unwrap().generation, 1);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(slot(&root.receipt().unwrap(), a).unwrap().generation, 1);
    release.send(()).unwrap();
    holder.join().unwrap();
    root.wait("the next generation", |receipt| {
        slot(receipt, a)
            .is_some_and(|slot| slot.generation == 2 && slot.state == SlotState::Running)
    });
}

/// AITP's agy listener in the single service: bound with the default
/// environment once enabled (none for the others), on a port outside the
/// proxy ports, published only after binding, and serving the agy entry
/// (telemetry refused there, tunnelled on the main listener).
#[test]
fn the_agy_listener_is_bound_with_the_default_environment_once_enabled() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    let b = root.environment(Some("claude"), "127.0.0.1:0");
    crate::local_proxy::agy::TEST_MULTI_ROOTS
        .lock()
        .unwrap()
        .push(root.root.clone());
    crate::agy_credentials::enable_listener(&root.root).unwrap();
    root.registry(1, &[(a, true, 0), (b, true, 0)]);
    let mut running = Running::start(root.supervisor());
    let receipt = root.wait("both running", |receipt| {
        state_of(receipt, a) == Some(SlotState::Running)
            && state_of(receipt, b) == Some(SlotState::Running)
    });
    let (listen_a, listen_b) = (listen_of(&receipt, a), listen_of(&receipt, b));
    let endpoint = crate::agy_credentials::read_endpoint(&root.root).expect("published");
    assert!(endpoint.listen.ip().is_loopback());
    assert_ne!(endpoint.listen.port(), listen_a.port());
    assert_ne!(endpoint.listen.port(), listen_b.port());
    assert_eq!(endpoint.main_listen, "127.0.0.1:0");
    // Only the default environment has one.
    assert!(crate::agy_credentials::read_endpoint(&b.dir(&root.root)).is_none());
    let answer = |address: SocketAddr, host: &str| {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .write_all(
                format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
            )
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => break,
            }
        }
        String::from_utf8_lossy(&head).trim().to_string()
    };
    assert!(answer(endpoint.listen, "play.googleapis.com").starts_with("HTTP/1.1 403"));
    assert_eq!(
        connect_answer(listen_a).as_deref(),
        Some("HTTP/1.1 200 Connection Established")
    );
    running.stop();
    assert!(TcpStream::connect(endpoint.listen).is_err());
}

/// A failed agy bind removes the address published before (the launcher
/// would read a dead one).
#[test]
fn a_failed_agy_bind_removes_the_stale_endpoint() {
    let root = Root::new();
    let a = root.environment(None, "127.0.0.1:0");
    crate::local_proxy::agy::TEST_MULTI_ROOTS
        .lock()
        .unwrap()
        .push(root.root.clone());
    crate::local_proxy::agy::TEST_BIND_FAILS
        .lock()
        .unwrap()
        .push(root.root.clone());
    crate::agy_credentials::enable_listener(&root.root).unwrap();
    let stale = root.root.join(crate::agy_credentials::ENDPOINT_FILE);
    crate::private_file::write(
        &stale,
        &crate::agy_credentials::endpoint_bytes("127.0.0.1:9".parse().unwrap(), "127.0.0.1:0")
            .unwrap(),
    )
    .unwrap();
    root.registry(1, &[(a, true, 0)]);
    let mut running = Running::start(root.supervisor());
    root.wait("running", |receipt| {
        state_of(receipt, a) == Some(SlotState::Running)
    });
    assert!(!stale.exists(), "the stale agy endpoint is still there");
    running.stop();
}
