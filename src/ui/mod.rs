//! `ui`: the local management page, served by its own short-lived
//! foreground process on `127.0.0.1:<random port>` (the long-running
//! proxy gets no listener and no code). One launch code, one session;
//! the process ends on Ctrl-C, 30 minutes after the last authenticated
//! user action, or when the code expires unused. Only the AITP entry
//! registers the command (provider profiles on).

mod api;
mod assets;
mod auth;
mod crypto;
mod dto;
mod envs;
mod http;
mod launch;
mod net;
mod single;
pub(crate) mod state;

use crate::env_context::EnvContext;
use crate::provider_profiles::bin;
use crate::provider_store::{StoreCtx, StorePaths};
use anyhow::{Context, Result};
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// No authenticated user action for this long ends the process.
pub(crate) const IDLE_LIMIT: Duration = Duration::from_secs(30 * 60);
/// Connections served at the same time (more are closed at once).
const MAX_CONNECTIONS: usize = 32;

/// The process's shared state.
pub(crate) struct Ui {
    pub(crate) port: u16,
    /// The environment this page manages (one per process).
    pub(crate) env: Arc<EnvContext>,
    pub(crate) state_dir: PathBuf,
    /// The id and root of that environment (`/api/env/<id>/…`).
    pub(crate) current: envs::Current,
    pub(crate) auth: Mutex<auth::AuthState>,
    pub(crate) bucket: Mutex<auth::Bucket>,
    pub(crate) last_action: Mutex<Instant>,
    pub(crate) launch: Mutex<Option<launch::Launch>>,
    /// Set on exchange, expiry or exit: from then on the launch file goes
    /// (the watcher retries a removal that failed); never before, so a
    /// slow browser or opener still finds it.
    pub(crate) launch_doomed: std::sync::atomic::AtomicBool,
    /// The last network-action failure of this session (diagnostics), per
    /// environment (its state directory).
    pub(crate) last_failure:
        Mutex<std::collections::HashMap<PathBuf, (&'static str, net::Failure)>>,
    /// The launch code as shown (scrubbed from diagnostics).
    pub(crate) code: Zeroizing<String>,
    /// This process's signing key (its public half is in every page).
    pub(crate) server_key: auth::ServerKey,
    /// Stateless challenges for the hello (no slots, no bucket).
    pub(crate) challenges: auth::Challenges,
    /// UI writes run one at a time (the locks also serialize them with
    /// every other writer).
    pub(crate) writes: tokio::sync::Mutex<()>,
    /// The preflights of "add a directory" not used yet (one-time ids).
    pub(crate) adds: Mutex<single::Ops>,
    pub(crate) shutdown: tokio::sync::Notify,
}

/// Product capability family of a scoped environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnvKind {
    Default,
    Claude,
    Codex,
}

impl EnvKind {
    pub(crate) fn from_id(id: &str) -> Self {
        if id == "default" {
            Self::Default
        } else if id.starts_with("codex-") {
            Self::Codex
        } else {
            Self::Claude
        }
    }
}

/// The environment one request reads and writes: this process's (the
/// unprefixed routes; the old layout) or a registered one (the new layout,
/// `/api/env/<id>/…`).
#[derive(Clone)]
pub(crate) struct Scoped {
    pub(crate) env: Arc<EnvContext>,
    pub(crate) dir: PathBuf,
    pub(crate) kind: EnvKind,
}

impl Scoped {
    pub(crate) fn paths(&self) -> StoreCtx {
        StoreCtx::at(Arc::clone(&self.env), StorePaths::for_dir(&self.dir))
    }

    pub(crate) fn supports_claude(&self) -> bool {
        matches!(self.kind, EnvKind::Default | EnvKind::Claude)
    }

    pub(crate) fn supports_codex(&self) -> bool {
        matches!(self.kind, EnvKind::Default | EnvKind::Codex)
    }

    pub(crate) fn supports_agy(&self) -> bool {
        self.kind == EnvKind::Default
    }

    pub(crate) fn supports_grok(&self) -> bool {
        self.kind == EnvKind::Default
    }
}

impl Ui {
    /// The environment this process was started in, as it resolved it.
    pub(crate) fn process_scope(&self) -> Scoped {
        Scoped {
            env: Arc::clone(&self.env),
            dir: self.state_dir.clone(),
            kind: EnvKind::from_id(&self.current.id),
        }
    }

    /// An authenticated user action (not a status poll).
    pub(crate) fn touch(&self) {
        *self.last_action.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    /// Dooms the launch file (exchange, expiry, exit) and removes it with
    /// its directory; the record is kept until both are gone.
    pub(crate) fn remove_launch_file(&self) {
        self.launch_doomed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.retry_launch_removal();
    }

    /// Removes a doomed launch file; nothing while it is still needed.
    pub(crate) fn retry_launch_removal(&self) {
        if !self.launch_doomed.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let mut launch = self.launch.lock().unwrap_or_else(|e| e.into_inner());
        if launch.as_ref().is_some_and(launch::Launch::remove) {
            *launch = None;
        }
    }
}

/// Binds `127.0.0.1:0` (never `0.0.0.0`, `::` or `localhost`); Windows:
/// `SO_EXCLUSIVEADDRUSE` before the bind.
fn bind() -> std::io::Result<std::net::TcpListener> {
    let address = SocketAddr::from(([127, 0, 0, 1], 0));
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        let value: i32 = 1;
        // SAFETY: a valid socket; the option value is a 4-byte BOOL.
        let status = unsafe {
            windows_sys::Win32::Networking::WinSock::setsockopt(
                socket.as_raw_socket() as windows_sys::Win32::Networking::WinSock::SOCKET,
                windows_sys::Win32::Networking::WinSock::SOL_SOCKET,
                windows_sys::Win32::Networking::WinSock::SO_EXCLUSIVEADDRUSE,
                (&value as *const i32).cast(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if status != 0 {
            return Err(std::io::Error::last_os_error());
        }
        socket.bind(&address.into())?;
        socket.listen(128)?;
        Ok(socket.into())
    }
    #[cfg(not(windows))]
    {
        std::net::TcpListener::bind(address)
    }
}

pub(crate) fn run(no_open: bool) -> Result<()> {
    let tty = std::io::stdout().is_terminal();
    if no_open && !tty {
        eprintln!("在交互终端运行 {} ui", bin());
        std::process::exit(2);
    }
    // Resolved once: every read, lock and commit of this process goes
    // through the directory the walk checks (`state::classify`).
    let env = EnvContext::process();
    let paths = StoreCtx::at(Arc::clone(&env), launch::resolved_paths(env.store_paths()?));
    // Classified first, with inspect semantics (nothing repaired or
    // replayed); the page re-reads it for every request.
    let repair = state::classify(&paths).repair;
    // The new layout: the service root and environment as every service
    // command resolves them; the old layout (`Ok(None)`) as before. One
    // that cannot be resolved stops here, before anything is created,
    // opened or printed.
    let current = match crate::service_ops::active_single()? {
        Some((service_root, id)) => envs::Current {
            id: id.to_string(),
            service_root,
            dir: paths.dir.clone(),
        },
        None => envs::current(&env, &paths.dir),
    };
    // The port comes from the listener this process holds, before anything
    // is printed or opened.
    let listener = bind().context("failed to listen on 127.0.0.1")?;
    let port = listener.local_addr()?.port();
    let code = auth::LaunchCode::new();
    let shown = code.display();
    let mut opened = false;
    let mut launch_file = None;
    if !no_open {
        match launch::create(&paths.dir, port, &shown) {
            Ok(launch) => {
                opened = launch::open(&launch.file).is_ok();
                launch_file = Some(launch);
            }
            Err(_) => {
                // No verifiable private directory: only the address and the
                // terminal code remain.
            }
        }
    }
    let url = format!("http://127.0.0.1:{port}/");
    if tty {
        if opened {
            println!(
                "管理页已在浏览器打开（如未打开：访问 {url} 并输入 {}）",
                shown.as_str()
            );
        } else {
            println!("访问 {url} 并输入 {}", shown.as_str());
        }
        println!("按 Ctrl-C 退出");
        if let Some(repair) = &repair {
            let how = repair.how();
            if how.is_empty() {
                println!(
                    "注意：{}；管理页不显示其中的数据，也不能修改。",
                    repair.message
                );
            } else {
                println!("注意：{}；管理页只显示修复方法。{how}", repair.message);
            }
        }
    } else {
        println!("{url}");
        if !opened {
            // No launch file, or the opener failed: without a terminal
            // there is no way to the code.
            if let Some(launch) = &launch_file {
                let _ = launch.remove();
            }
            println!("无法自动打开浏览器；在交互终端运行 {} ui 查看登录码", bin());
            std::process::exit(2);
        }
        println!(
            "已尝试在浏览器打开管理页；如未打开，在交互终端运行 {} ui 查看登录码",
            bin()
        );
    }
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let ui = Arc::new(Ui {
        port,
        env,
        state_dir: paths.dir.clone(),
        current,
        auth: Mutex::new(auth::AuthState::Waiting(code)),
        bucket: Mutex::new(auth::Bucket::new(10.0, 5.0)),
        last_action: Mutex::new(Instant::now()),
        launch: Mutex::new(launch_file),
        launch_doomed: std::sync::atomic::AtomicBool::new(false),
        last_failure: Mutex::new(std::collections::HashMap::new()),
        code: shown,
        server_key: auth::ServerKey::new(),
        challenges: auth::Challenges::new(),
        writes: tokio::sync::Mutex::new(()),
        adds: Mutex::new(single::Ops::default()),
        shutdown: tokio::sync::Notify::new(),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let reason = runtime.block_on(serve(Arc::clone(&ui), listener));
    ui.remove_launch_file();
    println!("{reason}");
    // In-flight blocking work (a commit, a wait) is not abandoned midway:
    // `serve` waited for the write lock before returning.
    runtime.shutdown_timeout(Duration::from_secs(1));
    Ok(())
}

/// Serves until Ctrl-C, the idle limit or an unused code's expiry; returns
/// the line to print.
async fn serve(ui: Arc<Ui>, listener: std::net::TcpListener) -> String {
    listener
        .set_nonblocking(true)
        .expect("a listener can be made non-blocking");
    let listener = tokio::net::TcpListener::from_std(listener).expect("a tokio listener");
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let watcher = {
        let ui = Arc::clone(&ui);
        async move {
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let now = Instant::now();
                // A removal that failed (a file briefly in use) is retried;
                // a file not yet doomed is left for the browser.
                ui.retry_launch_removal();
                let mut auth = ui.auth.lock().unwrap_or_else(|e| e.into_inner());
                if let auth::AuthState::Waiting(code) = &*auth
                    && code.expired(now)
                {
                    *auth = auth::AuthState::Expired;
                }
                // Expired here or by a late exchange: nobody can log in.
                if matches!(*auth, auth::AuthState::Expired) {
                    drop(auth);
                    ui.remove_launch_file();
                    return format!(
                        "登录码已过期（10 分钟内未使用），已退出；重新运行 {} ui",
                        bin()
                    );
                }
                drop(auth);
                let idle = now.saturating_duration_since(
                    *ui.last_action.lock().unwrap_or_else(|e| e.into_inner()),
                );
                if idle >= IDLE_LIMIT {
                    return "30 分钟没有操作，已退出".to_string();
                }
            }
        }
    };
    let accept = {
        let ui = Arc::clone(&ui);
        async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let ui = Arc::clone(&ui);
                tokio::spawn(async move {
                    api::connection(ui, stream).await;
                    drop(permit);
                });
            }
        }
    };
    let reason = tokio::select! {
        reason = watcher => reason,
        _ = accept => "已退出".to_string(),
        _ = tokio::signal::ctrl_c() => "已退出".to_string(),
        _ = ui.shutdown.notified() => "已退出".to_string(),
    };
    // Let a write that already started finish (bounded).
    let _ = tokio::time::timeout(Duration::from_secs(20), ui.writes.lock()).await;
    reason
}

#[cfg(test)]
mod tests {
    /// With provider profiles off (another distribution of this kernel),
    /// `ui` is not a command at all.
    #[test]
    fn ui_is_unknown_without_provider_profiles() {
        assert_eq!(crate::policy().cli, crate::Cli::Single);
        let error = crate::parse_command(&["ui".to_string()]).unwrap_err();
        assert!(
            error.to_string().starts_with("Unknown command: ui"),
            "{error}"
        );
    }

    /// The listener is on 127.0.0.1 with a real port, and (Windows) another
    /// socket cannot take the same port even with SO_REUSEADDR.
    #[test]
    fn binds_loopback_exclusively() {
        let listener = super::bind().unwrap();
        let address = listener.local_addr().unwrap();
        assert_eq!(address.ip(), std::net::Ipv4Addr::LOCALHOST);
        assert_ne!(address.port(), 0);
        #[cfg(windows)]
        {
            let other = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )
            .unwrap();
            other.set_reuse_address(true).unwrap();
            assert!(other.bind(&address.into()).is_err());
        }
    }
}
