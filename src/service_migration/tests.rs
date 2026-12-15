//! Every shape and every error state, against a fake [`Host`] (so the
//! decisions for all three platforms run on any platform), plus the file
//! formats and the bind probe for real.

use super::*;
use crate::brand::BRAND;
use crate::environment_scope::service_suffix_for;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{Duration, Instant};
use stop::LOCK_WAIT;

// ------------------------------------------------------------ fake host

#[derive(Clone)]
struct FakeUnit {
    load: String,
    active: String,
    main_pid: u32,
    /// The directory ExecStart / Environment name.
    dir: String,
    /// Replaces the ExecStart value when set.
    exec_start: Option<String>,
    /// Replaces the FragmentPath (default: the unit file in the unit
    /// directory).
    fragment: Option<String>,
}

#[derive(Clone, Copy)]
struct FakeProc {
    start_ticks: u64,
    zombie: bool,
    threads: usize,
    marker: bool,
    /// Dies on SIGTERM; otherwise only SIGKILL ends it (unless `immortal`).
    obeys_term: bool,
    immortal: bool,
}

impl FakeProc {
    fn worker(start_ticks: u64) -> Self {
        Self {
            start_ticks,
            zombie: false,
            threads: 1,
            marker: true,
            obeys_term: true,
            immortal: false,
        }
    }
}

struct Fake {
    platform: Platform,
    unit_dir: PathBuf,
    availability: SystemdAvailability,
    units: RefCell<BTreeMap<String, FakeUnit>>,
    show_fails: RefCell<BTreeSet<String>>,
    disabled: RefCell<Vec<String>>,
    reloads: Cell<u32>,
    procs: RefCell<BTreeMap<u32, FakeProc>>,
    proc_fails: RefCell<BTreeSet<u32>>,
    signals: RefCell<Vec<(u32, LinuxSignal)>>,
    /// The kernel has no pidfd: signals go out through kill(2).
    no_pidfd: Cell<bool>,
    agents_dir: PathBuf,
    /// target -> `launchctl print` text of a loaded agent.
    agents: RefCell<BTreeMap<String, String>>,
    print_fails: RefCell<BTreeSet<String>>,
    bootouts: RefCell<Vec<String>>,
    win: RefCell<BTreeMap<u32, WindowsProcess>>,
    win_fails: RefCell<BTreeSet<u32>>,
    win_stopped: RefCell<Vec<u32>>,
    /// Written with unparsable text when a Windows worker is stopped (a
    /// later step of the same run then cannot read it).
    damage_on_win_stop: RefCell<Option<PathBuf>>,
    rows: RefCell<Vec<ProcessRow>>,
    clock: Cell<Duration>,
    base: Instant,
}

impl Fake {
    fn new(platform: Platform, home: &Path) -> Self {
        Self {
            platform,
            unit_dir: home.join(".config/systemd/user"),
            availability: SystemdAvailability::Available,
            units: RefCell::default(),
            show_fails: RefCell::default(),
            disabled: RefCell::default(),
            reloads: Cell::new(0),
            procs: RefCell::default(),
            proc_fails: RefCell::default(),
            signals: RefCell::default(),
            no_pidfd: Cell::new(false),
            agents_dir: home.join("Library/LaunchAgents"),
            agents: RefCell::default(),
            print_fails: RefCell::default(),
            bootouts: RefCell::default(),
            win: RefCell::default(),
            win_fails: RefCell::default(),
            win_stopped: RefCell::default(),
            damage_on_win_stop: RefCell::default(),
            rows: RefCell::default(),
            clock: Cell::new(Duration::ZERO),
            base: Instant::now(),
        }
    }
}

fn show_text(unit: &FakeUnit, unit_dir: &Path, name: &str) -> String {
    let home = BRAND.env.home;
    let program = "/home/user/.local/bin/prog";
    let exec = unit.exec_start.clone().unwrap_or_else(|| {
        if unit.load == "loaded" {
            format!(
                "{{ path={program} ; argv[]={program} --instance-dir {} ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}",
                quote_word(&unit.dir)
            )
        } else {
            String::new()
        }
    });
    let environment = if unit.load == "loaded" {
        quote_word(&format!("{home}={}", unit.dir))
    } else {
        String::new()
    };
    let fragment = unit
        .fragment
        .clone()
        .unwrap_or_else(|| unit_dir.join(name).display().to_string());
    format!(
        "LoadState={}\nActiveState={}\nMainPID={}\nExecStart={exec}\nEnvironment={environment}\nFragmentPath={fragment}\n",
        unit.load, unit.active, unit.main_pid
    )
}

/// systemd's quoting of a word with special characters (spaces, quotes,
/// backslashes; the Windows test run has backslashes in its paths).
fn quote_word(word: &str) -> String {
    if word.contains([' ', '"', '\\']) {
        format!("\"{}\"", word.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        word.to_string()
    }
}

impl Host for Fake {
    fn platform(&self) -> Platform {
        self.platform
    }
    fn systemd_unit_dir(&self) -> anyhow::Result<PathBuf> {
        Ok(self.unit_dir.clone())
    }
    fn systemd_availability(&self) -> SystemdAvailability {
        self.availability.clone()
    }
    fn systemd_show(&self, unit: &str) -> anyhow::Result<String> {
        if self.show_fails.borrow().contains(unit) {
            anyhow::bail!("Failed to connect to bus");
        }
        Ok(match self.units.borrow().get(unit) {
            Some(fake) => show_text(fake, &self.unit_dir, unit),
            None => "LoadState=not-found\nActiveState=inactive\nMainPID=0\nExecStart=\nEnvironment=\nFragmentPath=\n".into(),
        })
    }
    fn systemd_disable_now(&self, unit: &str) -> anyhow::Result<()> {
        self.disabled.borrow_mut().push(unit.to_string());
        if let Some(fake) = self.units.borrow_mut().get_mut(unit) {
            fake.active = "inactive".into();
            fake.main_pid = 0;
        }
        Ok(())
    }
    fn systemd_daemon_reload(&self) -> anyhow::Result<()> {
        self.reloads.set(self.reloads.get() + 1);
        // Units whose file is gone are no longer known.
        let dir = self.unit_dir.clone();
        self.units
            .borrow_mut()
            .retain(|name, _| dir.join(name).exists());
        Ok(())
    }
    fn linux_process(&self, pid: u32) -> anyhow::Result<Option<LinuxProcess>> {
        if self.proc_fails.borrow().contains(&pid) {
            anyhow::bail!("permission denied");
        }
        Ok(self.procs.borrow().get(&pid).map(|fake| LinuxProcess {
            zombie: fake.zombie,
            threads: fake.threads,
            start_ticks: fake.start_ticks,
            worker_marker: fake.marker,
        }))
    }
    fn linux_signal(
        &self,
        pid: u32,
        start_ticks: u64,
        signal: LinuxSignal,
    ) -> anyhow::Result<Signalled> {
        let mut procs = self.procs.borrow_mut();
        let Some(fake) = procs.get(&pid).copied() else {
            return Ok(Signalled::Gone);
        };
        if fake.start_ticks != start_ticks {
            return Ok(Signalled::Gone);
        }
        self.signals.borrow_mut().push((pid, signal));
        if !fake.immortal && (signal == LinuxSignal::Kill || fake.obeys_term) {
            procs.remove(&pid);
        }
        Ok(if self.no_pidfd.get() {
            Signalled::SentWithoutPidfd
        } else {
            Signalled::Sent
        })
    }
    fn launchd_domain(&self) -> anyhow::Result<String> {
        Ok("gui/501".into())
    }
    fn launch_agents_dir(&self) -> anyhow::Result<PathBuf> {
        Ok(self.agents_dir.clone())
    }
    fn launchctl_print(&self, target: &str) -> anyhow::Result<Option<String>> {
        if self.print_fails.borrow().contains(target) {
            anyhow::bail!("launchctl print failed (exit 5)");
        }
        Ok(self.agents.borrow().get(target).cloned())
    }
    fn launchctl_bootout(&self, target: &str) -> anyhow::Result<()> {
        self.bootouts.borrow_mut().push(target.to_string());
        self.agents.borrow_mut().remove(target);
        Ok(())
    }
    fn windows_process(&self, pid: u32) -> anyhow::Result<WindowsProcess> {
        if self.win_fails.borrow().contains(&pid) {
            anyhow::bail!("OpenProcess failed");
        }
        Ok(self
            .win
            .borrow()
            .get(&pid)
            .copied()
            .unwrap_or(WindowsProcess::Gone))
    }
    fn windows_stop(&self, pid: u32, created: u64) -> anyhow::Result<()> {
        let mut win = self.win.borrow_mut();
        if let Some(WindowsProcess::Present {
            created: actual,
            restricted,
            ..
        }) = win.get(&pid).copied()
            && actual == created
        {
            if restricted {
                anyhow::bail!("running with higher privileges");
            }
            win.remove(&pid);
            self.rows.borrow_mut().retain(|row| row.pid != pid);
            self.win_stopped.borrow_mut().push(pid);
            if let Some(path) = self.damage_on_win_stop.borrow().as_ref() {
                fs::write(path, "{").unwrap();
            }
        }
        Ok(())
    }
    fn windows_program_processes(&self) -> anyhow::Result<Vec<ProcessRow>> {
        Ok(self.rows.borrow().clone())
    }
    fn sleep(&self, duration: Duration) {
        self.clock.set(self.clock.get() + duration);
    }
    fn now(&self) -> Instant {
        self.base + self.clock.get()
    }
}

// ------------------------------------------------------------ identity stand-in

/// The identity check these tests inject: only the directory decides (the
/// default environment is confirmed when `<root>/<config file>` is a file,
/// a named one when `<root>/environments/<id>` is a real directory). The
/// real check ([`identity_check`]) needs a recorded product directory whose
/// hash is the name; `identity_check_reads_env_identity` covers it.
fn directory_verdict(root: &Path, id: &str) -> EnvVerdict {
    use std::io::ErrorKind;
    if id == DEFAULT_ID {
        return match fs::symlink_metadata(root.join(crate::CONFIG_FILENAME.get())) {
            Ok(meta) if meta.file_type().is_file() => EnvVerdict::Confirmed,
            Ok(_) => EnvVerdict::Unusable("the configuration is not a regular file".into()),
            Err(error) if error.kind() == ErrorKind::NotFound => EnvVerdict::Missing,
            Err(error) => {
                EnvVerdict::Unusable(format!("cannot inspect the configuration: {error}"))
            }
        };
    }
    if crate::environment_scope::environment_product(id).is_none() {
        return EnvVerdict::Unusable(format!("{id} is not an environment name"));
    }
    match fs::symlink_metadata(root.join(ENVIRONMENTS_DIR).join(id)) {
        Ok(meta) if meta.file_type().is_dir() => EnvVerdict::Confirmed,
        Ok(meta) if meta.file_type().is_symlink() => {
            EnvVerdict::Unusable("the environment directory is a symbolic link".into())
        }
        Ok(_) => EnvVerdict::Unusable("the environment path is not a directory".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => EnvVerdict::Missing,
        Err(error) => EnvVerdict::Unusable(format!("cannot inspect the environment: {error}")),
    }
}

// ------------------------------------------------------------ fixture

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let home = crate::environment_scope::normalize(temp.path()).unwrap();
        let root = home.join(".prog");
        fs::create_dir_all(&root).unwrap();
        Self {
            _temp: temp,
            home,
            root,
        }
    }

    fn config(dir: &Path, listen: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join(crate::CONFIG_FILENAME.get()),
            format!("{{\"listen\":\"{listen}\"}}"),
        )
        .unwrap();
    }

    fn default_env(&self, listen: &str) -> PathBuf {
        Self::config(&self.root, listen);
        self.root.clone()
    }

    /// `environments/<product>-<24hex>`; returns (id, dir).
    fn named(&self, product: &str, hex: char, listen: &str) -> (String, PathBuf) {
        let id = format!("{product}-{}", hex.to_string().repeat(24));
        let dir = self.root.join(ENVIRONMENTS_DIR).join(&id);
        Self::config(&dir, listen);
        (id, dir)
    }

    fn unit_name(&self, dir: &Path) -> String {
        format!(
            "{}{}.service",
            BRAND.service.systemd_unit_prefix,
            service_suffix_for(&self.root, dir)
        )
    }

    fn label(&self, dir: &Path) -> String {
        format!(
            "{}{}",
            BRAND.service.launchd_label,
            service_suffix_for(&self.root, dir)
        )
    }

    fn discover(&self, host: &dyn Host) -> Discovery {
        discover(&self.root, host, &directory_verdict)
    }
}

fn linux_state(dir: &Path, pid: u32, ticks: u64, instance: Option<&Path>) {
    let instance = instance
        .map(|path| {
            format!(
                ",\"instance\":{}",
                serde_json::to_string(&path.display().to_string()).unwrap()
            )
        })
        .unwrap_or_default();
    fs::write(
        dir.join(BRAND.service.pid_filename),
        format!("{{\"schema_version\":1,\"pid\":{pid},\"start_time_ticks\":{ticks}{instance}}}"),
    )
    .unwrap();
}

fn windows_state(dir: &Path, pid: u32, created: u64, instance: &Path) {
    fs::write(
        dir.join(BRAND.service.pid_filename),
        serde_json::json!({"version": 2, "pid": pid, "created": created, "instance": instance.display().to_string()})
            .to_string(),
    )
    .unwrap();
}

/// The unit text 0.2.1 `render_user_service` writes.
fn unit_text(program: &str, dir: &Path, home: &Path) -> String {
    let quote = |text: &str| format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""));
    format!(
        "[Unit]\nDescription=Prog local Claude Code proxy\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nEnvironment={}\nWorkingDirectory={}\nExecStart={} --instance-dir {}\nRestart=on-failure\nRestartSec=2s\nStandardOutput=journal\nStandardError=journal\n\n[Install]\nWantedBy=default.target\n",
        quote(&format!("{}={}", BRAND.env.home, dir.display())),
        home.display(),
        quote(program),
        quote(&dir.display().to_string()),
    )
}

/// The plist 0.2.1 `render_launchd_plist` writes.
fn plist_text(label: &str, program: &str, dir: &Path, home: &Path) -> String {
    let dir = dir.display();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key>\n  <string>{label}</string>\n  <key>ProgramArguments</key>\n  <array>\n    <string>{program}</string>\n    <string>--instance-dir</string>\n    <string>{dir}</string>\n  </array>\n  <key>EnvironmentVariables</key>\n  <dict>\n    <key>{}</key>\n    <string>{dir}</string>\n  </dict>\n  <key>WorkingDirectory</key>\n  <string>{}</string>\n  <key>RunAtLoad</key>\n  <true/>\n  <key>KeepAlive</key>\n  <true/>\n  <key>StandardOutPath</key>\n  <string>{dir}/prog.log</string>\n  <key>StandardErrorPath</key>\n  <string>{dir}/prog.log</string>\n</dict>\n</plist>\n",
        BRAND.env.home,
        home.display(),
    )
}

/// `launchctl print` of a loaded agent (macOS 14/15 shape, abridged).
fn print_text(label: &str, program: &str, dir: &Path, pid: Option<u32>) -> String {
    let dir = dir.display();
    let state = if pid.is_some() {
        "running"
    } else {
        "not running"
    };
    let pid = pid
        .map(|pid| format!("\tpid = {pid}\n"))
        .unwrap_or_default();
    format!(
        "gui/501/{label} = {{\n\tactive count = 1\n\tpath = /Users/u/Library/LaunchAgents/{label}.plist\n\ttype = LaunchAgent\n\tstate = {state}\n\n\tprogram = {program}\n\targuments = {{\n\t\t{program}\n\t\t--instance-dir\n\t\t{dir}\n\t}}\n\n\tinherited environment = {{\n\t\tSSH_AUTH_SOCK => /private/tmp/x\n\t}}\n\n\tdefault environment = {{\n\t\tPATH => /usr/bin:/bin\n\t}}\n\n\tenvironment = {{\n\t\t{} => {dir}\n\t\tXPC_SERVICE_NAME => {label}\n\t}}\n\n\tdomain = gui/501 [100005]\n{pid}\tproperties = keepalive | runatload\n}}\n",
        BRAND.env.home
    )
    // `XPC_SERVICE_NAME` is added by launchd itself; only the program's
    // own variable is compared.
}

fn owners(discovery: &Discovery) -> Vec<Owner> {
    discovery
        .definitions
        .iter()
        .map(|definition| definition.owner.clone())
        .collect()
}

fn sorted(mut owners: Vec<Owner>) -> Vec<Owner> {
    owners.sort_by_key(|owner| format!("{owner:?}"));
    owners
}

fn sorted_owners(discovery: &Discovery) -> Vec<Owner> {
    sorted(owners(discovery))
}

fn env_owner(id: &str) -> Owner {
    Owner::Environment { id: id.into() }
}

// ------------------------------------------------------------ Linux workers

#[test]
fn linux_workers_of_every_environment_are_found_with_their_owner() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let (claude, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let (codex, codex_dir) = fixture.named("codex", 'b', "127.0.0.1:41003");
    let host = Fake::new(Platform::Linux, &fixture.home);
    for (dir, pid) in [(&default, 101), (&claude_dir, 102), (&codex_dir, 103)] {
        linux_state(dir, pid, 1000 + u64::from(pid), Some(dir));
        host.procs
            .borrow_mut()
            .insert(pid, FakeProc::worker(1000 + u64::from(pid)));
    }
    let discovery = fixture.discover(&host);
    assert!(
        discovery.blockers().is_empty(),
        "{:?}",
        discovery.blockers()
    );
    assert_eq!(
        owners(&discovery),
        vec![env_owner("default"), env_owner(&claude), env_owner(&codex)]
    );
    assert!(
        discovery
            .definitions
            .iter()
            .all(|d| d.manager == Manager::Unmanaged)
    );
    assert_eq!(
        discovery.running_ids(),
        BTreeSet::from(["default".to_string(), claude.clone(), codex.clone()])
    );
    assert_eq!(discovery.environments.len(), 3);
    // No systemd units, nothing queried as one.
    assert!(
        discovery
            .definitions
            .iter()
            .all(|d| matches!(d.kind, Kind::LinuxWorker { .. }))
    );
}

/// Linux identity in three states (B7): gone or reused -> stopped; the
/// verified worker -> running; same start time but not provably the
/// worker -> unknown (blocks).
#[test]
fn a_recorded_linux_worker_is_gone_verified_or_unknown() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let stopped = [
        ("no such process", None),
        (
            "exited zombie (no thread left)",
            Some(FakeProc {
                zombie: true,
                threads: 1,
                ..FakeProc::worker(7)
            }),
        ),
        (
            "pid reused by a process started later",
            Some(FakeProc::worker(8)),
        ),
        (
            "pid reused by another program started later",
            Some(FakeProc {
                marker: false,
                ..FakeProc::worker(9)
            }),
        ),
    ];
    let unknown = [
        (
            "same start time, command line without the worker argument",
            FakeProc {
                marker: false,
                ..FakeProc::worker(7)
            },
        ),
        (
            "zombie leader whose other threads still run",
            FakeProc {
                zombie: true,
                threads: 3,
                marker: false,
                ..FakeProc::worker(7)
            },
        ),
    ];
    let discover_with = |process: Option<FakeProc>| {
        linux_state(&default, 4242, 7, Some(&default));
        host.procs.borrow_mut().clear();
        if let Some(process) = process {
            host.procs.borrow_mut().insert(4242, process);
        }
        fixture.discover(&host)
    };
    for (name, process) in stopped {
        let discovery = discover_with(process);
        assert_eq!(
            discovery.definitions[0].process,
            ProcessState::Stopped,
            "{name}"
        );
        assert!(discovery.blockers().is_empty(), "{name}");
        assert!(discovery.running_ids().is_empty(), "{name}");
    }
    for (name, process) in unknown {
        let discovery = discover_with(Some(process));
        assert!(
            matches!(
                discovery.definitions[0].process,
                ProcessState::Unknown { .. }
            ),
            "{name}: {:?}",
            discovery.definitions[0].process
        );
        assert_eq!(discovery.blockers().len(), 1, "{name}");
    }
    let discovery = discover_with(Some(FakeProc::worker(7)));
    assert_eq!(
        discovery.definitions[0].process,
        ProcessState::Running {
            pid: Some(4242),
            started: Some(7)
        }
    );
}

#[test]
fn an_unreadable_record_or_process_is_an_error_not_absent() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let pid_file = default.join(BRAND.service.pid_filename);

    fs::write(&pid_file, "{not json").unwrap();
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].process,
        ProcessState::Unknown { .. }
    ));
    assert_eq!(discovery.blockers().len(), 1);

    fs::write(
        &pid_file,
        "{\"schema_version\":2,\"pid\":5,\"start_time_ticks\":1}",
    )
    .unwrap();
    assert_eq!(
        fixture.discover(&host).blockers().len(),
        1,
        "unknown schema"
    );

    linux_state(&default, 77, 1, Some(&default));
    host.proc_fails.borrow_mut().insert(77);
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].process,
        ProcessState::Unknown { .. }
    ));
    assert_eq!(discovery.blockers().len(), 1);

    fs::remove_file(&pid_file).unwrap();
    fs::create_dir(&pid_file).unwrap();
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].process,
        ProcessState::Unknown { .. }
    ));
}

#[test]
fn a_running_worker_recorded_for_another_directory_is_unknown() {
    let fixture = Fixture::new();
    fixture.default_env("127.0.0.1:41001");
    let (_, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::Linux, &fixture.home);
    linux_state(&claude_dir, 300, 9, Some(Path::new("/elsewhere/.prog")));
    host.procs.borrow_mut().insert(300, FakeProc::worker(9));
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].owner,
        Owner::Unknown { .. }
    ));
    assert_eq!(discovery.blockers().len(), 1);
    assert!(discovery.running_ids().is_empty());

    // Without a recorded directory 0.2.x accepted it for the default
    // environment only.
    linux_state(&claude_dir, 300, 9, None);
    assert_eq!(fixture.discover(&host).blockers().len(), 1);
    linux_state(&fixture.root, 301, 10, None);
    fs::remove_file(claude_dir.join(BRAND.service.pid_filename)).unwrap();
    host.procs.borrow_mut().insert(301, FakeProc::worker(10));
    let discovery = fixture.discover(&host);
    assert_eq!(owners(&discovery), vec![env_owner("default")]);

    // A dead record for another directory is just a stale file.
    linux_state(&claude_dir, 302, 11, Some(Path::new("/elsewhere/.prog")));
    let discovery = fixture.discover(&host);
    assert!(
        discovery.blockers().is_empty(),
        "{:?}",
        discovery.blockers()
    );
}

#[test]
fn a_worker_of_a_root_without_configuration_is_an_orphan() {
    let fixture = Fixture::new();
    let host = Fake::new(Platform::Linux, &fixture.home);
    linux_state(&fixture.root, 55, 5, Some(&fixture.root));
    host.procs.borrow_mut().insert(55, FakeProc::worker(5));
    let discovery = fixture.discover(&host);
    assert!(discovery.environments.is_empty(), "no default environment");
    assert_eq!(
        owners(&discovery),
        vec![Owner::Orphan {
            dir: fixture.root.clone()
        }]
    );
    assert!(discovery.blockers().is_empty());
    assert!(
        discovery.running_ids().is_empty(),
        "orphans are never registered"
    );
}

#[test]
fn an_unconfirmed_environment_blocks() {
    let fixture = Fixture::new();
    let (claude, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::Linux, &fixture.home);
    linux_state(&claude_dir, 60, 6, Some(&claude_dir));
    host.procs.borrow_mut().insert(60, FakeProc::worker(6));
    let verify = |_: &Path, id: &str| {
        if id == claude {
            EnvVerdict::Mismatch
        } else {
            EnvVerdict::Missing
        }
    };
    let discovery = discover(&fixture.root, &host, &verify);
    assert!(matches!(
        discovery.definitions[0].owner,
        Owner::Unknown { .. }
    ));
    assert_eq!(discovery.blockers().len(), 1);
}

#[test]
fn listing_and_configuration_errors_block() {
    let fixture = Fixture::new();
    fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    // `environments` that cannot be listed.
    fs::write(fixture.root.join(ENVIRONMENTS_DIR), "not a directory").unwrap();
    let discovery = fixture.discover(&host);
    assert_eq!(discovery.errors.len(), 1, "{:?}", discovery.errors);
    assert_eq!(discovery.blockers().len(), 1);
    fs::remove_file(fixture.root.join(ENVIRONMENTS_DIR)).unwrap();

    // A configuration without a listen address, a corrupt Desktop receipt.
    let (_, claude_dir) = fixture.named("claude", 'a', "not an address");
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.environments[1].listens,
        Listens::Error { .. }
    ));
    assert_eq!(discovery.blockers().len(), 1);
    Fixture::config(&claude_dir, "127.0.0.1:41002");
    let receipt = claude_dir.join("desktop/claude/state");
    fs::create_dir_all(&receipt).unwrap();
    fs::write(receipt.join("proxy.json"), "{").unwrap();
    assert_eq!(fixture.discover(&host).blockers().len(), 1);
    fs::write(
        receipt.join("proxy.json"),
        "{\"main_listen\":\"127.0.0.1:41002\",\"listen\":\"127.0.0.1:41012\"}",
    )
    .unwrap();
    let discovery = fixture.discover(&host);
    assert!(discovery.blockers().is_empty());
    let Listens::Configured { main, desktop } = &discovery.environments[1].listens else {
        panic!("configured");
    };
    assert_eq!(main.unwrap().to_string(), "127.0.0.1:41002");
    assert_eq!(desktop.unwrap().to_string(), "127.0.0.1:41012");

    // Names this program does not create are not environments.
    fs::create_dir_all(fixture.root.join(ENVIRONMENTS_DIR).join("gemini-x")).unwrap();
    assert_eq!(fixture.discover(&host).environments.len(), 2);
}

#[test]
fn a_missing_root_has_nothing() {
    let fixture = Fixture::new();
    let host = Fake::new(Platform::Linux, &fixture.home);
    let discovery = discover(&fixture.home.join("absent"), &host, &directory_verdict);
    assert!(discovery.environments.is_empty());
    assert!(discovery.blockers().is_empty());
}

// ------------------------------------------------------------ systemd

fn loaded(dir: &Path, active: bool, pid: u32) -> FakeUnit {
    FakeUnit {
        load: "loaded".into(),
        active: if active { "active" } else { "inactive" }.into(),
        main_pid: pid,
        dir: dir.display().to_string(),
        exec_start: None,
        fragment: None,
    }
}

#[test]
fn loaded_units_are_judged_by_the_managers_command_line() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let (claude, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::Linux, &fixture.home);
    host.units
        .borrow_mut()
        .insert(fixture.unit_name(&default), loaded(&default, true, 900));
    host.units.borrow_mut().insert(
        fixture.unit_name(&claude_dir),
        loaded(&claude_dir, false, 0),
    );
    let discovery = fixture.discover(&host);
    assert!(
        discovery.blockers().is_empty(),
        "{:?}",
        discovery.blockers()
    );
    assert_eq!(
        sorted_owners(&discovery),
        sorted(vec![env_owner("default"), env_owner(&claude)])
    );
    let unit = |id: &str| {
        discovery
            .definitions
            .iter()
            .find(|d| d.owner == env_owner(id))
            .unwrap()
    };
    assert_eq!(
        unit("default").process,
        ProcessState::Running {
            pid: Some(900),
            started: None
        }
    );
    assert_eq!(unit(&claude).process, ProcessState::Stopped);
    assert_eq!(
        discovery.running_ids(),
        BTreeSet::from(["default".to_string()])
    );
}

#[test]
fn a_unit_with_spaces_in_its_paths_is_read() {
    let temp = tempfile::tempdir().unwrap();
    let home = crate::environment_scope::normalize(temp.path())
        .unwrap()
        .join("my home");
    let root = home.join(".prog");
    Fixture::config(&root, "127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &home);
    let name = format!("{}.service", BRAND.service.systemd_unit_prefix);
    host.units.borrow_mut().insert(name, loaded(&root, true, 5));
    let discovery = discover(&root, &host, &directory_verdict);
    assert_eq!(owners(&discovery), vec![env_owner("default")]);
}

#[test]
fn an_unloaded_unit_is_judged_by_its_file() {
    let fixture = Fixture::new();
    fixture.default_env("127.0.0.1:41001");
    let (claude, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::Linux, &fixture.home);
    fs::create_dir_all(&host.unit_dir).unwrap();
    let name = fixture.unit_name(&claude_dir);
    fs::write(
        host.unit_dir.join(&name),
        unit_text("/home/u/.local/bin/prog", &claude_dir, &fixture.home),
    )
    .unwrap();
    let discovery = fixture.discover(&host);
    assert_eq!(discovery.definitions.len(), 1);
    assert_eq!(discovery.definitions[0].manager, Manager::NotLoaded);
    assert_eq!(discovery.definitions[0].process, ProcessState::Stopped);
    assert_eq!(owners(&discovery), vec![env_owner(&claude)]);
    assert!(discovery.blockers().is_empty());

    // Hand-edited: two ExecStart lines.
    fs::write(
        host.unit_dir.join(&name),
        unit_text("/p", &claude_dir, &fixture.home) + "[Service]\nExecStart=/bin/true\n",
    )
    .unwrap();
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].owner,
        Owner::Unknown { .. }
    ));
    assert_eq!(discovery.blockers().len(), 1);
}

#[test]
fn units_of_deleted_environments_are_orphans_and_other_roots_are_left_alone() {
    let fixture = Fixture::new();
    fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    fs::create_dir_all(host.unit_dir.join("default.target.wants")).unwrap();
    // A deleted environment of this root, found by file name.
    let gone = fixture
        .root
        .join(ENVIRONMENTS_DIR)
        .join(format!("codex-{}", "c".repeat(24)));
    let gone_name = fixture.unit_name(&gone);
    fs::write(
        host.unit_dir.join(&gone_name),
        unit_text("/p", &gone, &fixture.home),
    )
    .unwrap();
    // Another root's isolated environment.
    let other = fixture
        .home
        .join("other-root/environments")
        .join(format!("claude-{}", "d".repeat(24)));
    let other_name = format!(
        "{}{}.service",
        BRAND.service.systemd_unit_prefix,
        service_suffix_for(&fixture.home.join("other-root"), &other)
    );
    fs::write(
        host.unit_dir.join(&other_name),
        unit_text("/p", &other, &fixture.home),
    )
    .unwrap();
    host.units
        .borrow_mut()
        .insert(other_name.clone(), loaded(&other, true, 77));
    let discovery = fixture.discover(&host);
    let by_name = |name: &str| {
        discovery
            .definitions
            .iter()
            .find(|d| matches!(&d.kind, Kind::SystemdUnit { name: n, .. } if n == name))
            .unwrap()
    };
    assert_eq!(
        by_name(&gone_name).owner,
        Owner::Orphan { dir: gone.clone() }
    );
    assert_eq!(
        by_name(&other_name).owner,
        Owner::Foreign { dir: other.clone() }
    );
    assert!(
        discovery.blockers().is_empty(),
        "{:?}",
        discovery.blockers()
    );
    assert!(discovery.running_ids().is_empty());
    assert!(!by_name(&other_name).owned());
}

#[test]
fn another_roots_service_under_this_roots_name_blocks() {
    let fixture = Fixture::new();
    fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let other_root = fixture.home.join("other-root");
    fs::create_dir_all(&other_root).unwrap();
    host.units.borrow_mut().insert(
        format!("{}.service", BRAND.service.systemd_unit_prefix),
        loaded(&other_root, true, 70),
    );
    let discovery = fixture.discover(&host);
    assert_eq!(owners(&discovery), vec![Owner::Foreign { dir: other_root }]);
    let blockers = discovery.blockers();
    assert_eq!(blockers.len(), 1);
    assert!(blockers[0].contains("another"), "{blockers:?}");
}

#[test]
fn a_unit_whose_name_does_not_fit_its_directory_is_unknown() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let (_, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::Linux, &fixture.home);
    // The default unit name serving the claude environment.
    host.units
        .borrow_mut()
        .insert(fixture.unit_name(&default), loaded(&claude_dir, true, 70));
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].owner,
        Owner::Unknown { .. }
    ));
    assert_eq!(discovery.blockers().len(), 1);
}

#[test]
fn manager_failures_are_errors_not_absent() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let name = fixture.unit_name(&default);

    // show fails for an expected name: blocks even without a file.
    let host = Fake::new(Platform::Linux, &fixture.home);
    host.show_fails.borrow_mut().insert(name.clone());
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].manager,
        Manager::QueryFailed(_)
    ));
    assert!(matches!(
        discovery.definitions[0].process,
        ProcessState::Unknown { .. }
    ));
    assert!(!discovery.blockers().is_empty());

    // Masked / broken units are not guessed.
    let host = Fake::new(Platform::Linux, &fixture.home);
    host.units.borrow_mut().insert(
        name.clone(),
        FakeUnit {
            load: "masked".into(),
            ..loaded(&default, false, 0)
        },
    );
    assert!(!fixture.discover(&host).blockers().is_empty());

    // An unknown ActiveState.
    let host = Fake::new(Platform::Linux, &fixture.home);
    host.units.borrow_mut().insert(
        name.clone(),
        FakeUnit {
            active: "maintenance".into(),
            ..loaded(&default, true, 1)
        },
    );
    assert!(!fixture.discover(&host).blockers().is_empty());

    // A command line this program does not write.
    let host = Fake::new(Platform::Linux, &fixture.home);
    host.units.borrow_mut().insert(
        name.clone(),
        FakeUnit {
            exec_start: Some(
                "{ path=/bin/sh ; argv[]=/bin/sh -c true ; ignore_errors=no ; pid=0 }".into(),
            ),
            ..loaded(&default, true, 1)
        },
    );
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].owner,
        Owner::Unknown { .. }
    ));
}

#[test]
fn without_systemd_only_a_unit_file_blocks() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let name = fixture.unit_name(&default);
    // Not booted with systemd: no unit file is nothing to do; a unit file
    // blocks (it cannot be judged).
    let mut host = Fake::new(Platform::Linux, &fixture.home);
    host.availability = SystemdAvailability::UnavailableByPlatform;
    let discovery = fixture.discover(&host);
    assert!(discovery.definitions.is_empty() && discovery.blockers().is_empty());
    fs::create_dir_all(&host.unit_dir).unwrap();
    fs::write(
        host.unit_dir.join(&name),
        unit_text("/p", &default, &fixture.home),
    )
    .unwrap();
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].manager,
        Manager::QueryFailed(_)
    ));
    assert_eq!(discovery.definitions[0].owner, env_owner("default"));
    assert!(!discovery.blockers().is_empty());
}

#[test]
fn a_user_manager_that_does_not_answer_is_not_no_systemd() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let mut host = Fake::new(Platform::Linux, &fixture.home);
    // systemd runs but the user manager does not answer (B5): blocks even
    // with no unit file on disk, never "no systemd".
    host.availability = SystemdAvailability::QueryFailed("Failed to connect to bus".into());
    let discovery = fixture.discover(&host);
    assert!(discovery.definitions.is_empty());
    assert_eq!(discovery.errors.len(), 1, "{:?}", discovery.errors);
    assert!(!discovery.blockers().is_empty());
    // With a unit file: the definition is there, unjudged, and blocks.
    let name = fixture.unit_name(&default);
    fs::create_dir_all(&host.unit_dir).unwrap();
    fs::write(
        host.unit_dir.join(&name),
        unit_text("/p", &default, &fixture.home),
    )
    .unwrap();
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].manager,
        Manager::QueryFailed(_)
    ));
    assert!(!discovery.blockers().is_empty());
}

// ------------------------------------------------------------ launchd

#[test]
fn launch_agents_loaded_and_unloaded() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let (claude, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::MacOs, &fixture.home);
    fs::create_dir_all(&host.agents_dir).unwrap();
    let default_label = fixture.label(&default);
    let claude_label = fixture.label(&claude_dir);
    host.agents.borrow_mut().insert(
        format!("gui/501/{default_label}"),
        print_text(&default_label, "/u/bin/prog", &default, Some(812)),
    );
    // Booted out, plist kept (0.2.x stop).
    fs::write(
        host.agents_dir.join(format!("{claude_label}.plist")),
        plist_text(&claude_label, "/u/bin/prog", &claude_dir, &fixture.home),
    )
    .unwrap();
    let discovery = fixture.discover(&host);
    assert!(
        discovery.blockers().is_empty(),
        "{:?}",
        discovery.blockers()
    );
    assert_eq!(
        sorted_owners(&discovery),
        sorted(vec![env_owner(&claude), env_owner("default")])
    );
    let agent = |id: &str| {
        discovery
            .definitions
            .iter()
            .find(|d| d.owner == env_owner(id))
            .unwrap()
    };
    assert_eq!(agent("default").manager, Manager::Loaded);
    assert_eq!(
        agent("default").process,
        ProcessState::Running {
            pid: Some(812),
            started: None
        }
    );
    assert_eq!(agent(&claude).manager, Manager::NotLoaded);
    assert_eq!(agent(&claude).process, ProcessState::Stopped);
    assert_eq!(
        discovery.running_ids(),
        BTreeSet::from(["default".to_string()])
    );
}

#[test]
fn launch_agent_errors_and_foreign_plists() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let label = fixture.label(&default);
    let host = Fake::new(Platform::MacOs, &fixture.home);
    fs::create_dir_all(&host.agents_dir).unwrap();
    host.print_fails
        .borrow_mut()
        .insert(format!("gui/501/{label}"));
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].manager,
        Manager::QueryFailed(_)
    ));
    assert!(!discovery.blockers().is_empty());

    // An extra key in the plist: not one this program wrote.
    let host = Fake::new(Platform::MacOs, &fixture.home);
    fs::write(
        host.agents_dir.join(format!("{label}.plist")),
        plist_text(&label, "/p", &default, &fixture.home).replace(
            "<key>RunAtLoad</key>",
            "<key>Disabled</key>\n  <true/>\n  <key>RunAtLoad</key>",
        ),
    )
    .unwrap();
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].owner,
        Owner::Unknown { .. }
    ));

    // The default label serving another root.
    let other = fixture.home.join("other-root");
    fs::create_dir_all(&other).unwrap();
    fs::write(
        host.agents_dir.join(format!("{label}.plist")),
        plist_text(&label, "/p", &other, &fixture.home),
    )
    .unwrap();
    let discovery = fixture.discover(&host);
    assert_eq!(owners(&discovery), vec![Owner::Foreign { dir: other }]);
    assert_eq!(
        discovery.blockers().len(),
        1,
        "same name as this root's default"
    );
}

#[test]
fn launchctl_print_and_plist_parsers() {
    let dir = Path::new("/Users/u/.prog/environments/claude-aaaaaaaaaaaaaaaaaaaaaaaa");
    let printed = launchd::parse_print(&print_text("l", "/u/p", dir, Some(4))).unwrap();
    assert_eq!(
        printed.arguments,
        ["/u/p", "--instance-dir", &dir.display().to_string()]
    );
    assert_eq!(printed.pid, Some(4));
    assert!(printed.running);
    assert_eq!(
        launchd::served_dir(&printed.arguments, &printed.environment, BRAND.env.home).unwrap(),
        dir.display().to_string()
    );
    let stopped = launchd::parse_print(&print_text("l", "/u/p", dir, None)).unwrap();
    assert!(!stopped.running);
    assert!(launchd::parse_print("gui/501/l = {\n\tstate = running\n}\n").is_err());

    let text =
        plist_text("l", "/u/p & q", dir, Path::new("/Users/u")).replace("/u/p & q", "/u/p &amp; q");
    assert_eq!(
        launchd::plist_dir(&text, "l", BRAND.env.home).unwrap(),
        dir.display().to_string()
    );
    assert!(
        launchd::plist_dir(&text, "other", BRAND.env.home).is_err(),
        "label"
    );
    let different = text.replacen(
        &format!("<string>{}</string>\n  </dict>", dir.display()),
        "<string>/elsewhere</string>\n  </dict>",
        1,
    );
    assert!(
        launchd::plist_dir(&different, "l", BRAND.env.home).is_err(),
        "home differs"
    );
    assert!(launchd::plist_dir(&(text.clone() + "junk"), "l", BRAND.env.home).is_err());
    assert!(launchd::plist_dir("<plist><array/></plist>", "l", BRAND.env.home).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn the_plist_parser_reads_what_this_program_renders() {
    let dir = Path::new("/Users/u/.prog");
    let text = crate::render_launchd_plist(
        Path::new("/Users/u/.local/bin/prog"),
        dir,
        Path::new("/Users/u"),
        &dir.join("prog.log"),
    )
    .unwrap();
    let label = crate::environment_scope::launchd_label();
    assert_eq!(
        launchd::plist_dir(&text, &label, BRAND.env.home).unwrap(),
        "/Users/u/.prog"
    );
}

// ------------------------------------------------------------ systemd parsers

#[test]
fn systemd_parsers() {
    let argv = systemd::exec_start_argv(
        "{ path=/h/.local/bin/prog ; argv[]=/h/.local/bin/prog --instance-dir \"/h/my dir/.prog\" ; ignore_errors=no ; start_time=[Mon 2026-12-14 10:00:00 UTC] ; stop_time=[n/a] ; pid=12 ; code=(null) ; status=0/0 }",
    )
    .unwrap();
    assert_eq!(
        argv,
        ["/h/.local/bin/prog", "--instance-dir", "/h/my dir/.prog"]
    );
    assert!(systemd::exec_start_argv("").is_err());
    assert!(
        systemd::exec_start_argv("{ path=/a ; argv[]=/a ; x } { path=/b ; argv[]=/b ; y }")
            .is_err()
    );
    assert_eq!(
        systemd::environment("A=1 \"B=two words\"").unwrap(),
        ["A=1", "B=two words"]
    );
    assert!(systemd::split_words("\"open").is_err());
    let words = |text: &str| systemd::split_words(text).unwrap();
    assert!(systemd::served_dir(&words("/p --instance-dir /d"), &words("H=/d"), "H").is_ok());
    assert!(systemd::served_dir(&words("/p --instance-dir /d"), &words("H=/e"), "H").is_err());
    assert!(systemd::served_dir(&words("/p --instance-dir /d"), &words("H=/d X=1"), "H").is_err());
    assert!(systemd::served_dir(&words("/p --verbose /d"), &words("H=/d"), "H").is_err());
    assert!(
        systemd::served_dir(&words("/p --instance-dir /d extra"), &words("H=/d"), "H").is_err()
    );

    let text = unit_text("/h/bin/prog \"q\"", Path::new("/h/.prog"), Path::new("/h"));
    assert_eq!(
        systemd::unit_file_dir(&text, BRAND.env.home).unwrap(),
        "/h/.prog"
    );
    assert!(
        systemd::unit_file_dir(
            &text.replace("ExecStart=", "ExecStart=\\\n"),
            BRAND.env.home
        )
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn the_unit_parser_reads_what_this_program_renders() {
    let text = crate::render_user_service(
        Path::new("/home/u/.local/bin/prog"),
        Path::new("/home/u/odd \"dir\"/.prog"),
        Path::new("/home/u"),
    )
    .unwrap();
    assert_eq!(
        systemd::unit_file_dir(&text, BRAND.env.home).unwrap(),
        "/home/u/odd \"dir\"/.prog"
    );
}

// ------------------------------------------------------------ Windows

#[test]
fn windows_workers_by_their_v2_record() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let (claude, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let (codex, codex_dir) = fixture.named("codex", 'b', "127.0.0.1:41003");
    let host = Fake::new(Platform::Windows, &fixture.home);
    windows_state(&default, 10, 1000, &default);
    windows_state(&claude_dir, 11, 1100, &claude_dir);
    windows_state(&codex_dir, 12, 1200, &codex_dir);
    let present = |created| WindowsProcess::Present {
        created,
        running: true,
        restricted: false,
    };
    host.win.borrow_mut().insert(10, present(1000));
    // pid reused by a process created later
    host.win.borrow_mut().insert(11, present(9999));
    // elevated worker: still identified (creation time readable)
    host.win.borrow_mut().insert(
        12,
        WindowsProcess::Present {
            created: 1200,
            running: true,
            restricted: true,
        },
    );
    let discovery = fixture.discover(&host);
    assert!(
        discovery.blockers().is_empty(),
        "{:?}",
        discovery.blockers()
    );
    assert_eq!(
        owners(&discovery),
        vec![env_owner("default"), env_owner(&claude), env_owner(&codex)]
    );
    assert_eq!(
        discovery.running_ids(),
        BTreeSet::from(["default".to_string(), codex.clone()])
    );
}

#[test]
fn windows_records_that_cannot_prove_identity_block() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let (_, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::Windows, &fixture.home);
    let running = WindowsProcess::Present {
        created: 5,
        running: true,
        restricted: false,
    };
    // A bare pid that runs: unprovable.
    fs::write(default.join(BRAND.service.pid_filename), "4321").unwrap();
    host.win.borrow_mut().insert(4321, running);
    assert_eq!(fixture.discover(&host).blockers().len(), 1);
    // A bare pid whose process is gone: stale.
    host.win.borrow_mut().clear();
    assert!(fixture.discover(&host).blockers().is_empty());
    // A running v2 worker recorded for another directory.
    windows_state(&claude_dir, 44, 5, Path::new("C:\\other"));
    host.win.borrow_mut().insert(44, running);
    let discovery = fixture.discover(&host);
    assert!(
        discovery
            .definitions
            .iter()
            .any(|d| matches!(d.owner, Owner::Unknown { .. }))
    );
    // The process cannot be opened.
    windows_state(&claude_dir, 44, 5, &claude_dir);
    host.win_fails.borrow_mut().insert(44);
    let discovery = fixture.discover(&host);
    assert!(
        discovery
            .definitions
            .iter()
            .any(|d| matches!(d.process, ProcessState::Unknown { .. }))
    );
    assert!(!discovery.blockers().is_empty());
}

/// A row whose image path resolves on disk to itself.
fn row(pid: u32, path: Option<&str>, command: &str) -> ProcessRow {
    ProcessRow {
        pid,
        executable: path.map(str::to_string),
        resolved: path.map(str::to_string),
        command_line: Some(command.to_string()),
    }
}

/// A row whose image path does not resolve on disk.
fn unresolved(pid: u32, path: &str, command: &str) -> ProcessRow {
    ProcessRow {
        resolved: None,
        ..row(pid, Some(path), command)
    }
}

#[test]
fn the_process_scan_separates_workers_from_other_occupants() {
    let installed = Path::new(r"C:\Users\A B\AppData\Local\Programs\prog\ktest.exe");
    let exe = installed.display().to_string();
    let aside = format!(
        r"C:\Users\A B\AppData\Local\Programs\prog\.{}.replace.0123abcd.bak",
        BRAND.binary_name
    );
    let rows = vec![
        row(
            1,
            Some(&exe),
            &format!("\"{exe}\" __run-background-proxy --instance-v2"),
        ),
        row(
            2,
            Some(&aside),
            &format!("\"{aside}\" __run-background-proxy"),
        ),
        row(
            3,
            Some(&exe),
            &format!("\"{exe}\" --environment claude claude -- --resume"),
        ),
        row(4, Some(&exe), &format!("\"{exe}\" ui")),
        row(5, Some(&exe), &format!("\"{exe}\" logs")),
        row(6, Some(&exe), &format!("\"{exe}\"")),
        row(
            7,
            Some(&exe),
            &format!("\"{exe}\" --instance-dir \"C:\\x y\" status"),
        ),
        row(8, None, "?"),
        row(
            9,
            Some(r"C:\Other\ktest.exe"),
            "ktest.exe __run-background-proxy",
        ),
        row(
            10,
            Some(&exe.to_uppercase().replace("C:", r"\\?\C:")),
            "x.exe codex",
        ),
        // Not resolvable: a short (8.3) spelling or the same file name
        // elsewhere could be the program, so they are unknown; a resolvable
        // path through `..` is the program.
        unresolved(
            11,
            r"C:\Users\AB~1\AppData\Local\Programs\prog\ktest.exe",
            "x __run-background-proxy",
        ),
        unresolved(12, r"D:\gone\ktest.exe", "x __run-background-proxy"),
        unresolved(13, r"D:\gone\other.exe", "x"),
        unresolved(
            14,
            r"C:\Users\A B\AppData\Local\Programs\x\..\prog\ktest.exe",
            "x __run-background-proxy --instance-v2",
        ),
        // Strict worker arguments: anything more is another command.
        row(
            15,
            Some(&exe),
            &format!("\"{exe}\" __run-background-proxy --instance-v2 --extra"),
        ),
        row(99, Some(&exe), &format!("\"{exe}\" __migrate-probe scan")),
    ];
    let scan = windows::classify(&rows, &exe, true, 99);
    let others = scan
        .others
        .iter()
        .map(|o| (o.pid, o.role.clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        others,
        [
            (3, OccupantRole::Launcher("claude".into())),
            (4, OccupantRole::Ui),
            (5, OccupantRole::Logs),
            (6, OccupantRole::Foreground),
            (7, OccupantRole::Other("status".into())),
            (8, OccupantRole::Unidentified),
            (10, OccupantRole::Launcher("codex".into())),
            (11, OccupantRole::Unidentified),
            (12, OccupantRole::Unidentified),
            (15, OccupantRole::Other("__run-background-proxy".into())),
        ]
    );
    assert_eq!(
        scan.workers.iter().map(|o| o.pid).collect::<Vec<_>>(),
        [1, 2, 14]
    );
    // The report carries pid, image path and role, never a command line.
    let text = serde_json::to_string(&scan.others).unwrap();
    assert!(!text.contains("--resume"), "{text}");
    assert!(scan.blocks_stop_for_update());
    assert!(scan.blocks_after_replace());
    // Before the stop only non-workers block; after the replacement a
    // worker blocks too.
    let quiet = windows::classify(
        &[row(
            1,
            Some(&exe),
            &format!("\"{exe}\" __run-background-proxy"),
        )],
        &exe,
        true,
        99,
    );
    assert!(!quiet.blocks_stop_for_update());
    assert!(quiet.blocks_after_replace());
    let host = Fake {
        rows: rows.into(),
        ..Fake::new(Platform::Windows, Path::new("/h"))
    };
    // The installed path does not resolve here (it is not on this disk):
    // nothing is told apart by text, every candidate of the program's name
    // is of unknown role and blocks (B6).
    let scan = scan_installed(&host, installed).unwrap();
    assert!(scan.workers.is_empty());
    let unknown = scan
        .others
        .iter()
        .filter(|o| o.role == OccupantRole::Unidentified)
        .map(|o| o.pid)
        .collect::<Vec<_>>();
    assert_eq!(
        unknown,
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 99],
        "{scan:?}"
    );
    assert!(scan.blocks_stop_for_update());
}

#[test]
fn windows_state_parser() {
    assert_eq!(
        windows::parse_state("{\"version\":2,\"pid\":9,\"created\":3,\"instance\":\"C:\\\\x\"}")
            .unwrap(),
        windows::State::V2 {
            pid: 9,
            created: 3,
            instance: r"C:\x".into()
        }
    );
    assert_eq!(
        windows::parse_state(" 77\r\n").unwrap(),
        windows::State::Bare(77)
    );
    assert!(
        windows::parse_state("{\"version\":1,\"pid\":9,\"created\":3,\"instance\":\"x\"}").is_err()
    );
    assert!(windows::parse_state("1").is_err());
    assert!(windows::parse_state("garbage").is_err());
}

// ------------------------------------------------------------ intent

#[test]
fn the_intent_only_grows_and_errors_are_not_empty() {
    let fixture = Fixture::new();
    let root = &fixture.root;
    assert_eq!(read_intent(root).unwrap(), None);
    let claude = format!("claude-{}", "a".repeat(24));
    let set = |items: &[&str]| {
        items
            .iter()
            .map(|item| item.to_string())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        record_intent(root, &set(&["default"])).unwrap(),
        set(&["default"])
    );
    // An environment stopped meanwhile is not dropped; a new one is added.
    assert_eq!(
        record_intent(root, &set(&[&claude])).unwrap(),
        set(&["default", &claude])
    );
    assert_eq!(read_intent(root).unwrap(), Some(set(&["default", &claude])));
    assert_eq!(
        record_intent(root, &BTreeSet::new()).unwrap(),
        set(&["default", &claude])
    );

    let path = root.join(INTENT_FILENAME);
    for damaged in [
        "{".to_string(),
        "{\"schema\":2,\"running\":[]}".to_string(),
        "{\"schema\":1,\"running\":[\"nope\"]}".to_string(),
        "{\"schema\":1,\"running\":[\"default\",\"default\"]}".to_string(),
        "{\"schema\":1,\"running\":[],\"extra\":1}".to_string(),
    ] {
        fs::write(&path, &damaged).unwrap();
        assert!(read_intent(root).is_err(), "{damaged}");
        assert!(
            record_intent(root, &set(&["default"])).is_err(),
            "{damaged}"
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            damaged,
            "left as it was"
        );
    }
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(read_intent(root).is_err(), "unreadable is not absent");
    assert!(record_intent(root, &set(&["nope"])).is_err());
}

// ------------------------------------------------------------ stop / remove

fn linux_worker_fixture() -> (Fixture, Fake, Discovery) {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    linux_state(&default, 500, 50, Some(&default));
    host.procs.borrow_mut().insert(500, FakeProc::worker(50));
    let discovery = fixture.discover(&host);
    (fixture, host, discovery)
}

#[test]
fn a_linux_worker_is_stopped_then_its_record_deleted_each_step_idempotent() {
    let (fixture, host, discovery) = linux_worker_fixture();
    let definition = &discovery.definitions[0];
    let pid_file = fixture.root.join(BRAND.service.pid_filename);
    // Deleting first is refused while it runs: the record is the only handle.
    assert!(remove_definition(&fixture.root, definition, &host, &directory_verdict).is_err());
    assert!(pid_file.exists());
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    assert_eq!(*host.signals.borrow(), [(500, LinuxSignal::Term)]);
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::AlreadyDone
    );
    assert_eq!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    assert!(!pid_file.exists());
    assert_eq!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::AlreadyDone
    );
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::AlreadyDone
    );
}

#[test]
fn a_linux_worker_that_ignores_sigterm_is_killed_and_one_that_survives_fails() {
    let (fixture, host, discovery) = linux_worker_fixture();
    host.procs.borrow_mut().get_mut(&500).unwrap().obeys_term = false;
    assert_eq!(
        stop_definition(
            &fixture.root,
            &discovery.definitions[0],
            &host,
            &directory_verdict
        )
        .unwrap(),
        StepOutcome::Done
    );
    assert_eq!(
        *host.signals.borrow(),
        [(500, LinuxSignal::Term), (500, LinuxSignal::Kill)]
    );

    let (fixture, host, discovery) = linux_worker_fixture();
    host.procs.borrow_mut().get_mut(&500).unwrap().immortal = true;
    let error = stop_definition(
        &fixture.root,
        &discovery.definitions[0],
        &host,
        &directory_verdict,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("does not stop"), "{error:#}");
    assert!(fixture.root.join(BRAND.service.pid_filename).exists());
}

#[test]
fn a_replaced_record_is_not_signalled() {
    let (fixture, host, discovery) = linux_worker_fixture();
    // Meanwhile another worker was recorded for another directory.
    linux_state(&fixture.root, 600, 60, Some(Path::new("/elsewhere")));
    host.procs.borrow_mut().insert(600, FakeProc::worker(60));
    assert!(
        stop_definition(
            &fixture.root,
            &discovery.definitions[0],
            &host,
            &directory_verdict
        )
        .is_err()
    );
    assert!(host.signals.borrow().is_empty());
}

#[test]
fn definitions_of_other_roots_or_unknown_owners_are_never_touched() {
    let (fixture, host, discovery) = linux_worker_fixture();
    for owner in [
        Owner::Foreign {
            dir: PathBuf::from("/elsewhere"),
        },
        Owner::Unknown { reason: "x".into() },
    ] {
        let definition = Definition {
            owner,
            ..discovery.definitions[0].clone()
        };
        assert!(stop_definition(&fixture.root, &definition, &host, &directory_verdict).is_err());
        assert!(remove_definition(&fixture.root, &definition, &host, &directory_verdict).is_err());
    }
    assert!(host.signals.borrow().is_empty());
    assert!(fixture.root.join(BRAND.service.pid_filename).exists());
}

#[cfg(unix)]
#[test]
fn a_held_environment_lock_fails_the_stop_after_the_deadline() {
    let (fixture, host, discovery) = linux_worker_fixture();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(fixture.root.join(BRAND.service.lock_filename))
        .unwrap();
    lock.lock().unwrap();
    let error = stop_definition(
        &fixture.root,
        &discovery.definitions[0],
        &host,
        &directory_verdict,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("held by another"),
        "{error:#}"
    );
    assert!(host.clock.get() >= Duration::from_secs(10));
    assert!(host.signals.borrow().is_empty());
    drop(lock);
    assert_eq!(
        stop_definition(
            &fixture.root,
            &discovery.definitions[0],
            &host,
            &directory_verdict
        )
        .unwrap(),
        StepOutcome::Done
    );
}

#[cfg(unix)]
#[test]
fn systemd_units_are_disabled_then_deleted_then_reloaded() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let wants = host.unit_dir.join("default.target.wants");
    fs::create_dir_all(&wants).unwrap();
    let name = fixture.unit_name(&default);
    fs::write(
        host.unit_dir.join(&name),
        unit_text("/p", &default, &fixture.home),
    )
    .unwrap();
    std::os::unix::fs::symlink(host.unit_dir.join(&name), wants.join(&name)).unwrap();
    host.units
        .borrow_mut()
        .insert(name.clone(), loaded(&default, true, 31));
    let discovery = fixture.discover(&host);
    let definition = &discovery.definitions[0];
    assert!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).is_err(),
        "still active"
    );
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    assert_eq!(*host.disabled.borrow(), std::slice::from_ref(&name));
    assert_eq!(
        definition.environment_dir(&fixture.root),
        Some(default.clone())
    );
    assert_eq!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    assert!(!host.unit_dir.join(&name).exists() && !wants.join(&name).exists());
    finish_removals(&host, true).unwrap();
    assert_eq!(host.reloads.get(), 1);
    // After the reload the manager no longer knows it: both steps are done.
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::AlreadyDone
    );
    assert_eq!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::AlreadyDone
    );
    assert!(fixture.discover(&host).definitions.is_empty());
    finish_removals(&host, false).unwrap();
    assert_eq!(host.reloads.get(), 1);
}

#[test]
fn launch_agents_are_booted_out_then_their_plist_deleted() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::MacOs, &fixture.home);
    fs::create_dir_all(&host.agents_dir).unwrap();
    let label = fixture.label(&default);
    let plist = host.agents_dir.join(format!("{label}.plist"));
    fs::write(&plist, plist_text(&label, "/p", &default, &fixture.home)).unwrap();
    let target = format!("gui/501/{label}");
    host.agents
        .borrow_mut()
        .insert(target.clone(), print_text(&label, "/p", &default, Some(3)));
    let discovery = fixture.discover(&host);
    let definition = &discovery.definitions[0];
    assert!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).is_err(),
        "still loaded"
    );
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    assert_eq!(*host.bootouts.borrow(), [target]);
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::AlreadyDone
    );
    assert_eq!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    assert!(!plist.exists());
    assert_eq!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::AlreadyDone
    );
}

#[test]
fn windows_workers_are_terminated_then_the_record_deleted_and_followers_left_alone() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Windows, &fixture.home);
    windows_state(&default, 70, 700, &default);
    host.win.borrow_mut().insert(
        70,
        WindowsProcess::Present {
            created: 700,
            running: true,
            restricted: false,
        },
    );
    // An `aitp logs` follower record: not a worker, never stopped by the
    // migration (rev 6.2: other occupants are only listed).
    let followers = default.join("log-followers");
    fs::create_dir_all(&followers).unwrap();
    fs::write(followers.join("99.json"), "{}").unwrap();
    let discovery = fixture.discover(&host);
    let definition = &discovery.definitions[0];
    assert!(remove_definition(&fixture.root, definition, &host, &directory_verdict).is_err());
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    assert_eq!(*host.win_stopped.borrow(), [70]);
    assert!(followers.join("99.json").exists(), "followers untouched");
    // What the one-liner prints as `stopped: <dir>` and restores.
    assert_eq!(
        definition.environment_dir(&fixture.root),
        Some(default.clone())
    );
    assert_eq!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::AlreadyDone
    );

    // An elevated worker cannot be stopped: the step fails, the record stays.
    windows_state(&default, 71, 710, &default);
    host.win.borrow_mut().insert(
        71,
        WindowsProcess::Present {
            created: 710,
            running: true,
            restricted: true,
        },
    );
    let discovery = fixture.discover(&host);
    assert!(
        stop_definition(
            &fixture.root,
            &discovery.definitions[0],
            &host,
            &directory_verdict
        )
        .is_err()
    );
    assert!(
        remove_definition(
            &fixture.root,
            &discovery.definitions[0],
            &host,
            &directory_verdict
        )
        .is_err()
    );
    assert!(default.join(BRAND.service.pid_filename).exists());
}

// ------------------------------------------------------------ ports

#[test]
fn the_port_check_binds_each_listen_and_names_the_holder() {
    let fixture = Fixture::new();
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let held_addr = held.local_addr().unwrap();
    let free_addr = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    };
    fixture.default_env(&free_addr.to_string());
    let (claude, claude_dir) = fixture.named("claude", 'a', &held_addr.to_string());
    let receipt = claude_dir.join("desktop/claude/state");
    fs::create_dir_all(&receipt).unwrap();
    fs::write(
        receipt.join("proxy.json"),
        format!("{{\"main_listen\":\"{held_addr}\",\"listen\":\"{free_addr}\"}}"),
    )
    .unwrap();
    let host = Fake::new(Platform::Other, &fixture.home);
    let discovery = fixture.discover(&host);
    let checks = check_listens(&discovery);
    let summary = checks
        .iter()
        .map(|check| (check.environment.clone(), check.role, check.passed()))
        .collect::<Vec<_>>();
    assert_eq!(
        summary,
        [
            ("default".to_string(), "main", true),
            (claude.clone(), "main", false),
            (claude.clone(), "desktop", true),
        ]
    );
    let PortOutcome::Held {
        holders,
        holders_error,
    } = &checks[1].outcome
    else {
        panic!("held: {:?}", checks[1].outcome);
    };
    if cfg!(target_os = "linux") {
        assert_eq!(*holders_error, None);
        assert!(
            holders
                .iter()
                .any(|holder| holder.pid == std::process::id()),
            "{holders:?}"
        );
        assert!(
            checks[1]
                .describe()
                .contains(&format!("pid {}", std::process::id()))
        );
    }
    drop(held);
    assert!(check_listens(&discovery).iter().all(PortCheck::passed));
}

#[test]
fn lsof_output_names_the_holders_of_this_address_only() {
    let text =
        "p34136\ncprog\nn127.0.0.1:63138\np40\ncother\nn127.0.0.2:63138\np41\ncwild\nn*:63138\n";
    let holders = ports::parse_lsof(text, "127.0.0.1:63138".parse().unwrap()).unwrap();
    assert_eq!(
        holders,
        [
            ports::Holder {
                pid: 34136,
                name: "prog".into()
            },
            ports::Holder {
                pid: 41,
                name: "wild".into()
            }
        ]
    );
    assert!(
        ports::parse_lsof("", "127.0.0.1:1".parse().unwrap())
            .unwrap()
            .is_empty()
    );
    // A line that is not lsof's is an error, not "no holder".
    assert!(ports::parse_lsof("pxyz\nn*:1\n", "127.0.0.1:1".parse().unwrap()).is_err());
    // The failure is reported with the refusal.
    let check = PortCheck {
        environment: "default".into(),
        role: "main",
        address: "127.0.0.1:1".parse().unwrap(),
        outcome: PortOutcome::Held {
            holders: Vec::new(),
            holders_error: Some("cannot read /proc/net/tcp".into()),
        },
    };
    assert!(!check.passed());
    assert!(
        check.describe().contains("cannot list its holders"),
        "{}",
        check.describe()
    );
}

#[test]
fn the_probe_command_parses_only_its_own_arguments() {
    let parse =
        |args: &[&str]| probe::parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
    assert!(parse(&["discover"]).is_ok());
    assert!(parse(&["stop", "--no-service-manager"]).is_ok());
    assert!(parse(&["scan", "--installed-exe", "C:\\p.exe"]).is_ok());
    assert!(parse(&["scan"]).is_err());
    assert!(parse(&["discover", "--installed-exe", "x"]).is_err());
    assert!(parse(&["migrate"]).is_err());
    assert!(parse(&[]).is_err());
    assert!(parse(&["ports", "--yes"]).is_err());
}

// ------------------------------------------------------------ review round 2

/// A unit with a file, a wants link and a loaded manager entry for `dir`.
#[cfg(unix)]
fn unit_on_disk(fixture: &Fixture, host: &Fake, dir: &Path, unit: FakeUnit) -> String {
    let name = fixture.unit_name(dir);
    let wants = host.unit_dir.join("default.target.wants");
    fs::create_dir_all(&wants).unwrap();
    fs::write(
        host.unit_dir.join(&name),
        unit_text("/p", dir, &fixture.home),
    )
    .unwrap();
    std::os::unix::fs::symlink(host.unit_dir.join(&name), wants.join(&name)).unwrap();
    host.units.borrow_mut().insert(name.clone(), unit);
    name
}

#[cfg(unix)]
#[test]
fn a_wants_link_that_is_not_a_link_to_the_unit_file_blocks() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let name = unit_on_disk(&fixture, &host, &default, loaded(&default, false, 0));
    let link = host.unit_dir.join("default.target.wants").join(&name);
    assert!(fixture.discover(&host).blockers().is_empty());

    // A link to another (existing) file.
    fs::remove_file(&link).unwrap();
    fs::write(fixture.home.join("elsewhere.service"), "x").unwrap();
    std::os::unix::fs::symlink(fixture.home.join("elsewhere.service"), &link).unwrap();
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].owner,
        Owner::Unknown { .. }
    ));
    assert!(!discovery.blockers().is_empty());

    // A regular file instead of a link.
    fs::remove_file(&link).unwrap();
    fs::write(&link, "x").unwrap();
    assert!(!fixture.discover(&host).blockers().is_empty());
}

#[cfg(unix)]
#[test]
fn the_manager_and_the_unit_file_must_agree() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let (_, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::Linux, &fixture.home);
    // The file serves the default environment, the manager runs another.
    let name = unit_on_disk(&fixture, &host, &default, loaded(&claude_dir, true, 7));
    let discovery = fixture.discover(&host);
    let Owner::Unknown { reason } = &discovery.definitions[0].owner else {
        panic!("{:?}", discovery.definitions[0].owner);
    };
    assert!(reason.contains("unit file says"), "{reason}");
    assert!(!discovery.blockers().is_empty());

    // Same command line, but the manager loaded another file.
    host.units.borrow_mut().insert(
        name.clone(),
        FakeUnit {
            fragment: Some("/etc/systemd/user/other.service".into()),
            ..loaded(&default, true, 7)
        },
    );
    let discovery = fixture.discover(&host);
    let Owner::Unknown { reason } = &discovery.definitions[0].owner else {
        panic!("{:?}", discovery.definitions[0].owner);
    };
    assert!(reason.contains("loaded it from"), "{reason}");
    host.units
        .borrow_mut()
        .insert(name, loaded(&default, true, 7));
    assert!(fixture.discover(&host).blockers().is_empty());
}

#[cfg(unix)]
#[test]
fn an_interrupted_removal_leaves_the_unit_file_for_the_next_run() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let name = unit_on_disk(&fixture, &host, &default, loaded(&default, true, 31));
    let unit = host.unit_dir.join(&name);
    let link = host.unit_dir.join("default.target.wants").join(&name);
    let discovery = fixture.discover(&host);
    let definition = &discovery.definitions[0];
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    // The run is interrupted right after the first delete (the link goes
    // first): the unit file alone remains and still names its directory.
    fs::remove_file(&link).unwrap();
    assert!(unit.exists());

    // The next run finds and judges it by itself, then finishes.
    let discovery = fixture.discover(&host);
    assert!(
        discovery.blockers().is_empty(),
        "{:?}",
        discovery.blockers()
    );
    let definition = &discovery.definitions[0];
    assert_eq!(definition.owner, env_owner("default"));
    assert!(matches!(
        &definition.kind,
        Kind::SystemdUnit {
            unit_file: Some(_),
            wants_link: None,
            ..
        }
    ));
    assert_eq!(
        stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::AlreadyDone
    );
    assert_eq!(
        remove_definition(&fixture.root, definition, &host, &directory_verdict).unwrap(),
        StepOutcome::Done
    );
    assert!(!unit.exists());
    // Nothing that was not verified at discovery is deleted: a link that
    // appeared after this run's discovery is refused and left alone.
    fs::write(&unit, unit_text("/p", &default, &fixture.home)).unwrap();
    let discovery = fixture.discover(&host);
    std::os::unix::fs::symlink(&unit, &link).unwrap();
    let error = remove_definition(
        &fixture.root,
        &discovery.definitions[0],
        &host,
        &directory_verdict,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("appeared after discovery"),
        "{error:#}"
    );
    assert!(unit.exists() && fs::symlink_metadata(&link).is_ok());
}

#[test]
fn an_owner_that_changed_since_discovery_is_not_stopped() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let (_, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let name = fixture.unit_name(&default);
    host.units
        .borrow_mut()
        .insert(name.clone(), loaded(&default, true, 9));
    let discovery = fixture.discover(&host);
    assert_eq!(owners(&discovery), vec![env_owner("default")]);
    // Between discovery and the stop the manager's unit was replaced by
    // one that serves another directory.
    host.units
        .borrow_mut()
        .insert(name, loaded(&claude_dir, true, 9));
    let error = stop_definition(
        &fixture.root,
        &discovery.definitions[0],
        &host,
        &directory_verdict,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("changed since discovery"),
        "{error:#}"
    );
    assert!(host.disabled.borrow().is_empty());
}

#[test]
fn an_environment_that_starts_meanwhile_is_added_to_the_intent_first() {
    let fixture = Fixture::new();
    let (claude, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let name = fixture.unit_name(&claude_dir);
    host.units
        .borrow_mut()
        .insert(name.clone(), loaded(&claude_dir, false, 0));
    let discovery = fixture.discover(&host);
    assert!(discovery.running_ids().is_empty());
    assert!(read_intent(&fixture.root).unwrap().is_none());
    // It starts after discovery, before the lock is held.
    host.units
        .borrow_mut()
        .insert(name.clone(), loaded(&claude_dir, true, 12));
    let groups = discovery.owned_by_environment();
    assert_eq!(groups.len(), 1);
    let (dir, definitions) = &groups[0];
    let report = stop_environment(
        &fixture.root,
        dir,
        definitions,
        &host,
        &directory_verdict,
        host.now() + LOCK_WAIT,
        &mut || Ok(()),
    );
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.intent_added, std::slice::from_ref(&claude));
    assert!(report.stopped);
    assert_eq!(
        read_intent(&fixture.root).unwrap(),
        Some(BTreeSet::from([claude]))
    );
    assert_eq!(*host.disabled.borrow(), [name]);
}

#[test]
fn an_environment_whose_worker_stopped_counts_as_stopped_even_if_a_later_step_fails() {
    let (fixture, host, _) = linux_worker_fixture();
    // The same environment also has an (inactive) unit.
    let name = fixture.unit_name(&fixture.root);
    fs::create_dir_all(&host.unit_dir).unwrap();
    fs::write(
        host.unit_dir.join(&name),
        unit_text("/p", &fixture.root, &fixture.home),
    )
    .unwrap();
    host.units
        .borrow_mut()
        .insert(name.clone(), loaded(&fixture.root, false, 0));
    let discovery = fixture.discover(&host);
    assert_eq!(discovery.definitions.len(), 2);
    let groups = discovery.owned_by_environment();
    let (dir, definitions) = &groups[0];
    assert_eq!(definitions.len(), 2);
    // The manager stops answering after discovery: the unit's steps fail.
    host.show_fails.borrow_mut().insert(name);
    let report = stop_environment(
        &fixture.root,
        dir,
        definitions,
        &host,
        &directory_verdict,
        host.now() + LOCK_WAIT,
        &mut || Ok(()),
    );
    assert!(report.stopped, "the worker was stopped by this run");
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    assert_eq!(*host.signals.borrow(), [(500, LinuxSignal::Term)]);
}

#[test]
fn launchctl_print_exit_codes() {
    use launchd::{PrintExit, print_exit};
    assert_eq!(print_exit(true, Some(0)), PrintExit::Loaded);
    assert_eq!(print_exit(false, Some(113)), PrintExit::NotLoaded);
    for code in [Some(1), Some(5), Some(3), None] {
        assert_eq!(print_exit(false, code), PrintExit::Failed, "{code:?}");
    }
}

#[test]
fn launchctl_print_is_read_strictly() {
    let dir = Path::new("/Users/u/.prog");
    let label = "x.label";
    let good = print_text(label, "/p", dir, Some(3));
    assert!(launchd::parse_print(&good).is_ok());
    // Truncated before the service block closes.
    let cut = good.rsplit_once('}').unwrap().0;
    assert!(launchd::parse_print(cut).is_err());
    // A field twice.
    let twice = good.replace(
        "\tstate = running\n",
        "\tstate = running\n\tstate = running\n",
    );
    assert!(launchd::parse_print(&twice).is_err());
    // Values are not trimmed: a trailing space stays part of the path.
    let spaced = good.replace(
        &format!("\t\t{}\n\t}}\n\n\tinherited", dir.display()),
        &format!("\t\t{} \n\t}}\n\n\tinherited", dir.display()),
    );
    let printed = launchd::parse_print(&spaced).unwrap();
    assert_eq!(printed.arguments[2], format!("{} ", dir.display()));
    // A relative program is not one this program writes.
    let mut environment = BTreeMap::new();
    environment.insert("H".to_string(), "/d".to_string());
    let words = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(
        launchd::served_dir(&words(&["/p", "--instance-dir", "/d"]), &environment, "H").is_ok()
    );
    assert!(
        launchd::served_dir(&words(&["p", "--instance-dir", "/d"]), &environment, "H").is_err()
    );
    assert!(launchd::served_dir(&words(&["", "--instance-dir", "/d"]), &environment, "H").is_err());
}

#[test]
fn systemctl_show_is_read_strictly() {
    assert!(systemd::parse_show("LoadState=loaded\nLoadState=loaded\n").is_err());
    assert!(systemd::parse_show("Other=1\nOther=2\nLoadState=loaded\n").is_ok());
    let show = |text: &str| systemd::parse_show(text).unwrap();
    assert!(systemd::stopped(&show("LoadState=not-found\nActiveState=inactive\n")).is_ok());
    assert!(systemd::stopped(&show("LoadState=loaded\nActiveState=inactive\n")).is_ok());
    assert!(systemd::stopped(&show("LoadState=loaded\nActiveState=failed\n")).is_ok());
    assert!(systemd::stopped(&show("LoadState=loaded\nActiveState=deactivating\n")).is_err());
    assert!(systemd::stopped(&show("LoadState=masked\nActiveState=inactive\n")).is_err());
    assert!(systemd::stopped(&show("LoadState=loaded\nActiveState=maintenance\n")).is_err());
    assert!(systemd::stopped(&show("")).is_err());
    let words = |text: &str| systemd::split_words(text).unwrap();
    assert!(systemd::served_dir(&words("p --instance-dir /d"), &words("H=/d"), "H").is_err());
}

#[test]
fn every_address_a_desktop_receipt_records_is_rechecked() {
    let fixture = Fixture::new();
    let dir = fixture.default_env("127.0.0.1:41001");
    let receipt_dir = dir.join("desktop/claude/state");
    fs::create_dir_all(&receipt_dir).unwrap();
    let receipt = |text: &str| {
        fs::write(receipt_dir.join("proxy.json"), text).unwrap();
        discover::read_listens(&dir)
    };
    let main: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let desktop: SocketAddr = "127.0.0.1:41011".parse().unwrap();
    assert_eq!(
        receipt(r#"{"main_listen":"127.0.0.1:41001","listen":"127.0.0.1:41011"}"#),
        Listens::Configured {
            main: Some(main),
            desktop: Some(desktop)
        }
    );
    // A receipt 0.2.1 would not accept still names an address that may be
    // held: it stays in the re-check set (never silently dropped).
    for (text, kept) in [
        (
            r#"{"main_listen":"127.0.0.1:49999","listen":"127.0.0.1:41011"}"#,
            Some("127.0.0.1:41011"),
        ),
        (
            r#"{"main_listen":"127.0.0.1:41001","listen":"0.0.0.0:41011"}"#,
            Some("0.0.0.0:41011"),
        ),
        // Nothing listens on port 0; the main address is checked already.
        (
            r#"{"main_listen":"127.0.0.1:41001","listen":"127.0.0.1:0"}"#,
            None,
        ),
        (
            r#"{"main_listen":"127.0.0.1:41001","listen":"127.0.0.1:41001"}"#,
            None,
        ),
    ] {
        assert_eq!(
            receipt(text),
            Listens::Configured {
                main: Some(main),
                desktop: kept.map(|text| text.parse().unwrap())
            },
            "{text}"
        );
    }
    // A receipt that cannot be read refuses.
    assert!(matches!(receipt("{"), Listens::Error { .. }));
    // The main address must be loopback with a port.
    Fixture::config(&dir, "0.0.0.0:41001");
    assert!(matches!(
        discover::read_listens(&dir),
        Listens::Error { .. }
    ));
    Fixture::config(&dir, "127.0.0.1:0");
    assert!(matches!(
        discover::read_listens(&dir),
        Listens::Error { .. }
    ));
    // No configuration: the receipt is still read.
    fs::remove_file(dir.join(crate::CONFIG_FILENAME.get())).unwrap();
    assert_eq!(
        receipt(r#"{"main_listen":"127.0.0.1:41001","listen":"127.0.0.1:41011"}"#),
        Listens::Configured {
            main: None,
            desktop: Some(desktop)
        }
    );
    fs::remove_file(receipt_dir.join("proxy.json")).unwrap();
    assert_eq!(discover::read_listens(&dir), Listens::NotConfigured);
}

#[test]
fn a_dead_v2_record_of_another_instance_is_unknown() {
    let fixture = Fixture::new();
    let (_, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    let host = Fake::new(Platform::Windows, &fixture.home);
    // The process is gone, but the record names another directory: it
    // was not written by this environment's worker.
    windows_state(&claude_dir, 44, 5, &fixture.home.join("elsewhere"));
    let discovery = fixture.discover(&host);
    assert!(matches!(
        discovery.definitions[0].owner,
        Owner::Unknown { .. }
    ));
    assert!(!discovery.blockers().is_empty());
}

#[test]
fn win32_error_codes_map_to_gone_or_error() {
    use windows::{OpenFailure, exit_code_running, open_failure, wait_running};
    assert_eq!(open_failure(87, None), OpenFailure::NoSuchProcess);
    assert_eq!(open_failure(5, None), OpenFailure::RetryLimited);
    assert_eq!(open_failure(5, Some(87)), OpenFailure::NoSuchProcess);
    assert_eq!(open_failure(5, Some(5)), OpenFailure::Error(5));
    assert_eq!(open_failure(6, None), OpenFailure::Error(6));
    assert!(wait_running(258, 0).unwrap());
    assert!(!wait_running(0, 0).unwrap());
    assert!(wait_running(0xFFFF_FFFF, 6).is_err());
    assert!(exit_code_running(true, 259, 0).unwrap());
    assert!(!exit_code_running(true, 0, 0).unwrap());
    assert!(exit_code_running(false, 0, 5).is_err());
}

#[test]
fn state_files_must_be_regular_files() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    fs::create_dir_all(default.join(BRAND.service.pid_filename)).unwrap();
    assert!(!fixture.discover(&host).blockers().is_empty());
    fs::remove_dir(default.join(BRAND.service.pid_filename)).unwrap();
    fs::create_dir_all(fixture.root.join(INTENT_FILENAME)).unwrap();
    assert!(read_intent(&fixture.root).is_err());
    #[cfg(unix)]
    {
        fs::remove_dir(fixture.root.join(INTENT_FILENAME)).unwrap();
        std::os::unix::fs::symlink("/nonexistent", fixture.root.join(INTENT_FILENAME)).unwrap();
        assert!(read_intent(&fixture.root).is_err());
        std::os::unix::fs::symlink("/nonexistent", default.join(BRAND.service.pid_filename))
            .unwrap();
        assert!(!fixture.discover(&host).blockers().is_empty());
    }
}

// ------------------------------------------------------------ frozen 0.2.1 shapes

#[test]
fn service_suffix_hash_vectors() {
    // Measured from a 0.2.1 install (CI legacy harness evidence).
    assert_eq!(
        service_suffix_for(
            Path::new("/home/legacyuser/.aitp"),
            Path::new("/home/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e"),
        ),
        "-24aabd6ecda0bf62ecef88c3"
    );
    assert_eq!(
        crate::environment_scope::environment_name(
            "codex",
            Path::new("/home/legacyuser/projects/codex-a")
        ),
        "codex-28535136736427cc91e64b1e"
    );
    assert_eq!(service_suffix_for(Path::new("/r"), Path::new("/r")), "");
}

/// The unit file a 0.2.1 install wrote (CI legacy harness evidence).
const FROZEN_UNIT: &str = "[Unit]\nDescription=AITP local Claude Code proxy\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nEnvironment=\"AITP_HOME=/home/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e\"\nWorkingDirectory=/home/legacyuser\nExecStart=\"/home/legacyuser/.local/bin/aitp\" --instance-dir \"/home/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e\"\nRestart=on-failure\nRestartSec=2s\nStandardOutput=journal\nStandardError=journal\n\n[Install]\nWantedBy=default.target\n";

/// `systemctl --user show` of that unit, running (systemd 255).
const FROZEN_SHOW: &str = "LoadState=loaded\nActiveState=active\nMainPID=234\nExecStart={ path=/home/legacyuser/.local/bin/aitp ; argv[]=/home/legacyuser/.local/bin/aitp --instance-dir /home/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e ; ignore_errors=no ; start_time=[Tue 2026-12-15 13:08:28 UTC] ; stop_time=[n/a] ; pid=234 ; code=(null) ; status=0/0 }\nEnvironment=AITP_HOME=/home/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e\nFragmentPath=/home/legacyuser/.config/systemd/user/aitp-24aabd6ecda0bf62ecef88c3.service\n";

/// The plist 0.2.1 `render_launchd_plist` writes (`git show v0.2.1:src/lib.rs`).
const FROZEN_PLIST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key>\n  <string>io.github.2742zdz.aitp.local-proxy-24aabd6ecda0bf62ecef88c3</string>\n  <key>ProgramArguments</key>\n  <array>\n    <string>/Users/legacyuser/.local/bin/aitp</string>\n    <string>--instance-dir</string>\n    <string>/Users/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e</string>\n  </array>\n  <key>EnvironmentVariables</key>\n  <dict>\n    <key>AITP_HOME</key>\n    <string>/Users/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e</string>\n  </dict>\n  <key>WorkingDirectory</key>\n  <string>/Users/legacyuser</string>\n  <key>RunAtLoad</key>\n  <true/>\n  <key>KeepAlive</key>\n  <true/>\n  <key>StandardOutPath</key>\n  <string>/Users/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e/aitp.log</string>\n  <key>StandardErrorPath</key>\n  <string>/Users/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e/aitp.log</string>\n</dict>\n</plist>\n";

#[test]
fn frozen_021_shapes_are_read() {
    let dir = "/home/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e";
    assert_eq!(
        systemd::unit_file_dir(FROZEN_UNIT, "AITP_HOME").unwrap(),
        dir
    );
    let show = systemd::parse_show(FROZEN_SHOW).unwrap();
    let argv = systemd::exec_start_argv(&show["ExecStart"]).unwrap();
    let environment = systemd::environment(&show["Environment"]).unwrap();
    assert_eq!(
        systemd::served_dir(&argv, &environment, "AITP_HOME").unwrap(),
        dir
    );
    assert_eq!(systemd::main_pid(&show), Some(234));
    assert_eq!(
        launchd::plist_dir(
            FROZEN_PLIST,
            "io.github.2742zdz.aitp.local-proxy-24aabd6ecda0bf62ecef88c3",
            "AITP_HOME"
        )
        .unwrap(),
        "/Users/legacyuser/.aitp/environments/codex-28535136736427cc91e64b1e"
    );
    assert!(
        launchd::plist_dir(
            FROZEN_PLIST,
            "io.github.2742zdz.aitp.local-proxy",
            "AITP_HOME"
        )
        .is_err()
    );
}

#[test]
fn a_signal_sent_without_a_pidfd_is_reported() {
    let (fixture, host, discovery) = linux_worker_fixture();
    host.no_pidfd.set(true);
    let groups = discovery.owned_by_environment();
    let (dir, definitions) = &groups[0];
    let report = stop_environment(
        &fixture.root,
        dir,
        definitions,
        &host,
        &directory_verdict,
        host.now() + LOCK_WAIT,
        &mut || Ok(()),
    );
    assert!(
        report.stopped && report.errors.is_empty(),
        "{:?}",
        report.errors
    );
    assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
    assert!(report.notes[0].contains("kill(2)"), "{:?}", report.notes);
}

#[cfg(unix)]
#[test]
fn a_dangling_wants_link_is_reported_and_left_in_place() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let name = unit_on_disk(&fixture, &host, &default, loaded(&default, false, 0));
    let link = host.unit_dir.join("default.target.wants").join(&name);
    // The unit file is gone and the manager no longer knows the unit: the
    // link's name is its only evidence.
    fs::remove_file(host.unit_dir.join(&name)).unwrap();
    host.units.borrow_mut().clear();
    let discovery = fixture.discover(&host);
    assert!(
        discovery.definitions.is_empty(),
        "{:?}",
        discovery.definitions
    );
    assert!(discovery.blockers().is_empty());
    assert_eq!(discovery.notes.len(), 1, "{:?}", discovery.notes);
    assert!(fs::symlink_metadata(&link).is_ok());
}

// ------------------------------------------------------------ confirm round

#[test]
fn a_confirmed_windows_stop_counts_even_if_a_later_step_fails() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Windows, &fixture.home);
    windows_state(&default, 70, 700, &default);
    host.win.borrow_mut().insert(
        70,
        WindowsProcess::Present {
            created: 700,
            running: true,
            restricted: false,
        },
    );
    let discovery = fixture.discover(&host);
    let groups = discovery.owned_by_environment();
    let (dir, definitions) = &groups[0];
    // The record cannot be read any more once the worker is gone.
    *host.damage_on_win_stop.borrow_mut() = Some(default.join(BRAND.service.pid_filename));
    let report = stop_environment(
        &fixture.root,
        dir,
        definitions,
        &host,
        &directory_verdict,
        host.now() + LOCK_WAIT,
        &mut || Ok(()),
    );
    assert_eq!(*host.win_stopped.borrow(), [70]);
    assert!(report.stopped, "confirmed exited: stopped");
    assert_eq!(report.steps[0].stop, Ok(StepOutcome::Done));
    assert!(
        matches!(report.steps[0].remove, Some(Err(_))),
        "{:?}",
        report.steps
    );
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
}

#[test]
fn a_user_manager_that_stops_answering_is_never_gone() {
    let fixture = Fixture::new();
    let default = fixture.default_env("127.0.0.1:41001");
    let mut host = Fake::new(Platform::Linux, &fixture.home);
    // Known to the manager only (no unit file on disk).
    host.units
        .borrow_mut()
        .insert(fixture.unit_name(&default), loaded(&default, true, 9));
    let discovery = fixture.discover(&host);
    let definition = &discovery.definitions[0];
    host.availability = SystemdAvailability::QueryFailed("Failed to connect to bus".into());
    let error = stop_definition(&fixture.root, definition, &host, &directory_verdict).unwrap_err();
    assert!(
        format!("{error:#}").contains("does not answer"),
        "{error:#}"
    );
    assert!(remove_definition(&fixture.root, definition, &host, &directory_verdict).is_err());
    assert!(host.disabled.borrow().is_empty());
}

#[test]
fn a_worker_that_is_no_longer_verified_is_not_signalled() {
    let (fixture, host, discovery) = linux_worker_fixture();
    // Same pid and start time, but the marker is gone: unknown, not ours
    // to signal.
    host.procs.borrow_mut().get_mut(&500).unwrap().marker = false;
    let error = stop_definition(
        &fixture.root,
        &discovery.definitions[0],
        &host,
        &directory_verdict,
    )
    .unwrap_err();
    assert!(!format!("{error:#}").is_empty());
    assert!(host.signals.borrow().is_empty());
}

#[test]
fn a_running_environment_is_in_the_intent_before_it_is_stopped() {
    // Running at discovery, but no intent written yet by the caller.
    let (fixture, host, discovery) = linux_worker_fixture();
    assert!(read_intent(&fixture.root).unwrap().is_none());
    let groups = discovery.owned_by_environment();
    let (dir, definitions) = &groups[0];
    let report = stop_environment(
        &fixture.root,
        dir,
        definitions,
        &host,
        &directory_verdict,
        host.now() + LOCK_WAIT,
        &mut || Ok(()),
    );
    assert!(
        report.stopped && report.errors.is_empty(),
        "{:?}",
        report.errors
    );
    assert!(report.intent_added.is_empty(), "it ran at discovery");
    assert_eq!(
        read_intent(&fixture.root).unwrap(),
        Some(BTreeSet::from(["default".to_string()]))
    );
}

#[test]
fn a_failed_judgment_under_the_lock_refuses_and_records_nothing() {
    let fixture = Fixture::new();
    let (_, claude_dir) = fixture.named("claude", 'a', "127.0.0.1:41002");
    fixture.default_env("127.0.0.1:41001");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let name = fixture.unit_name(&claude_dir);
    host.units
        .borrow_mut()
        .insert(name.clone(), loaded(&claude_dir, false, 0));
    let discovery = fixture.discover(&host);
    host.show_fails.borrow_mut().insert(name);
    let groups = discovery.owned_by_environment();
    let (dir, definitions) = &groups[0];
    let report = stop_environment(
        &fixture.root,
        dir,
        definitions,
        &host,
        &directory_verdict,
        host.now() + LOCK_WAIT,
        &mut || Ok(()),
    );
    assert!(!report.stopped);
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    assert!(host.disabled.borrow().is_empty());
    assert!(read_intent(&fixture.root).unwrap().is_none());
}

mod migrate_command;
