//! `aitp migrate` (rev 6.1 §3 steps 1-6) and `--stop-for-update` against
//! the fake host: each step, the refusals that change nothing, and a run
//! killed at every point between side effects followed by a second run
//! that converges.

use super::*;
use crate::service_migration::migrate::{
    Machine, Mode, ORIGIN_MIGRATED_UNKNOWN, Service, Supervisor, migrate,
};
use crate::service_registry::{self as registry, Registry, RegistryRead};
use std::net::TcpListener;

/// The operation layer: starts and stops on request, or fails. A started
/// supervisor serves the registry it finds.
#[derive(Default)]
struct FakeService {
    pid: Cell<Option<u32>>,
    instance: RefCell<Option<String>>,
    starts: Cell<u32>,
    stops: Cell<u32>,
    start_fails: Cell<bool>,
    stop_fails: Cell<bool>,
    /// The single service's definition file `check_owner` reads (none:
    /// not installed).
    definition: RefCell<Option<PathBuf>>,
}

impl FakeService {
    /// A supervisor runs as `pid`, serving registry `instance`.
    fn runs(&self, pid: u32, instance: Option<&str>) {
        self.pid.set(Some(pid));
        *self.instance.borrow_mut() = instance.map(str::to_string);
    }
}

const SUPERVISOR: u32 = 4242;

impl Service for FakeService {
    fn running(&self, _root: &Path) -> Option<Supervisor> {
        Some(Supervisor {
            pid: self.pid.get()?,
            instance: self.instance.borrow().clone(),
        })
    }
    fn check_owner(&self, root: &Path) -> anyhow::Result<()> {
        match self.definition.borrow().as_deref() {
            Some(path) => crate::service_platform::check_owner_at(path, root),
            None => Ok(()),
        }
    }
    fn start(&self, root: &Path) -> anyhow::Result<Vec<String>> {
        if self.start_fails.get() {
            anyhow::bail!("the service did not start");
        }
        self.starts.set(self.starts.get() + 1);
        let RegistryRead::Ok(registry) = registry::read_registry(root) else {
            anyhow::bail!("no registry to serve");
        };
        self.runs(SUPERVISOR, Some(&registry.instance));
        Ok(vec![format!("service: running (pid {SUPERVISOR})")])
    }
    fn stop(&self, _root: &Path) -> anyhow::Result<bool> {
        if self.stop_fails.get() {
            anyhow::bail!("cannot stop the service");
        }
        let ran = self.pid.take().is_some();
        if ran {
            self.stops.set(self.stops.get() + 1);
        }
        Ok(ran)
    }
}

/// A loopback address nothing listens on.
fn free_address() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

/// 0.2.1 on Linux without systemd: the default environment and `claude`
/// run (detached workers), `codex` is configured but stopped (its record
/// names a process that is gone).
struct Legacy {
    fixture: Fixture,
    host: Fake,
    service: FakeService,
    /// An environment id the identity check calls unusable.
    unusable: RefCell<Option<String>>,
    /// The program a plain run runs as (Windows aside cleanup).
    program: RefCell<Option<PathBuf>>,
    claude: (String, PathBuf),
    codex: (String, PathBuf),
}

impl Legacy {
    fn new(platform: Platform) -> Self {
        let fixture = Fixture::new();
        fixture.default_env(&free_address());
        let claude = fixture.named("claude", 'a', &free_address());
        let codex = fixture.named("codex", 'b', &free_address());
        let host = Fake::new(platform, &fixture.home);
        let legacy = Self {
            fixture,
            host,
            service: FakeService::default(),
            unusable: RefCell::default(),
            program: RefCell::default(),
            claude,
            codex,
        };
        match platform {
            Platform::Linux => {
                for (dir, pid) in [(legacy.root().clone(), 101), (legacy.claude.1.clone(), 102)] {
                    linux_state(&dir, pid, 1000 + u64::from(pid), Some(&dir));
                    legacy
                        .host
                        .procs
                        .borrow_mut()
                        .insert(pid, FakeProc::worker(1000 + u64::from(pid)));
                }
                // Recorded, but the process is gone.
                linux_state(&legacy.codex.1, 103, 1103, Some(&legacy.codex.1));
            }
            Platform::Windows => {
                for (dir, pid) in [(legacy.root().clone(), 101), (legacy.claude.1.clone(), 102)] {
                    windows_state(&dir, pid, 1000 + u64::from(pid), &dir);
                    legacy.host.win.borrow_mut().insert(
                        pid,
                        WindowsProcess::Present {
                            created: 1000 + u64::from(pid),
                            running: true,
                            restricted: false,
                        },
                    );
                }
                windows_state(&legacy.codex.1, 103, 1103, &legacy.codex.1);
            }
            _ => unreachable!(),
        }
        legacy
    }

    fn root(&self) -> &PathBuf {
        &self.fixture.root
    }

    fn run_with(
        &self,
        mode: &Mode,
        ports: &dyn Fn(&Discovery) -> Vec<PortCheck>,
    ) -> (anyhow::Result<()>, Vec<String>) {
        let lines = RefCell::new(Vec::new());
        let result = self.run_printing(mode, ports, &|line: &str| {
            lines.borrow_mut().push(line.to_string());
            Ok(())
        });
        (result, lines.into_inner())
    }

    /// A run whose output goes to `print`.
    fn run_printing(
        &self,
        mode: &Mode,
        ports: &dyn Fn(&Discovery) -> Vec<PortCheck>,
        print: &dyn Fn(&str) -> std::io::Result<()>,
    ) -> anyhow::Result<()> {
        let verify = |root: &Path, id: &str| {
            if self.unusable.borrow().as_deref() == Some(id) {
                EnvVerdict::Unusable("its product directory is not this user's".into())
            } else {
                directory_verdict(root, id)
            }
        };
        let program = self.program.borrow();
        let machine = Machine {
            host: &self.host,
            verify: &verify,
            service: &self.service,
            ports,
            program: program.as_deref(),
        };
        migrate(&machine, self.root(), mode, print)
    }

    fn run(&self) -> (anyhow::Result<()>, Vec<String>) {
        self.run_with(&Mode::Migrate, &check_listens)
    }

    /// The run killed at `point` (its `nth` occurrence): it must not get
    /// past it.
    fn run_killed_at(&self, point: &str, nth: u32) {
        pause::kill_at(point, nth);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.run()));
        let reached = !pause::kill_pending();
        pause::clear_kill();
        assert!(reached, "the run never reached {point}#{nth}: {outcome:?}");
        assert!(outcome.is_err(), "the run was not killed at {point}#{nth}");
    }

    fn registry(&self) -> Option<Registry> {
        match registry::read_registry(self.root()) {
            RegistryRead::Missing => None,
            RegistryRead::Ok(registry) => Some(registry),
            other => panic!("{other:?}"),
        }
    }

    fn enabled(&self) -> BTreeSet<String> {
        self.registry()
            .unwrap()
            .environments
            .into_iter()
            .filter(|(_, entry)| entry.enabled)
            .map(|(id, _)| id)
            .collect()
    }

    fn intent_path(&self) -> PathBuf {
        self.root().join(INTENT_FILENAME)
    }

    fn pid_files(&self) -> Vec<PathBuf> {
        [self.root(), &self.claude.1, &self.codex.1]
            .into_iter()
            .map(|dir| dir.join(BRAND.service.pid_filename))
            .filter(|path| path.exists())
            .collect()
    }

    fn was_running(&self) -> BTreeSet<String> {
        BTreeSet::from(["default".to_string(), self.claude.0.clone()])
    }
}

fn ok(result: &anyhow::Result<()>, lines: &[String]) {
    assert!(result.is_ok(), "{result:?}\n{}", lines.join("\n"));
}

// ------------------------------------------------------------ steps

#[test]
fn migrates_running_and_stopped_environments() {
    let legacy = Legacy::new(Platform::Linux);
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    // Step 3: both workers stopped, every record deleted.
    assert_eq!(
        *legacy.host.signals.borrow(),
        vec![(101, LinuxSignal::Term), (102, LinuxSignal::Term)]
    );
    assert!(legacy.pid_files().is_empty());
    // `stopped:` for each environment whose service this run stopped.
    let stopped = lines
        .iter()
        .filter_map(|line| line.strip_prefix("stopped: "))
        .collect::<Vec<_>>();
    assert_eq!(
        stopped,
        vec![
            legacy.root().display().to_string(),
            legacy.claude.1.display().to_string()
        ]
    );
    // Step 5: running -> enabled; stopped -> not enabled, migrated-unknown.
    let written = legacy.registry().unwrap();
    assert_eq!(written.revision, 0);
    assert_eq!(written.environments.len(), 3);
    assert_eq!(legacy.enabled(), legacy.was_running());
    let codex = &written.environments[&legacy.codex.0];
    assert!(!codex.enabled);
    assert_eq!(codex.origin.as_deref(), Some(ORIGIN_MIGRATED_UNKNOWN));
    assert_eq!(written.environments["default"].origin, None);
    assert!(!legacy.intent_path().exists());
    // The summary says what happened: a migration.
    assert!(lines.contains(&summary_line(&legacy, true, 3)), "{lines:?}");
    // Step 6.
    assert_eq!(legacy.service.starts.get(), 1);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("service: running"))
    );
}

#[test]
fn running_it_again_changes_nothing() {
    let legacy = Legacy::new(Platform::Linux);
    ok(&legacy.run().0, &[]);
    let path = registry::registry_path(legacy.root());
    let before = fs::read(&path).unwrap();
    // The supervisor holds the listen addresses now: its own holding
    // passes the port check.
    let supervisor_ports = |discovery: &Discovery| {
        check_listens(discovery)
            .into_iter()
            .map(|mut check| {
                check.outcome = PortOutcome::Held {
                    holders: vec![ports::Holder {
                        pid: SUPERVISOR,
                        name: "prog".into(),
                    }],
                    holders_error: None,
                };
                check
            })
            .collect()
    };
    let (result, lines) = legacy.run_with(&Mode::Migrate, &supervisor_ports);
    ok(&result, &lines);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!lines.iter().any(|line| line.starts_with("stopped: ")));
    assert!(!legacy.intent_path().exists());
    assert_eq!(legacy.host.signals.borrow().len(), 2);
    // Nothing older was left (as after a fresh installation's init): the
    // summary claims no migration.
    assert!(
        lines.contains(&summary_line(&legacy, false, 3)),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("migrated from")),
        "{lines:?}"
    );
}

#[test]
fn a_listen_held_by_another_process_refuses_before_the_switch() {
    let legacy = Legacy::new(Platform::Linux);
    // An old proxy without a record still listens on claude's address.
    let config: serde_json::Value = serde_json::from_slice(
        &fs::read(legacy.claude.1.join(crate::CONFIG_FILENAME.get())).unwrap(),
    )
    .unwrap();
    let address = config["listen"].as_str().unwrap().to_string();
    let held = TcpListener::bind(&address).unwrap();
    let (result, lines) = legacy.run();
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains(&address), "{error}");
    assert!(error.contains("migrate"), "{error}");
    // Still the old layout; the running set is kept for the rerun.
    assert!(legacy.registry().is_none());
    assert_eq!(
        read_intent(legacy.root()).unwrap().unwrap(),
        legacy.was_running()
    );
    assert_eq!(legacy.service.starts.get(), 0);
    drop(held);
    let (result, lines2) = legacy.run();
    ok(&result, &[lines, lines2].concat());
    assert_eq!(legacy.enabled(), legacy.was_running());
    assert!(!legacy.intent_path().exists());
}

#[test]
fn the_supervisor_holding_a_listen_passes_only_in_the_new_layout() {
    let legacy = Legacy::new(Platform::Linux);
    let held_by = |pid: u32| {
        move |discovery: &Discovery| {
            check_listens(discovery)
                .into_iter()
                .map(|mut check| {
                    check.outcome = PortOutcome::Held {
                        holders: vec![ports::Holder {
                            pid,
                            name: "prog".into(),
                        }],
                        holders_error: None,
                    };
                    check
                })
                .collect::<Vec<_>>()
        }
    };
    // Another process, no supervisor: refused.
    let (result, _) = legacy.run_with(&Mode::Migrate, &held_by(SUPERVISOR));
    assert!(result.is_err());
    assert!(legacy.registry().is_none());
    // The old layout has no supervisor of its own: a process that claims
    // to be one (whatever registry it names) is refused all the same.
    for instance in [None, Some("some-instance")] {
        legacy.service.runs(SUPERVISOR, instance);
        let (result, _) = legacy.run_with(&Mode::Migrate, &held_by(SUPERVISOR));
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("did not finish"), "{error}");
        assert!(legacy.registry().is_none());
        assert_eq!(legacy.service.starts.get(), 0);
    }
    // Migrated for real: the new layout, a real registry, and the
    // supervisor that serves it.
    legacy.service.pid.set(None);
    ok(&legacy.run().0, &[]);
    let instance = legacy.registry().unwrap().instance;
    assert_eq!(
        legacy.service.instance.borrow().as_deref(),
        Some(instance.as_str())
    );
    let (result, lines) = legacy.run_with(&Mode::Migrate, &held_by(SUPERVISOR));
    ok(&result, &lines);
    // Some other pid as well: refused.
    let (result, _) = legacy.run_with(&Mode::Migrate, &held_by(7));
    assert!(result.is_err());
}

#[test]
fn a_supervisor_of_another_registry_instance_does_not_pass_the_port_check() {
    let legacy = Legacy::new(Platform::Linux);
    ok(&legacy.run().0, &[]);
    let held = |discovery: &Discovery| {
        check_listens(discovery)
            .into_iter()
            .map(|mut check| {
                check.outcome = PortOutcome::Held {
                    holders: vec![ports::Holder {
                        pid: SUPERVISOR,
                        name: "prog".into(),
                    }],
                    holders_error: None,
                };
                check
            })
            .collect::<Vec<_>>()
    };
    // The same pid, serving a registry that was replaced (or none yet).
    for instance in [Some("a-replaced-registry"), None] {
        legacy.service.runs(SUPERVISOR, instance);
        let (result, _) = legacy.run_with(&Mode::Migrate, &held);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("did not finish"), "{error}");
    }
}

#[test]
fn only_isolated_environments_leave_the_default_unregistered() {
    let fixture = Fixture::new();
    let claude = fixture.named("claude", 'a', &free_address());
    let host = Fake::new(Platform::Linux, &fixture.home);
    linux_state(&claude.1, 102, 1102, Some(&claude.1));
    host.procs.borrow_mut().insert(102, FakeProc::worker(1102));
    let service = FakeService::default();
    let machine = Machine {
        host: &host,
        verify: &directory_verdict,
        service: &service,
        ports: &check_listens,
        program: None,
    };
    migrate(&machine, &fixture.root, &Mode::Migrate, &|_: &str| Ok(())).unwrap();
    let RegistryRead::Ok(written) = registry::read_registry(&fixture.root) else {
        panic!("no registry");
    };
    assert_eq!(
        written.environments.keys().cloned().collect::<Vec<_>>(),
        vec![claude.0.clone()]
    );
    assert!(written.environments[&claude.0].enabled);
}

#[test]
fn doubts_change_nothing() {
    // A worker whose process cannot be read.
    let legacy = Legacy::new(Platform::Linux);
    legacy.host.proc_fails.borrow_mut().insert(102);
    let (result, _) = legacy.run();
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("nothing was changed"), "{error}");
    assert_eq!(legacy.pid_files().len(), 3);
    assert!(legacy.host.signals.borrow().is_empty());
    assert!(!legacy.intent_path().exists());
    assert!(legacy.registry().is_none());

    // A damaged intent file: never read as "nothing ran".
    let legacy = Legacy::new(Platform::Linux);
    fs::write(legacy.intent_path(), "{").unwrap();
    assert!(legacy.run().0.is_err());
    assert!(legacy.host.signals.borrow().is_empty());
    assert_eq!(fs::read(legacy.intent_path()).unwrap(), b"{");
    assert!(legacy.registry().is_none());

    // A registry that cannot be read is no old layout.
    let legacy = Legacy::new(Platform::Linux);
    fs::write(registry::registry_path(legacy.root()), "not json").unwrap();
    let error = format!("{:#}", legacy.run().0.unwrap_err());
    assert!(error.contains("nothing was changed"), "{error}");
    assert!(legacy.host.signals.borrow().is_empty());
    assert!(!legacy.intent_path().exists());

    // A later schema is never rewritten.
    let legacy = Legacy::new(Platform::Linux);
    let future = br#"{"schema":99}"#;
    fs::write(registry::registry_path(legacy.root()), future).unwrap();
    assert!(legacy.run().0.is_err());
    assert_eq!(
        fs::read(registry::registry_path(legacy.root())).unwrap(),
        future
    );
    assert!(legacy.host.signals.borrow().is_empty());

    // A root that does not exist has nothing to migrate (and is not made).
    let fixture = Fixture::new();
    let missing = fixture.home.join("absent");
    let host = Fake::new(Platform::Linux, &fixture.home);
    let service = FakeService::default();
    let machine = Machine {
        host: &host,
        verify: &directory_verdict,
        service: &service,
        ports: &check_listens,
        program: None,
    };
    assert!(migrate(&machine, &missing, &Mode::Migrate, &|_: &str| Ok(())).is_err());
    assert!(!missing.exists());
}

#[test]
fn an_unconfirmed_environment_that_ran_is_not_dropped_silently() {
    let legacy = Legacy::new(Platform::Linux);
    // An earlier run recorded codex as running (and deleted its record);
    // codex is not confirmed now: refused, nothing registered.
    fs::remove_file(legacy.codex.1.join(BRAND.service.pid_filename)).unwrap();
    record_intent(legacy.root(), &BTreeSet::from([legacy.codex.0.clone()])).unwrap();
    *legacy.unusable.borrow_mut() = Some(legacy.codex.0.clone());
    let error = format!("{:#}", legacy.run().0.unwrap_err());
    assert!(error.contains(&legacy.codex.0), "{error}");
    assert!(legacy.registry().is_none());
    // An environment that no longer exists at all is reported and left
    // out.
    *legacy.unusable.borrow_mut() = None;
    let gone = format!("claude-{}", "c".repeat(24));
    record_intent(legacy.root(), &BTreeSet::from([gone.clone()])).unwrap();
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    assert!(lines.iter().any(|line| line.contains(&gone)), "{lines:?}");
    let enabled = legacy.enabled();
    assert!(!enabled.contains(&gone));
    assert!(enabled.contains(&legacy.codex.0));
}

#[test]
fn a_failed_start_is_finished_by_the_next_run() {
    let legacy = Legacy::new(Platform::Linux);
    legacy.service.start_fails.set(true);
    assert!(legacy.run().0.is_err());
    // Switched already: the next run only starts the service.
    assert_eq!(legacy.enabled(), legacy.was_running());
    legacy.service.start_fails.set(false);
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    assert_eq!(legacy.service.starts.get(), 1);
    assert_eq!(legacy.enabled(), legacy.was_running());
}

#[test]
fn in_the_new_layout_leftovers_are_cleaned_and_their_intent_applied() {
    let legacy = Legacy::new(Platform::Linux);
    ok(&legacy.run().0, &[]);
    let first = legacy.registry().unwrap();
    // An old worker of an enabled environment comes back: stopped and
    // deleted, the registry is unchanged.
    linux_state(&legacy.claude.1, 202, 1202, Some(&legacy.claude.1));
    legacy
        .host
        .procs
        .borrow_mut()
        .insert(202, FakeProc::worker(1202));
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    assert!(legacy.pid_files().is_empty());
    assert_eq!(legacy.registry().unwrap(), first);
    // One of the environment that was not enabled: it ran, so it is
    // enabled now; nothing else changes.
    linux_state(&legacy.codex.1, 203, 1203, Some(&legacy.codex.1));
    legacy
        .host
        .procs
        .borrow_mut()
        .insert(203, FakeProc::worker(1203));
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    let after = legacy.registry().unwrap();
    assert_eq!(after.revision, first.revision + 1);
    assert_eq!(after.instance, first.instance);
    assert!(after.environments[&legacy.codex.0].enabled);
    assert_eq!(
        after.environments[&legacy.codex.0].origin.as_deref(),
        Some(ORIGIN_MIGRATED_UNKNOWN)
    );
    assert!(!legacy.intent_path().exists());
}

fn summary_line(legacy: &Legacy, migrated: bool, registered: usize) -> String {
    if migrated {
        format!(
            "{} now uses the single {} service: migrated from the older per-environment services ({registered} environment(s) registered)",
            legacy.root().display(),
            BRAND.product_name
        )
    } else {
        format!(
            "{} already uses the single {} service; nothing to migrate ({registered} environment(s) registered)",
            legacy.root().display(),
            BRAND.product_name
        )
    }
}

#[test]
fn another_roots_service_is_no_migration() {
    let legacy = Legacy::new(Platform::Linux);
    ok(&legacy.run().0, &[]);
    // Another root's isolated environment runs its own (old) unit: found,
    // left alone, and nothing of this root moved.
    let other = (legacy.fixture.home)
        .join("other-root/environments")
        .join(format!("claude-{}", "d".repeat(24)));
    let name = format!(
        "{}{}.service",
        BRAND.service.systemd_unit_prefix,
        service_suffix_for(&legacy.fixture.home.join("other-root"), &other)
    );
    fs::create_dir_all(&legacy.host.unit_dir).unwrap();
    let file = legacy.host.unit_dir.join(&name);
    fs::write(&file, unit_text("/p", &other, &legacy.fixture.home)).unwrap();
    (legacy.host.units.borrow_mut()).insert(name, loaded(&other, true, 77));
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    assert!(file.exists());
    assert!(
        lines.contains(&summary_line(&legacy, false, 3)),
        "{lines:?}"
    );
}

#[test]
fn a_migration_resumed_after_stop_for_update_says_migrated() {
    let legacy = Legacy::new(Platform::Linux);
    ok(&legacy.run().0, &[]);
    // In the new layout, an old worker of `codex` runs again; the update's
    // first stage stops it and records it in the intent only.
    linux_state(&legacy.codex.1, 203, 1203, Some(&legacy.codex.1));
    (legacy.host.procs.borrow_mut()).insert(203, FakeProc::worker(1203));
    let installed = installed_program(&legacy.fixture);
    let (result, lines) = legacy.run_with(&Mode::StopForUpdate { installed }, &check_listens);
    ok(&result, &lines);
    assert!(legacy.pid_files().is_empty());
    assert!(legacy.intent_path().exists());
    // The plain run finds no old definition, but applies that intent.
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    assert!(legacy.registry().unwrap().environments[&legacy.codex.0].enabled);
    assert!(!legacy.intent_path().exists());
    assert!(lines.contains(&summary_line(&legacy, true, 3)), "{lines:?}");
}

#[test]
fn systemd_units_are_stopped_deleted_and_reloaded() {
    let fixture = Fixture::new();
    let default = fixture.default_env(&free_address());
    let (claude, claude_dir) = fixture.named("claude", 'a', &free_address());
    let host = Fake::new(Platform::Linux, &fixture.home);
    fs::create_dir_all(host.unit_dir.join("default.target.wants")).unwrap();
    for (dir, active, pid) in [(&default, true, 501), (&claude_dir, false, 0)] {
        let name = fixture.unit_name(dir);
        let file = host.unit_dir.join(&name);
        fs::write(
            &file,
            unit_text("/home/user/.local/bin/prog", dir, &fixture.home),
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            &file,
            host.unit_dir.join("default.target.wants").join(&name),
        )
        .unwrap();
        host.units
            .borrow_mut()
            .insert(name, loaded(dir, active, pid));
    }
    let service = FakeService::default();
    let machine = Machine {
        host: &host,
        verify: &directory_verdict,
        service: &service,
        ports: &check_listens,
        program: None,
    };
    let lines = RefCell::new(Vec::new());
    let result = migrate(&machine, &fixture.root, &Mode::Migrate, &|line: &str| {
        lines.borrow_mut().push(line.to_string());
        Ok(())
    });
    ok(&result, &lines.borrow());
    assert_eq!(host.disabled.borrow().len(), 2);
    assert_eq!(host.reloads.get(), 1);
    assert!(fs::read_dir(&host.unit_dir).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".service")
    }));
    let RegistryRead::Ok(written) = registry::read_registry(&fixture.root) else {
        panic!("no registry");
    };
    assert!(written.environments["default"].enabled);
    assert!(!written.environments[&claude].enabled);
    // Only the unit that was running is reported stopped.
    assert_eq!(
        lines
            .borrow()
            .iter()
            .filter(|line| line.starts_with("stopped: "))
            .count(),
        1
    );
}

// ------------------------------------------------------------ interrupted runs

/// Rev 6.1 §9 #4: killed before and after each side effect of step 3 and
/// around the switch point, a second run converges: old services gone,
/// the environments that ran enabled, the one that did not not enabled,
/// no intent file.
#[test]
fn a_run_killed_at_any_point_converges_on_the_next() {
    // Three old definitions (the stopped one included): each per-definition
    // point occurs three times.
    let mut points = vec![("discovered", 1), ("intent", 1)];
    for nth in 1..=3 {
        points.extend([
            ("before-stop", nth),
            ("before-remove", nth),
            ("after-remove", nth),
        ]);
    }
    points.extend([
        ("reloaded", 1),
        ("ports", 1),
        ("registry", 1),
        ("switched", 1),
    ]);
    for (point, nth) in points {
        let legacy = Legacy::new(Platform::Linux);
        legacy.run_killed_at(point, nth);
        let (result, lines) = legacy.run();
        assert!(
            result.is_ok(),
            "after {point}#{nth}: {result:?}\n{}",
            lines.join("\n")
        );
        assert_eq!(
            legacy.enabled(),
            legacy.was_running(),
            "after {point}#{nth}"
        );
        let written = legacy.registry().unwrap();
        assert_eq!(
            written.environments[&legacy.codex.0].origin.as_deref(),
            Some(ORIGIN_MIGRATED_UNKNOWN),
            "after {point}#{nth}"
        );
        assert!(legacy.pid_files().is_empty(), "after {point}#{nth}");
        assert!(!legacy.intent_path().exists(), "after {point}#{nth}");
        assert!(legacy.host.procs.borrow().is_empty(), "after {point}#{nth}");
        assert_eq!(legacy.service.starts.get(), 1, "after {point}#{nth}");
    }
}

/// Killed after a stop and before the switch, then an environment that
/// had been stopped by the killed run is not running at the second
/// discovery: the intent still enables it.
#[test]
fn the_running_set_survives_a_kill_between_the_stops() {
    let legacy = Legacy::new(Platform::Linux);
    legacy.run_killed_at("after-remove", 2);
    // default and claude are stopped now, nothing runs.
    assert!(legacy.host.procs.borrow().is_empty());
    assert_eq!(
        read_intent(legacy.root()).unwrap().unwrap(),
        legacy.was_running()
    );
    ok(&legacy.run().0, &[]);
    assert_eq!(legacy.enabled(), legacy.was_running());
}

// ------------------------------------------------------------ --stop-for-update

fn installed_program(fixture: &Fixture) -> PathBuf {
    let dir = fixture.home.join("bin");
    fs::create_dir_all(&dir).unwrap();
    let program = dir.join(format!("{}.exe", BRAND.binary_name));
    fs::write(&program, "program").unwrap();
    program
}

/// The name the setup script renames the program aside to.
fn aside_name() -> String {
    format!(
        ".{}.replace.0123456789abcdef0123456789abcdef.bak",
        BRAND.binary_name.to_lowercase()
    )
}

fn worker_row(pid: u32, program: &Path) -> ProcessRow {
    let path = program.display().to_string();
    ProcessRow {
        pid,
        executable: Some(path.clone()),
        resolved: Some(path.clone()),
        command_line: Some(format!("\"{path}\" __run-background-proxy --instance-v2")),
    }
}

#[test]
fn stop_for_update_stops_records_and_writes_no_registry() {
    let legacy = Legacy::new(Platform::Windows);
    let installed = installed_program(&legacy.fixture);
    legacy
        .host
        .rows
        .borrow_mut()
        .extend([worker_row(101, &installed), worker_row(102, &installed)]);
    fs::write(installed.with_file_name(aside_name()), "old").unwrap();
    legacy.service.pid.set(Some(SUPERVISOR));
    let mode = Mode::StopForUpdate {
        installed: installed.clone(),
    };
    let (result, lines) = legacy.run_with(&mode, &check_listens);
    ok(&result, &lines);
    assert_eq!(*legacy.host.win_stopped.borrow(), vec![101, 102]);
    let stopped = lines
        .iter()
        .filter_map(|line| line.strip_prefix("stopped: "))
        .collect::<Vec<_>>();
    assert_eq!(
        stopped,
        vec![
            legacy.root().display().to_string(),
            legacy.claude.1.display().to_string()
        ]
    );
    assert_eq!(legacy.service.stops.get(), 1);
    // The supervisor's stop is reported for the setup script to undo.
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("stopped-service: "))
            .collect::<Vec<_>>(),
        vec![&format!("stopped-service: {}", legacy.root().display())]
    );
    assert!(legacy.registry().is_none());
    assert_eq!(
        read_intent(legacy.root()).unwrap().unwrap(),
        legacy.was_running()
    );
    // Leftover renamed-aside programs that nothing runs are deleted.
    assert!(!installed.with_file_name(aside_name()).exists());
    // After the replacement, `aitp migrate` registers what ran.
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    assert_eq!(legacy.enabled(), legacy.was_running());
}

#[test]
fn stop_for_update_refuses_other_occupants_before_stopping_anything() {
    let legacy = Legacy::new(Platform::Windows);
    let installed = installed_program(&legacy.fixture);
    let path = installed.display().to_string();
    legacy.host.rows.borrow_mut().extend([
        worker_row(101, &installed),
        ProcessRow {
            pid: 77,
            executable: Some(path.clone()),
            resolved: Some(path.clone()),
            command_line: Some(format!("\"{path}\" claude")),
        },
    ]);
    let mode = Mode::StopForUpdate { installed };
    let (result, lines) = legacy.run_with(&mode, &check_listens);
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("pid 77"), "{error}");
    assert!(legacy.host.win_stopped.borrow().is_empty());
    assert!(!lines.iter().any(|line| line.starts_with("stopped: ")));
    assert!(!legacy.intent_path().exists());
}

#[test]
fn stop_for_update_fails_when_something_still_runs_the_program() {
    let legacy = Legacy::new(Platform::Windows);
    let installed = installed_program(&legacy.fixture);
    // A worker without a record (of no environment here): never stopped.
    legacy.host.rows.borrow_mut().extend([
        worker_row(101, &installed),
        worker_row(102, &installed),
        worker_row(555, &installed),
    ]);
    let mode = Mode::StopForUpdate { installed };
    let (result, lines) = legacy.run_with(&mode, &check_listens);
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("pid 555"), "{error}");
    // What it did stop is reported, for the one-liner to start again.
    assert!(lines.iter().any(|line| line.starts_with("stopped: ")));
}

#[test]
fn stop_for_update_reports_a_supervisor_it_cannot_stop() {
    let legacy = Legacy::new(Platform::Linux);
    legacy.service.pid.set(Some(SUPERVISOR));
    legacy.service.stop_fails.set(true);
    let installed = installed_program(&legacy.fixture);
    let (result, _) = legacy.run_with(&Mode::StopForUpdate { installed }, &check_listens);
    assert!(result.is_err());
    assert!(legacy.registry().is_none());
}

#[test]
fn check_replaced_lists_every_process_of_the_program() {
    let fixture = Fixture::new();
    let installed = installed_program(&fixture);
    let host = Fake::new(Platform::Windows, &fixture.home);
    let args = |path: &Path| vec!["--installed-exe".to_string(), path.display().to_string()];
    assert!(
        migrate::check_replaced(&args(&installed), &host)
            .unwrap()
            .is_empty()
    );
    let aside = installed.with_file_name(aside_name());
    host.rows
        .borrow_mut()
        .extend([worker_row(9, &aside), worker_row(10, &installed)]);
    let found = migrate::check_replaced(&args(&installed), &host).unwrap();
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].starts_with("pid 9:") && found[1].starts_with("pid 10:"));
    // Not checkable: an error (exit 2), never "nothing runs".
    assert!(migrate::check_replaced(&args(&fixture.home.join("absent")), &host).is_err());
    assert!(migrate::check_replaced(&[], &host).is_err());
}

// ------------------------------------------------------------ the real identity check

#[test]
fn identity_check_reads_env_identity() {
    let fixture = Fixture::new();
    let verify = identity_check(&fixture.home);
    assert_eq!(verify(&fixture.root, DEFAULT_ID), EnvVerdict::Missing);
    fixture.default_env("127.0.0.1:41001");
    assert_eq!(verify(&fixture.root, DEFAULT_ID), EnvVerdict::Confirmed);
    // A named environment needs its product-directory record.
    let product = fixture.home.join("projects/a");
    fs::create_dir_all(&product).unwrap();
    let product = crate::environment_scope::normalize(&product).unwrap();
    let id = crate::environment_scope::environment_name("claude", &product);
    let dir = fixture.root.join(ENVIRONMENTS_DIR).join(&id);
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(verify(&fixture.root, &id), EnvVerdict::Missing);
    fs::write(
        dir.join(crate::environment_scope::PRODUCT_DIR_FILENAME),
        product.display().to_string(),
    )
    .unwrap();
    assert_eq!(verify(&fixture.root, &id), EnvVerdict::Confirmed);
    let other = format!("claude-{}", "d".repeat(24));
    let other_dir = fixture.root.join(ENVIRONMENTS_DIR).join(&other);
    fs::create_dir_all(&other_dir).unwrap();
    fs::write(
        other_dir.join(crate::environment_scope::PRODUCT_DIR_FILENAME),
        product.display().to_string(),
    )
    .unwrap();
    assert_eq!(verify(&fixture.root, &other), EnvVerdict::Mismatch);
    assert!(matches!(
        verify(&fixture.root, "nonsense"),
        EnvVerdict::Unusable(_)
    ));
}

#[test]
fn the_service_root_of_an_environment_directory_is_its_root() {
    let fixture = Fixture::new();
    let product = fixture.home.join("projects/a");
    fs::create_dir_all(&product).unwrap();
    let product = crate::environment_scope::normalize(&product).unwrap();
    let id = crate::environment_scope::environment_name("claude", &product);
    let dir = fixture.root.join(ENVIRONMENTS_DIR).join(&id);
    fs::create_dir_all(&dir).unwrap();
    // Named like an environment, not confirmed: refused.
    assert!(migrate::service_root(&fixture.home, &dir).is_err());
    fs::write(
        dir.join(crate::environment_scope::PRODUCT_DIR_FILENAME),
        product.display().to_string(),
    )
    .unwrap();
    assert_eq!(
        migrate::service_root(&fixture.home, &dir).unwrap(),
        fixture.root
    );
    assert_eq!(
        migrate::service_root(&fixture.home, &fixture.root).unwrap(),
        fixture.root
    );
}

#[test]
fn arguments() {
    let parse =
        |args: &[&str]| migrate::parse(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>());
    assert!(parse(&[]).is_ok());
    assert!(parse(&["--stop-for-update", "--installed-exe", "C:\\p\\prog.exe"]).is_ok());
    assert!(parse(&["--installed-exe", "x", "--stop-for-update"]).is_ok());
    assert!(parse(&["--stop-for-update"]).is_err());
    assert!(parse(&["--installed-exe", "x"]).is_err());
    assert!(parse(&["--installed-exe"]).is_err());
    assert!(parse(&["--status"]).is_err());
    assert!(
        parse(&[
            "--stop-for-update",
            "--stop-for-update",
            "--installed-exe",
            "x"
        ])
        .is_err()
    );
}

#[test]
fn stop_for_update_without_a_root_only_checks_the_program() {
    let fixture = Fixture::new();
    let installed = installed_program(&fixture);
    let missing = fixture.home.join("absent");
    let host = Fake::new(Platform::Windows, &fixture.home);
    let service = FakeService::default();
    let machine = Machine {
        host: &host,
        verify: &directory_verdict,
        service: &service,
        ports: &check_listens,
        program: None,
    };
    let mode = Mode::StopForUpdate {
        installed: installed.clone(),
    };
    migrate(&machine, &missing, &mode, &|_: &str| Ok(())).unwrap();
    assert!(!missing.exists());
    // Something still runs the program: refused.
    host.rows.borrow_mut().push(worker_row(31, &installed));
    let error = format!(
        "{:#}",
        migrate(&machine, &missing, &mode, &|_: &str| Ok(())).unwrap_err()
    );
    assert!(error.contains("pid 31"), "{error}");
    // `aitp migrate` itself has nothing to migrate.
    assert!(migrate(&machine, &missing, &Mode::Migrate, &|_: &str| Ok(())).is_err());
}

// ------------------------------------------------------------ review round 1

/// The supervisor definition this program writes, serving `root`.
fn definition_text(root: &Path) -> String {
    let root = root.display().to_string();
    if cfg!(target_os = "macos") {
        crate::service_platform::render_launchd_plist("/usr/bin/prog", &root, "/", "/tmp/prog.log")
    } else {
        crate::service_platform::render_systemd_unit("/usr/bin/prog", &root, "/")
    }
    .unwrap()
}

#[test]
fn a_service_definition_of_another_root_changes_nothing() {
    let other = Fixture::new();
    for text in [
        // Another root's single service.
        definition_text(&other.root),
        // One whose root cannot be read.
        "[Service]\nExecStart=/usr/bin/prog __service\n".to_string(),
    ] {
        let legacy = Legacy::new(Platform::Linux);
        let path = legacy.fixture.home.join("definition");
        fs::write(&path, &text).unwrap();
        *legacy.service.definition.borrow_mut() = Some(path);
        let error = format!("{:#}", legacy.run().0.unwrap_err());
        assert!(error.contains("nothing was changed"), "{error}");
        assert!(legacy.host.signals.borrow().is_empty());
        assert_eq!(legacy.pid_files().len(), 3);
        assert!(!legacy.intent_path().exists());
        assert!(legacy.registry().is_none());
        assert_eq!(legacy.service.starts.get(), 0);
    }
    // This root's own definition, or none installed: passes.
    for own in [true, false] {
        let legacy = Legacy::new(Platform::Linux);
        let path = legacy.fixture.home.join("definition");
        if own {
            fs::write(&path, definition_text(legacy.root())).unwrap();
        }
        *legacy.service.definition.borrow_mut() = Some(path);
        let (result, lines) = legacy.run();
        ok(&result, &lines);
        assert_eq!(legacy.enabled(), legacy.was_running());
    }
}

#[test]
fn step_6_needs_every_result_and_a_running_supervisor() {
    use crate::service_migration::migrate::{Report, started, stopped};
    use crate::service_platform::{State, StopOutcome};
    let applied = || Report::Applied(Vec::new());
    assert_eq!(
        started(0, "", State::Running(9), applied()).unwrap(),
        vec!["service: running (pid 9)".to_string()]
    );
    assert!(started(0, "", State::Running(9), Report::Behind(9)).is_ok());
    // An environment not confirmed (1, 3 or 4), or the supervisor not
    // running, unknown, or serving another registry: exit 1.
    for code in [1, 3, 4] {
        assert!(started(code, "x", State::Running(9), applied()).is_err());
    }
    assert!(started(0, "", State::Stopped, applied()).is_err());
    assert!(started(0, "", State::Unknown("q".into()), applied()).is_err());
    assert!(
        started(
            0,
            "",
            State::Running(9),
            Report::Unconfirmed("other".into())
        )
        .is_err()
    );
    // The stop: unknown never counts as stopped.
    assert!(stopped(StopOutcome::Stopped).unwrap());
    assert!(!stopped(StopOutcome::NotRunning).unwrap());
    assert!(stopped(StopOutcome::Unknown("q".into())).is_err());
}

/// With the real identity check: an environment that ran is dropped as
/// gone only when its directory is gone; an incomplete one refuses and
/// keeps the intent.
#[test]
fn an_incomplete_environment_that_ran_keeps_the_intent() {
    let fixture = Fixture::new();
    fixture.default_env(&free_address());
    let product = fixture.home.join("projects/a");
    fs::create_dir_all(&product).unwrap();
    let product = crate::environment_scope::normalize(&product).unwrap();
    let id = crate::environment_scope::environment_name("claude", &product);
    let dir = fixture.root.join(ENVIRONMENTS_DIR).join(&id);
    Fixture::config(&dir, &free_address());
    let record = dir.join(crate::environment_scope::PRODUCT_DIR_FILENAME);
    fs::write(&record, product.display().to_string()).unwrap();
    let host = Fake::new(Platform::Linux, &fixture.home);
    for (state_dir, pid) in [(&fixture.root, 101), (&dir, 102)] {
        linux_state(state_dir, pid, 1000 + u64::from(pid), Some(state_dir));
        host.procs
            .borrow_mut()
            .insert(pid, FakeProc::worker(1000 + u64::from(pid)));
    }
    let service = FakeService::default();
    let verify = identity_check(&fixture.home);
    let machine = Machine {
        host: &host,
        verify: &verify,
        service: &service,
        ports: &check_listens,
        program: None,
    };
    let run = || migrate(&machine, &fixture.root, &Mode::Migrate, &|_: &str| Ok(()));
    // Killed once both are stopped and their definitions deleted.
    pause::kill_at("after-remove", 2);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
    assert!(!pause::kill_pending());
    pause::clear_kill();
    assert!(outcome.is_err());
    let both = BTreeSet::from([DEFAULT_ID.to_string(), id.clone()]);
    assert_eq!(read_intent(&fixture.root).unwrap().unwrap(), both);
    // Its product-directory record is gone, the directory is not.
    fs::remove_file(&record).unwrap();
    let error = format!("{:#}", run().unwrap_err());
    assert!(error.contains(&id), "{error}");
    assert!(matches!(
        registry::read_registry(&fixture.root),
        RegistryRead::Missing
    ));
    assert_eq!(read_intent(&fixture.root).unwrap().unwrap(), both);
    // The directory is gone for good: reported and left out.
    fs::remove_dir_all(&dir).unwrap();
    run().unwrap();
    let RegistryRead::Ok(written) = registry::read_registry(&fixture.root) else {
        panic!("no registry");
    };
    assert_eq!(
        written.environments.keys().cloned().collect::<Vec<_>>(),
        vec![DEFAULT_ID.to_string()]
    );
    assert!(!fixture.root.join(INTENT_FILENAME).exists());
}

#[test]
fn stop_for_update_refuses_a_recorded_worker_of_another_program() {
    let bin = BRAND.binary_name.to_lowercase();
    let cases = [
        // Another installation's program.
        PathBuf::from("elsewhere").join(format!("{}.exe", BRAND.binary_name)),
        // Next to it, but not a name the setup script gives.
        PathBuf::from("bin").join(format!(".{bin}.replace.0123.bak")),
    ];
    for image in cases {
        let legacy = Legacy::new(Platform::Windows);
        let installed = installed_program(&legacy.fixture);
        let image = legacy.fixture.home.join(image);
        legacy
            .host
            .rows
            .borrow_mut()
            .extend([worker_row(101, &installed), worker_row(102, &image)]);
        let mode = Mode::StopForUpdate { installed };
        let (result, lines) = legacy.run_with(&mode, &check_listens);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("pid 102"), "{error}");
        assert!(error.contains("nothing was stopped"), "{error}");
        assert!(legacy.host.win_stopped.borrow().is_empty());
        assert!(!lines.iter().any(|line| line.starts_with("stopped: ")));
        assert!(!legacy.intent_path().exists());
        assert_eq!(legacy.pid_files().len(), 3);
    }
}

#[test]
fn stop_for_update_stops_a_worker_of_the_renamed_aside_program() {
    let legacy = Legacy::new(Platform::Windows);
    let installed = installed_program(&legacy.fixture);
    let aside = installed.with_file_name(aside_name());
    fs::write(&aside, "old").unwrap();
    legacy
        .host
        .rows
        .borrow_mut()
        .extend([worker_row(101, &installed), worker_row(102, &aside)]);
    let (result, lines) = legacy.run_with(&Mode::StopForUpdate { installed }, &check_listens);
    ok(&result, &lines);
    assert_eq!(*legacy.host.win_stopped.borrow(), vec![101, 102]);
    assert!(!aside.exists());
}

#[test]
fn the_receipt_report_confirms_the_supervisor_of_this_registry() {
    use crate::service_migration::migrate::{Report, judge_receipt};
    use crate::service_registry::{RegistryState, RunInfo, ServiceReceipt};
    let registry = Registry::new();
    let receipt = |pid: u32, instance: Option<&str>, observed: Option<u64>| ServiceReceipt {
        schema: 1,
        run: Some(RunInfo {
            id: "run".into(),
            pid,
            started: "1".into(),
            program: "prog".into(),
            version: "0".into(),
            inputs: Vec::new(),
        }),
        registry: RegistryState {
            instance: instance.map(str::to_string),
            observed_revision: observed,
            status: "ok".into(),
            reason: None,
        },
        environments: Default::default(),
    };
    let current = || RegistryRead::Ok(registry.clone());
    let mine = Some(registry.instance.as_str());
    // Applied: the pid of the receipt as it is now.
    let Report::Applied(lines) = judge_receipt(current(), Some(receipt(777, mine, Some(0)))) else {
        panic!("not applied");
    };
    assert!(lines[0].contains("pid 777"), "{lines:?}");
    // Behind.
    let mut ahead = registry.clone();
    ahead.revision = 3;
    assert_eq!(
        judge_receipt(RegistryRead::Ok(ahead), Some(receipt(777, mine, Some(2)))),
        Report::Behind(777)
    );
    // Gone, stopped, another registry, no registry: never success.
    assert!(matches!(
        judge_receipt(current(), None),
        Report::Unconfirmed(_)
    ));
    let mut stopped = receipt(777, mine, Some(0));
    stopped.run = None;
    assert!(matches!(
        judge_receipt(current(), Some(stopped)),
        Report::Unconfirmed(_)
    ));
    assert!(matches!(
        judge_receipt(current(), Some(receipt(777, Some("other"), Some(0)))),
        Report::Unconfirmed(_)
    ));
    assert!(matches!(
        judge_receipt(current(), Some(receipt(777, None, Some(0)))),
        Report::Unconfirmed(_)
    ));
    assert!(matches!(
        judge_receipt(RegistryRead::Missing, Some(receipt(777, mine, Some(0)))),
        Report::Unconfirmed(_)
    ));
}

#[test]
fn a_plain_migrate_deletes_only_unused_legal_aside_copies() {
    let bin = BRAND.binary_name.to_lowercase();
    let legacy = Legacy::new(Platform::Windows);
    let installed = installed_program(&legacy.fixture);
    *legacy.program.borrow_mut() = Some(installed.clone());
    let legal = installed.with_file_name(aside_name());
    let busy = installed.with_file_name(format!(".{bin}.replace.{}.bak", "f".repeat(32)));
    let kept = [
        format!(".{bin}.replace.0123.bak"),
        format!(".{bin}.replace.ab.bak"),
        format!(".{bin}.replace.{}.bak", "A".repeat(32)),
        format!(".{bin}.replace.{}.bak.txt", "a".repeat(32)),
    ]
    .map(|name| installed.with_file_name(name));
    for path in kept.iter().chain([&legal, &busy]) {
        fs::write(path, "old").unwrap();
    }
    let folder = installed.with_file_name(format!(".{bin}.replace.{}.bak", "e".repeat(32)));
    fs::create_dir(&folder).unwrap();
    // `ui` of the old program still runs from `busy`.
    let path = busy.display().to_string();
    legacy.host.rows.borrow_mut().push(ProcessRow {
        pid: 900,
        executable: Some(path.clone()),
        resolved: Some(path.clone()),
        command_line: Some(format!("\"{path}\" ui")),
    });
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    assert!(!legal.exists());
    assert!(busy.exists());
    assert!(folder.is_dir());
    for path in &kept {
        assert!(path.exists(), "{}", path.display());
    }
}

#[test]
fn aside_copies_stay_while_the_installed_program_is_missing() {
    let legacy = Legacy::new(Platform::Windows);
    let installed = installed_program(&legacy.fixture);
    let legal = installed.with_file_name(aside_name());
    fs::write(&legal, "old").unwrap();
    fs::remove_file(&installed).unwrap();
    *legacy.program.borrow_mut() = Some(installed.clone());
    let (result, lines) = legacy.run();
    ok(&result, &lines);
    assert!(legal.exists());
    // Nor does `--stop-for-update` delete them.
    let legacy = Legacy::new(Platform::Windows);
    let installed = installed_program(&legacy.fixture);
    let legal = installed.with_file_name(aside_name());
    fs::write(&legal, "old").unwrap();
    legacy
        .host
        .rows
        .borrow_mut()
        .extend([worker_row(101, &installed), worker_row(102, &installed)]);
    fs::remove_file(&installed).unwrap();
    let (result, lines) = legacy.run_with(&Mode::StopForUpdate { installed }, &check_listens);
    ok(&result, &lines);
    assert!(legal.exists());
}

#[test]
fn check_replaced_cannot_tell_about_an_unidentified_process() {
    let fixture = Fixture::new();
    let installed = installed_program(&fixture);
    let host = Fake::new(Platform::Windows, &fixture.home);
    host.rows.borrow_mut().push(ProcessRow {
        pid: 12,
        executable: None,
        resolved: None,
        command_line: None,
    });
    let args = vec![
        "--installed-exe".to_string(),
        installed.display().to_string(),
    ];
    let error = format!("{:#}", migrate::check_replaced(&args, &host).unwrap_err());
    assert!(error.contains("pid 12"), "{error}");
    assert!(error.contains("cannot be identified"), "{error}");
}

#[test]
fn stopped_is_reported_before_the_definition_is_deleted() {
    let legacy = Legacy::new(Platform::Linux);
    let seen = RefCell::new(Vec::new());
    let result = legacy.run_printing(&Mode::Migrate, &check_listens, &|line: &str| {
        if let Some(dir) = line.strip_prefix("stopped: ") {
            let record = Path::new(dir).join(BRAND.service.pid_filename);
            seen.borrow_mut().push((dir.to_string(), record.exists()));
        }
        Ok(())
    });
    ok(&result, &[]);
    let seen = seen.into_inner();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen.iter().all(|(_, record)| *record), "{seen:?}");
}

#[test]
fn stop_for_update_stops_nothing_more_when_stopped_cannot_be_reported() {
    let legacy = Legacy::new(Platform::Windows);
    let installed = installed_program(&legacy.fixture);
    legacy
        .host
        .rows
        .borrow_mut()
        .extend([worker_row(101, &installed), worker_row(102, &installed)]);
    let result = legacy.run_printing(
        &Mode::StopForUpdate { installed },
        &check_listens,
        &|line: &str| {
            if line.starts_with("stopped: ") {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            } else {
                Ok(())
            }
        },
    );
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("cannot report"), "{error}");
    assert_eq!(legacy.host.win_stopped.borrow().len(), 1);
    // The stopped environment's record is still there for the next run.
    assert_eq!(legacy.pid_files().len(), 3);
    assert_eq!(legacy.service.stops.get(), 0);
}

#[test]
fn a_failed_migrate_says_to_run_it_again() {
    let again = format!("`{} migrate` again", BRAND.binary_name);
    let wrapped = migrate::rerun_hint(anyhow::anyhow!("the root is not a directory"), true);
    let text = format!("{wrapped:#}");
    assert!(
        text.starts_with(&format!("Fix this, then run {again}")),
        "{text}"
    );
    assert!(text.contains("the root is not a directory"), "{text}");
    // Said already: not twice.
    let said = migrate::rerun_hint(anyhow::anyhow!("x; run {again}"), true);
    assert_eq!(format!("{said:#}").matches(&again).count(), 1);
    // `--stop-for-update`: the setup script's to handle.
    let update = migrate::rerun_hint(anyhow::anyhow!("busy"), false);
    assert_eq!(format!("{update:#}"), "busy");
}

/// A release build ignores the pause variable; only a build with the
/// `migrate-test-hooks` feature pauses. Checked in a child test process
/// (the variable is never set in this one).
#[test]
fn the_pause_variable_works_only_with_the_test_hooks() {
    const CHILD: &str = "MIGRATE_PAUSE_CHILD";
    const POINT: &str = "pause-probe";
    if std::env::var_os(CHILD).is_some() {
        pause::point(POINT);
        return;
    }
    let name = concat!(
        module_path!(),
        "::the_pause_variable_works_only_with_the_test_hooks"
    );
    let name = name.split_once("::").unwrap().1;
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--test-threads=1"])
        .env(CHILD, "1")
        .env(pause::variable(), POINT)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(if cfg!(feature = "migrate-test-hooks") {
            5
        } else {
            120
        });
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if std::time::Instant::now() >= deadline {
            child.kill().ok();
            child.wait().ok();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    if cfg!(feature = "migrate-test-hooks") {
        assert!(status.is_none(), "did not pause: {status:?}");
    } else {
        assert!(status.is_some_and(|status| status.success()), "{status:?}");
    }
}

/// The image check happens after discovery; by the time an environment's
/// stop runs, its record may name another process. That one is refused,
/// never stopped.
#[test]
fn stop_for_update_refuses_a_record_that_changed_after_the_check() {
    let legacy = Legacy::new(Platform::Windows);
    let installed = installed_program(&legacy.fixture);
    legacy
        .host
        .rows
        .borrow_mut()
        .extend([worker_row(101, &installed), worker_row(102, &installed)]);
    let claude = legacy.claude.1.clone();
    let swapped = Cell::new(false);
    let result = legacy.run_printing(
        &Mode::StopForUpdate {
            installed: installed.clone(),
        },
        &check_listens,
        &|line: &str| {
            // After the first stop, before claude's: its worker is
            // replaced by a new process (same program, new pid).
            if line.starts_with("stopped: ") && !swapped.replace(true) {
                windows_state(&claude, 302, 1302, &claude);
                legacy.host.win.borrow_mut().insert(
                    302,
                    WindowsProcess::Present {
                        created: 1302,
                        running: true,
                        restricted: false,
                    },
                );
                legacy
                    .host
                    .rows
                    .borrow_mut()
                    .push(worker_row(302, &installed));
            }
            Ok(())
        },
    );
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("pid 302"), "{error}");
    assert_eq!(*legacy.host.win_stopped.borrow(), vec![101]);
    assert!(legacy.host.win.borrow().contains_key(&302));
    assert_eq!(legacy.service.stops.get(), 0);
}

#[test]
fn stop_for_update_fails_when_the_service_stop_cannot_be_reported() {
    let legacy = Legacy::new(Platform::Linux);
    legacy.service.pid.set(Some(SUPERVISOR));
    let installed = installed_program(&legacy.fixture);
    let result = legacy.run_printing(
        &Mode::StopForUpdate { installed },
        &check_listens,
        &|line: &str| {
            if line.starts_with("stopped-service: ") {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            } else {
                Ok(())
            }
        },
    );
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("cannot be reported"), "{error}");
    assert_eq!(legacy.service.stops.get(), 1);
    // Nothing runs, so no stop is reported for a root without one.
    let legacy = Legacy::new(Platform::Linux);
    let installed = installed_program(&legacy.fixture);
    let (result, lines) = legacy.run_with(&Mode::StopForUpdate { installed }, &check_listens);
    ok(&result, &lines);
    assert!(
        !lines
            .iter()
            .any(|line| line.starts_with("stopped-service: "))
    );
}
