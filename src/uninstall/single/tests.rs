use super::super::{Args, Discovery, InstallLocks, Item, execute, plan_data, read_instance};
use super::confirm::{Entry, ProcessId, RawPath, compare, entries};
use super::*;

/// A discovery of only `root` (no products, no installation).
fn discovery(root: &Path) -> Discovery {
    Discovery {
        home: root.parent().unwrap().to_path_buf(),
        root: root.to_path_buf(),
        home_is_link: false,
        linked_environments: Vec::new(),
        instances: vec![read_instance(root.to_path_buf(), false, None, None)],
        products: Vec::new(),
        install_dirs: Vec::new(),
        default_install_dir: None,
        kept: Vec::new(),
        #[cfg(windows)]
        worker_executables: Vec::new(),
    }
}

/// A temporary home with the program root `.ktest` holding `files`.
fn root_with(files: &[&str]) -> (tempfile::TempDir, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".ktest");
    fs::create_dir(&root).unwrap();
    for name in files {
        fs::write(root.join(name), b"x").unwrap();
    }
    (home, root)
}

fn texts(items: &[Item]) -> Vec<String> {
    items.iter().map(|item| item.text.clone()).collect()
}

fn temporary(base: &str) -> String {
    format!(
        ".{base}.{}-123-0123456789abcdef0123456789abcdef",
        BRAND.config.temp_file_infix
    )
}

/// Every file a single-service root may hold, besides the generic ones.
fn service_root_files() -> Vec<String> {
    vec![
        "services.json".into(),
        "services.state.json".into(),
        "service.pid".into(),
        "service.log".into(),
        "supervisor.lock".into(),
        "services.lock".into(),
        "service-control.lock".into(),
        "migrate-intent.json".into(),
        temporary("services.json"),
        temporary("services.state.json"),
    ]
}

fn generic_root_files() -> Vec<String> {
    vec![
        "initialization.lock".into(),
        BRAND.service.lock_filename.into(),
        BRAND.service.pid_filename.into(),
        BRAND.service.log_filename.into(),
    ]
}

fn supervisor_of(root: &Path) -> Supervisor {
    Supervisor {
        root: root.to_path_buf(),
        root_exists: true,
        process: None,
        #[cfg(target_os = "linux")]
        unit: None,
        #[cfg(target_os = "macos")]
        agent: None,
    }
}

/// `Features::none()` (one service per environment): a root holding every
/// single-service file is planned exactly as before — the generic files
/// (the initialization lock among them) and the root if empty; no new
/// file, action or wording.
#[test]
fn the_per_environment_data_plan_is_unchanged() {
    let mut all = generic_root_files();
    all.extend(service_root_files());
    let (_home, root) = root_with(&all.iter().map(String::as_str).collect::<Vec<_>>());
    let mut plan = Plan::default();
    plan_data(&discovery(&root), &mut plan, false).unwrap();
    let mut expected = generic_root_files()
        .iter()
        .map(|name| format!("remove {}", root.join(name).display()))
        .collect::<Vec<_>>();
    expected.sort();
    expected.push(format!("remove {} if it is empty", root.display()));
    assert_eq!(texts(&plan.items), expected);
    assert!(plan.items.iter().all(|item| matches!(
        item.action,
        Action::RemoveFile(_) | Action::RemoveEmptyDir(_)
    )));
}

/// The single service: the lock files it holds are not removed by the
/// generic step but last, after their release (L7, L5, L4, L2), and
/// planned even when absent; the registry, the service's own files and
/// temporary files come after the environments; the root must go. A
/// look-alike of a temporary file is left (the root then fails).
#[test]
fn the_single_service_plan_names_every_file_it_may_create() {
    let lookalike = format!(".config.json.{}-notes", BRAND.config.temp_file_infix);
    let (_home, root) = root_with(&["initialization.lock", "services.json", &lookalike]);
    let mut plan = Plan::default();
    plan_data(&discovery(&root), &mut plan, true).unwrap();
    let name = |path: &Path| path.file_name().unwrap().to_string_lossy().into_owned();
    let actions = plan
        .items
        .iter()
        .map(|item| match &item.action {
            Action::RemoveFile(path) => format!("file {}", name(path)),
            Action::RemoveTree(path) => format!("tree {}", name(path)),
            Action::RemoveRegistry(path) => format!("registry {}", path == &root),
            Action::RemoveTemporaries(path) => format!("temporaries {}", path == &root),
            Action::RemoveRootLock(path) => format!("lock {}", name(path)),
            Action::RemoveRoot(path) => format!("root {}", path == &root),
            _ => "other".into(),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        actions,
        [
            "tree log-followers",
            "registry true",
            "file services.state.json",
            "file service.log",
            "file migrate-intent.json",
            "file ktest.lock",
            "temporaries true",
            "lock agy-mode.lock",
            "lock agy-command.lock",
            "lock grok-command.lock",
            "lock supervisor.lock",
            "lock services.lock",
            "lock service-control.lock",
            "lock initialization.lock",
            "root true",
        ]
    );
}

fn execute_plan(plan: &mut Plan, locks: &mut RootLocks) {
    let mut install: InstallLocks = Vec::new();
    execute(plan, &Args::default(), &mut install, locks);
}

/// Execution under L2 and L4: a damaged registry is removed without being
/// read, the locks are released before their files go, and the root is
/// gone at the end.
#[test]
fn locks_are_released_before_their_files_go_and_the_root_is_removed() {
    let mut files = service_root_files();
    files.retain(|name| name != "service.pid");
    files.push("initialization.lock".into());
    let (_home, root) = root_with(&files.iter().map(String::as_str).collect::<Vec<_>>());
    fs::write(root.join("services.json"), b"{\"schema\": 99, broken").unwrap();
    let mut locks = lock_root(&root).unwrap();
    // L2 is held: another initialization cannot take it.
    assert!(crate::try_lock_initialization_in(&root).unwrap().is_none());
    let mut plan = Plan::default();
    plan.act(
        Area::Services,
        "supervisor",
        Action::StopSupervisor(supervisor_of(&root)),
    );
    plan_data(&discovery(&root), &mut plan, true).unwrap();
    execute_plan(&mut plan, &mut locks);
    let failed = plan
        .items
        .iter()
        .filter(|item| !item.outcome.succeeded())
        .map(|item| format!("{}: {:?}", item.text, item.outcome))
        .collect::<Vec<_>>();
    assert!(failed.is_empty(), "{failed:#?}");
    assert!(!root.exists());
    assert!(locks.held.is_empty());
}

/// Once the supervisor step fails nothing else changes.
#[test]
fn a_failed_supervisor_stop_changes_nothing_else() {
    let (_home, root) = root_with(&["config.json", "notes"]);
    let held = registry::try_lock_supervisor(&root).unwrap().unwrap();
    let mut locks = lock_root(&root).unwrap();
    let mut plan = Plan::default();
    plan.act(
        Area::Services,
        "supervisor",
        Action::StopSupervisor(supervisor_of(&root)),
    );
    plan.remove_file(Area::Claude, root.join("notes"));
    plan_data(&discovery(&root), &mut plan, true).unwrap();
    execute_plan(&mut plan, &mut locks);
    assert!(matches!(plan.items[0].outcome, Outcome::Failed(_)));
    // Every step (not the plan's notes) is skipped.
    assert!(
        plan.items[1..]
            .iter()
            .filter(|item| !matches!(item.action, Action::None))
            .all(|item| item.outcome == Outcome::Skipped),
        "{:#?}",
        plan.items
            .iter()
            .map(|item| (&item.text, &item.outcome))
            .collect::<Vec<_>>()
    );
    assert!(root.join("notes").exists());
    drop(held);
}

/// The registry is removed only under the service-control lock.
#[test]
fn the_registry_needs_the_service_control_lock() {
    let (_home, root) = root_with(&["services.json"]);
    let error = remove_registry(&root, &RootLocks::default()).unwrap_err();
    assert!(
        error.to_string().contains("service-control.lock"),
        "{error}"
    );
    assert!(root.join("services.json").exists());
    let locks = lock_root(&root).unwrap();
    assert_eq!(remove_registry(&root, &locks).unwrap(), Outcome::Done);
    assert_eq!(remove_registry(&root, &locks).unwrap(), Outcome::Absent);
}

/// A root that is still not empty at the end fails the uninstall and
/// names what is left.
#[test]
fn a_root_left_non_empty_fails_and_names_what_is_left() {
    let (_home, root) = root_with(&["notes.txt"]);
    match remove_root(&root).unwrap() {
        Outcome::Failed(reason) => assert!(reason.contains("notes.txt"), "{reason}"),
        other => panic!("{other:?}"),
    }
    fs::remove_file(root.join("notes.txt")).unwrap();
    assert_eq!(remove_root(&root).unwrap(), Outcome::Done);
    assert_eq!(remove_root(&root).unwrap(), Outcome::Absent);
}

/// The supervisor's lifetime lock is the proof that none runs: while
/// another holder has it, the step fails and nothing is removed.
#[test]
fn a_supervisor_still_holding_its_lock_fails_the_stop() {
    let (_home, root) = root_with(&["service.pid"]);
    let held = registry::try_lock_supervisor(&root).unwrap().unwrap();
    let supervisor = supervisor_of(&root);
    let mut locks = RootLocks::default();
    let error = stop_supervisor(&supervisor, &mut locks).unwrap_err();
    assert!(error.to_string().contains("still running"), "{error}");
    // The state file stays until the exit is confirmed.
    assert!(root.join("service.pid").exists());
    drop(held);
    // A child another test forks meanwhile may hold a copy of the
    // descriptor until it execs: wait until the lock is free.
    let deadline = Instant::now() + Duration::from_secs(5);
    while registry::try_lock_supervisor(&root).unwrap().is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        stop_supervisor(&supervisor, &mut locks).unwrap(),
        Outcome::Done
    );
    assert!(locks.holds(registry::SUPERVISOR_LOCK));
    assert!(!root.join("service.pid").exists());
}

/// `program` running `sh -c 'while :; do sleep 1; done' __service`,
/// recorded in `<root>/service.pid`.
#[cfg(target_os = "linux")]
fn recorded_shell(root: &Path, program: &Path) -> std::process::Child {
    let child = std::process::Command::new(program)
        .args(["-c", "while :; do sleep 1; done", registry::SERVICE_COMMAND])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while fs::read_link(format!("/proc/{}/exe", child.id())).map_or(true, |exe| exe != program) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let record = registry::ServicePid {
        schema: registry::SCHEMA,
        pid: child.id(),
        started: registry::process_start(child.id()).unwrap(),
        root: root.to_string_lossy().into_owned(),
    };
    crate::private_file::write(
        &registry::service_pid_path(root),
        &serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    child
}

/// A detached supervisor named by `service.pid` (same start time, this
/// program's image, the service command) is stopped.
#[cfg(target_os = "linux")]
#[test]
fn a_detached_supervisor_is_stopped_by_its_recorded_identity() {
    let (home, root) = root_with(&[]);
    let program = home.path().join(BRAND.binary_name);
    fs::copy("/bin/sh", &program).unwrap();
    let mut child = recorded_shell(&root, &program);
    assert!(supervisor::same_process(
        child.id(),
        &registry::process_start(child.id()).unwrap()
    ));
    let mut locks = RootLocks::default();
    assert_eq!(
        stop_supervisor(&confirmed_supervisor(&root), &mut locks).unwrap(),
        Outcome::Done
    );
    assert!(!child.wait().unwrap().success());
    assert!(!registry::service_pid_path(&root).exists());
}

/// Another program with the same arguments and the recorded pid and start
/// time is not this program: it is never signalled, and the stop fails.
#[cfg(target_os = "linux")]
#[test]
fn another_program_with_the_service_argument_is_not_stopped() {
    let (_home, root) = root_with(&[]);
    let mut child = recorded_shell(&root, &fs::canonicalize("/bin/sh").unwrap());
    let mut locks = RootLocks::default();
    let error = stop_supervisor(&confirmed_supervisor(&root), &mut locks).unwrap_err();
    assert!(
        format!("{error:#}").contains("not stopping it"),
        "{error:#}"
    );
    assert!(child.try_wait().unwrap().is_none(), "it was stopped");
    assert!(registry::service_pid_path(&root).exists());
    child.kill().unwrap();
    child.wait().unwrap();
}

/// The supervisor as planned: the identity `service.pid` names now.
#[cfg(target_os = "linux")]
fn confirmed_supervisor(root: &Path) -> Supervisor {
    let record = registry::read_service_pid(root).unwrap();
    Supervisor {
        process: Some(ProcessId {
            pid: record.pid,
            started: record.started,
        }),
        ..supervisor_of(root)
    }
}

/// B7: the stop uses the identity confirmed in the plan. A `service.pid`
/// that names another process at stop time is an error; neither process
/// is signalled.
#[cfg(target_os = "linux")]
#[test]
fn a_service_pid_that_changed_since_the_plan_fails_the_stop() {
    let (home, root) = root_with(&[]);
    let program = home.path().join(BRAND.binary_name);
    fs::copy("/bin/sh", &program).unwrap();
    let mut first = recorded_shell(&root, &program);
    let confirmed = confirmed_supervisor(&root);
    // Another supervisor recorded itself meanwhile.
    let mut second = recorded_shell(&root, &program);
    let mut locks = RootLocks::default();
    let error = stop_supervisor(&confirmed, &mut locks).unwrap_err();
    assert!(
        format!("{error:#}").contains("not the background service confirmed in the plan"),
        "{error:#}"
    );
    for child in [&mut first, &mut second] {
        assert!(child.try_wait().unwrap().is_none(), "it was stopped");
        child.kill().unwrap();
        child.wait().unwrap();
    }
    assert!(registry::service_pid_path(&root).exists());
}

/// B2: a supervisor wants link left without its unit file is reported and
/// left in place, never planned for deletion.
#[cfg(target_os = "linux")]
#[test]
fn a_dangling_supervisor_wants_link_is_left_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let name = registry::systemd_unit();
    let wants = dir.path().join("default.target.wants");
    fs::create_dir(&wants).unwrap();
    std::os::unix::fs::symlink(dir.path().join(&name), wants.join(&name)).unwrap();
    let (unit_exists, files, note) = supervisor::systemd::on_disk(dir.path(), &name);
    assert!(!unit_exists);
    assert_eq!(files, [wants.join(&name)]);
    assert!(
        note.as_deref()
            .is_some_and(|note| note.contains("left in place")),
        "{note:?}"
    );
    fs::write(dir.path().join(&name), b"[Service]\n").unwrap();
    let (unit_exists, files, note) = supervisor::systemd::on_disk(dir.path(), &name);
    assert!(unit_exists);
    assert_eq!(files, [wants.join(&name), dir.path().join(&name)]);
    assert_eq!(note, None);
}

/// B8: a failed intent removal before the stops, or a failed reload, ends
/// the run: nothing after it changes.
#[test]
fn a_failed_intent_removal_or_reload_changes_nothing_else() {
    let (_home, root) = root_with(&["notes"]);
    // A directory under the intent's name: removing it as a file fails.
    fs::create_dir(root.join(INTENT_FILENAME)).unwrap();
    fs::write(root.join(INTENT_FILENAME).join("x"), b"x").unwrap();
    let mut firsts = vec![Action::RemoveIntent(root.join(INTENT_FILENAME))];
    // Linux (the only platform that reloads): the service manager is off
    // in tests, so the reload fails.
    if cfg!(target_os = "linux") {
        firsts.push(Action::ReloadOldUnits);
    }
    for first in firsts {
        let mut plan = Plan::default();
        plan.act(Area::Services, "first", first);
        plan.remove_file(Area::Claude, root.join("notes"));
        let mut locks = RootLocks::default();
        execute_plan(&mut plan, &mut locks);
        assert!(
            matches!(plan.items[0].outcome, Outcome::Failed(_)),
            "{:?}",
            plan.items[0].outcome
        );
        assert_eq!(plan.items[1].outcome, Outcome::Skipped);
        assert!(root.join("notes").exists());
    }
}

/// B3/B4: an environment's listen addresses are never skipped. A Desktop
/// receipt that cannot be parsed stops the uninstall before the plan,
/// naming the file to fix or delete; a readable one adds its address to
/// the check next to the main one.
#[test]
fn an_unreadable_desktop_receipt_blocks_and_a_readable_one_is_checked() {
    let (_home, root) = root_with(&[]);
    fs::write(
        root.join(crate::CONFIG_FILENAME.get()),
        br#"{"listen":"127.0.0.1:47001"}"#,
    )
    .unwrap();
    let state = root.join("desktop/claude/state");
    fs::create_dir_all(&state).unwrap();
    fs::write(state.join("proxy.json"), b"{").unwrap();
    let error = plan_old_services(&root, &mut Plan::default()).unwrap_err();
    let text = format!("{error:#}");
    assert!(text.contains("proxy.json"), "{text}");
    assert!(
        text.contains("fix or delete that file, then rerun"),
        "{text}"
    );

    fs::write(
        state.join("proxy.json"),
        br#"{"main_listen":"127.0.0.1:47001","listen":"127.0.0.1:47002"}"#,
    )
    .unwrap();
    let mut plan = Plan::default();
    plan_old_services(&root, &mut plan).unwrap();
    let checked = plan
        .items
        .iter()
        .find_map(|item| match &item.action {
            Action::CheckListens(listens) => Some(listens),
            _ => None,
        })
        .expect("a listen check");
    let addresses = migration::check_listens(&checked.0)
        .into_iter()
        .map(|check| (check.role, check.address.to_string()))
        .collect::<Vec<_>>();
    assert_eq!(
        addresses,
        [
            ("main", "127.0.0.1:47001".to_string()),
            ("desktop", "127.0.0.1:47002".to_string())
        ]
    );
}

fn plan_of(root: &Path, extra: impl FnOnce(&mut Plan)) -> Plan {
    let mut plan = Plan::default();
    plan_root(root, &mut plan);
    extra(&mut plan);
    plan
}

/// Rediscovery under the locks: the plan may only shrink.
#[test]
fn the_rediscovered_plan_may_only_shrink() {
    let root = Path::new("/r/.ktest");
    let settings = Path::new("/p/settings.json");
    let edit = |original: &[u8]| Action::Edit {
        path: settings.to_path_buf(),
        original: original.to_vec(),
        replacement: Some(b"{}".to_vec()),
        private: false,
    };
    let unit = |files: &[&str], loaded: bool| Entry::Service {
        kind: "systemd".into(),
        name: "u".into(),
        files: files.iter().map(|f| RawPath::of(Path::new(f))).collect(),
        serves: Some(RawPath::of(root)),
        loaded,
    };
    let mut confirmed = entries(&plan_of(root, |plan| {
        plan.remove_file(Area::Data, root.join("config.json"));
        plan.act(Area::Claude, "edit", edit(b"{\"env\":{}}"));
    }));
    confirmed.push(unit(&["/a", "/b"], true));
    confirmed.push(Entry::Process {
        dir: RawPath::of(root),
        process: Some(ProcessId {
            pid: 7,
            started: "ticks:1".into(),
        }),
    });

    // The same, a temporary file covered by the planned pattern, less.
    compare(
        &confirmed,
        &plan_of(root, |plan| {
            plan.remove_file(Area::Data, root.join(temporary("config.json")));
            plan.act(Area::Claude, "edit", edit(b"{\"env\":{}}"));
        }),
    )
    .unwrap();
    let within = |entry: Entry| confirmed.iter().any(|known| entry_within(&entry, known));
    assert!(within(unit(&["/a"], false)));
    assert!(within(Entry::Process {
        dir: RawPath::of(root),
        process: None
    }));

    // More, larger or another identity: refused.
    assert!(!within(unit(&["/a", "/b", "/c"], true)));
    assert!(!within(Entry::Process {
        dir: RawPath::of(root),
        process: Some(ProcessId {
            pid: 8,
            started: "ticks:2".into()
        })
    }));
    let changed = compare(
        &confirmed,
        &plan_of(root, |plan| {
            plan.act(Area::Claude, "edit", edit(b"{\"env\":{\"x\":1}}"));
        }),
    )
    .unwrap_err()
    .to_string();
    assert!(changed.contains("its content changed"), "{changed}");
    let added = root
        .join("environments")
        .join("claude-0123456789abcdef01234567");
    let error = compare(
        &confirmed,
        &plan_of(root, |plan| plan.remove_tree(Area::Data, added.clone())),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains(&added.display().to_string()), "{error}");
    assert!(error.contains("Nothing was removed"), "{error}");
}

fn entry_within(entry: &Entry, confirmed: &Entry) -> bool {
    // `compare` on a one-entry plan is the public form of `within`.
    let json = serde_json::to_string(entry).unwrap();
    let back: Entry = serde_json::from_str(&json).unwrap();
    assert_eq!(&back, entry);
    super::confirm::within_for_tests(entry, confirmed)
}

/// Paths travel losslessly (bytes that are not UTF-8 too).
#[cfg(unix)]
#[test]
fn confirmed_paths_are_lossless() {
    use std::os::unix::ffi::OsStrExt;
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/h/\xff\xfe/x"));
    let raw = RawPath::of(path);
    let back: RawPath = serde_json::from_str(&serde_json::to_string(&raw).unwrap()).unwrap();
    assert_eq!(back.path(), path);
}

#[test]
fn service_definitions_name_their_home_and_command() {
    let home = "KTEST_HOME";
    let unit = "[Service]\nEnvironment=\"KTEST_HOME=/home/a b/.ktest\"\nExecStart=\"/x y/ktest\" __service\n";
    assert_eq!(
        unit_file_home(unit, home).as_deref(),
        Some("/home/a b/.ktest")
    );
    assert_eq!(
        supervisor::unit_file_argv(unit),
        Some(vec!["/x y/ktest".to_string(), "__service".to_string()])
    );
    assert_eq!(
        supervisor::unit_file_argv("ExecStart=/a\nExecStart=/b\n"),
        None
    );
    assert_eq!(
        unit_file_home("Environment=A=1 KTEST_HOME=/h/.ktest\n", home).as_deref(),
        Some("/h/.ktest")
    );
    assert_eq!(
        unit_file_home("Environment=\"KTEST_HOME=/h/q\\\"x\"\n", home).as_deref(),
        Some("/h/q\"x")
    );
    assert_eq!(unit_file_home("Environment=\"KTEST_HOME=/h\n", home), None);
    assert_eq!(
        environment_home("PATH=/bin \"KTEST_HOME=/h/a b\"", home).as_deref(),
        Some("/h/a b")
    );
    let plist = "<dict>\n<key>KTEST_HOME</key><string>/wrong</string>\n<key>ProgramArguments</key>\n<array>\n  <string>/x/ktest</string>\n  <string>__service</string>\n</array>\n<key>EnvironmentVariables</key>\n<dict>\n  <key>KTEST_HOME</key>\n  <string>/h/a&amp;b</string>\n</dict>\n</dict>";
    assert_eq!(plist_home(plist, home).as_deref(), Some("/h/a&b"));
    assert_eq!(
        plist_arguments(plist),
        Some(vec!["/x/ktest".to_string(), "__service".to_string()])
    );
    assert_eq!(
        plist_home("<key>KTEST_HOME</key><string>/h</string>", home),
        None
    );
    let printed = "gui/501/x = {\n\targuments = {\n\t\t/x/ktest\n\t\t__service\n\t}\n\tinherited environment = {\n\t\tKTEST_HOME => /wrong\n\t}\n\tenvironment = {\n\t\tKTEST_HOME => /h/.ktest\n\t}\n}\n";
    assert_eq!(
        launchctl_print_home(printed, home).as_deref(),
        Some("/h/.ktest")
    );
    assert_eq!(
        launchctl_print_block(printed, "arguments"),
        Some(vec!["/x/ktest", "__service"])
    );
    assert_eq!(
        launchctl_print_home(
            "\tinherited environment = {\n\t\tKTEST_HOME => /h\n\t}\n",
            home
        ),
        None
    );
}

/// systemd's answer is loaded, not found, or an error — never guessed.
#[cfg(target_os = "linux")]
#[test]
fn the_unit_state_has_three_answers() {
    use supervisor::systemd::{Load, parse_show, show_argv};
    assert!(matches!(
        parse_show("LoadState=loaded\nActiveState=active\n", "u").unwrap(),
        Load::Loaded(_)
    ));
    assert_eq!(
        parse_show("LoadState=not-found\n", "u").unwrap(),
        Load::NotFound
    );
    assert!(parse_show("LoadState=masked\n", "u").is_err());
    assert!(parse_show("", "u").is_err());
    assert_eq!(
        show_argv("{ path=/x/ktest ; argv[]=/x/ktest __service ; ignore_errors=no ; }"),
        Some(vec!["/x/ktest".to_string(), "__service".to_string()])
    );
    assert_eq!(show_argv(""), None);
}

#[test]
fn temporary_files_match_the_writers_names_exactly() {
    let infix = BRAND.config.temp_file_infix;
    for name in [
        temporary("services.json"),
        temporary("service.pid"),
        temporary("migrate-intent.json"),
        temporary("config.json"),
        temporary("providers.json"),
        temporary("providers.applied.json"),
    ] {
        assert!(is_root_temporary(&name), "{name}");
    }
    for name in [
        "services.json".to_string(),
        format!(".notes.{infix}-1-0123456789abcdef0123456789abcdef"),
        format!(".services.json.{infix}-notes"),
        format!(".services.json.{infix}-1-0123"),
        format!(".services.json.{infix}-x-0123456789abcdef0123456789abcdef"),
        format!("services.json.{infix}-1-0123456789abcdef0123456789abcdef"),
    ] {
        assert!(!is_root_temporary(&name), "{name}");
    }
    assert!(is_lookalike_temporary(&format!(
        ".services.json.{infix}-notes"
    )));
    // The look-alike stays; the real one goes.
    let lookalike = format!(".services.json.{infix}-notes");
    let real = temporary("services.json");
    let (_home, root) = root_with(&[&lookalike, &real]);
    assert_eq!(remove_temporaries(&root).unwrap(), Outcome::Done);
    assert!(root.join(&lookalike).exists());
    assert!(!root.join(&real).exists());
    for name in service_root_files() {
        assert!(!super::super::is_app_home_file(&name), "{name}");
    }
    assert!(is_held_lock_file("initialization.lock"));
    assert!(!is_held_lock_file(BRAND.service.lock_filename));
}

#[test]
fn an_environment_directory_is_not_a_root() {
    let environment = Path::new("/h/.ktest/environments/claude-0123456789abcdef01234567");
    assert!(refuse_environment_root(environment).is_err());
    refuse_environment_root(Path::new("/h/.ktest")).unwrap();
    refuse_environment_root(Path::new("/h/environments/notes")).unwrap();
}

/// A root or its environments directory reached through a link is refused.
#[cfg(unix)]
#[test]
fn a_linked_root_is_refused() {
    let (home, root) = root_with(&[]);
    refuse_linked_root(&discovery(&root)).unwrap();
    let link = home.path().join("linked");
    std::os::unix::fs::symlink(&root, &link).unwrap();
    let error = refuse_linked_root(&discovery(&link))
        .unwrap_err()
        .to_string();
    assert!(error.contains("symbolic link"), "{error}");
    let mut linked_home = discovery(&root);
    linked_home.home_is_link = true;
    assert!(refuse_linked_root(&linked_home).is_err());
    let elsewhere = home.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("environments")).unwrap();
    let error = refuse_linked_root(&discovery(&root))
        .unwrap_err()
        .to_string();
    assert!(error.contains("environments"), "{error}");
}

/// An installation directory inside the root: the program goes, then the
/// directories up to the root, then the root; inside a directory the plan
/// deletes as a whole it is refused.
#[test]
fn an_installation_inside_the_root_goes_before_the_root() {
    let (_home, root) = root_with(&[]);
    let bin = root.join("tools").join("bin");
    fs::create_dir_all(&bin).unwrap();
    let mut found = discovery(&root);
    found.install_dirs = vec![bin.clone()];
    let mut plan = Plan::default();
    plan_data(&found, &mut plan, true).unwrap();
    plan.remove_file(Area::Program, bin.join(BRAND.binary_name));
    place_root_after_program(&found, &mut plan).unwrap();
    let real = fs::canonicalize(&root).unwrap();
    let tail = plan.items[plan.items.len() - 3..]
        .iter()
        .map(|item| match &item.action {
            Action::RemoveEmptyDir(path) => {
                format!("dir {}", path.strip_prefix(&real).unwrap().display())
            }
            Action::RemoveRoot(_) => format!("root {:?}", item.area == Area::Program),
            _ => "other".into(),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        tail,
        [
            format!("dir {}", Path::new("tools").join("bin").display()),
            "dir tools".to_string(),
            "root true".to_string()
        ]
    );

    let inside = root.join("environments").join("bin");
    fs::create_dir_all(&inside).unwrap();
    found.install_dirs = vec![inside];
    let error = place_root_after_program(&found, &mut Plan::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains("deletes as a whole"), "{error}");
}
