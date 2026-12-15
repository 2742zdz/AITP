//! Unit tests of the single service's command layer (no process, no
//! service manager): names, exit codes, registry transactions, holds.
use super::*;

fn result(code: i32) -> EnvResult {
    EnvResult {
        text: String::new(),
        code,
    }
}

#[test]
fn the_exit_code_ranks_failed_over_superseded_over_unconfirmed() {
    let mut report = Report::new();
    assert_eq!(report.code(), 0);
    report.results.push(result(0));
    assert_eq!(report.code(), 0);
    report.results.push(result(EXIT_UNCONFIRMED));
    assert_eq!(report.code(), EXIT_UNCONFIRMED);
    report.results.push(result(EXIT_SUPERSEDED));
    assert_eq!(report.code(), EXIT_SUPERSEDED);
    report.results.push(result(1));
    assert_eq!(report.code(), 1);
    assert_eq!((EXIT_UNCONFIRMED, EXIT_SUPERSEDED), (3, 4));
}

#[test]
fn old_service_names_are_the_per_environment_ones_only() {
    let hash = "0123456789abcdef01234567";
    assert!(is_old_service_name("aitp.service", "aitp", ".service"));
    assert!(is_old_service_name(
        &format!("aitp-{hash}.service"),
        "aitp",
        ".service"
    ));
    // The single service's own names never match.
    assert!(!is_old_service_name(
        "aitp-service.service",
        "aitp",
        ".service"
    ));
    assert!(!is_old_service_name(
        "io.github.x.local-proxy.service.plist",
        "io.github.x.local-proxy",
        ".plist"
    ));
    assert!(is_old_service_name(
        &format!("io.github.x.local-proxy-{hash}.plist"),
        "io.github.x.local-proxy",
        ".plist"
    ));
    assert!(!is_old_service_name(
        "aitp-0123456789ABCDEF01234567.service",
        "aitp",
        ".service"
    ));
    assert!(!is_old_service_name("aitpx.service", "aitp", ".service"));
}

#[test]
fn environment_directories_name_their_root() {
    let root = Path::new("/r/.aitp");
    let id = "claude-0123456789abcdef01234567";
    let dir = root.join("environments").join(id);
    assert_eq!(
        environment_parent(&dir),
        Some((root.to_path_buf(), EnvId::parse(id).unwrap()))
    );
    assert_eq!(environment_of(root, root), Some(EnvId::Default));
    assert_eq!(environment_of(root, &dir), EnvId::parse(id));
    // Another root's environment, or a directory that is not one.
    assert_eq!(environment_of(Path::new("/other"), &dir), None);
    assert_eq!(
        environment_parent(&root.join("environments").join("x")),
        None
    );
    assert_eq!(environment_parent(&root.join("other").join(id)), None);
}

fn write_config(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(crate::CONFIG_FILENAME.get()), "{}").unwrap();
}

fn registry_with(entries: &[(&str, Entry)]) -> Registry {
    let mut registry = Registry::new();
    for (key, entry) in entries {
        registry.environments.insert(key.to_string(), entry.clone());
    }
    registry
}

#[test]
fn a_transaction_never_creates_the_registry_and_counts_only_changes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let deadline = Instant::now() + Duration::from_secs(5);
    // No registry: refused, nothing created.
    let error = transact(root, deadline, |_| Ok(())).unwrap_err();
    assert!(
        format!("{error:#}").contains("nothing was changed"),
        "{error:#}"
    );
    assert!(!registry::registry_path(root).exists());
    write_config(root);
    registry::write_registry(root, &registry_with(&[("default", new_entry(true))])).unwrap();
    // Unchanged: the revision stays.
    let (unchanged, ()) = transact(root, deadline, |_| Ok(())).unwrap();
    assert_eq!(unchanged.revision, 0);
    let (changed, ()) = transact(root, deadline, |registry| {
        registry.environments.get_mut("default").unwrap().enabled = false;
        Ok(())
    })
    .unwrap();
    assert_eq!(changed.revision, 1);
    // A failed edit writes nothing.
    let error = transact(root, deadline, |registry| -> Result<()> {
        registry.environments.clear();
        bail!("refused")
    })
    .unwrap_err();
    assert_eq!(error.to_string(), "refused");
    match registry::read_registry(root) {
        RegistryRead::Ok(registry) => {
            assert_eq!(registry.revision, 1);
            assert!(!registry.environments["default"].enabled);
        }
        other => panic!("{other:?}"),
    }
    // A corrupt registry is never overwritten.
    std::fs::write(registry::registry_path(root), "{\"schema\":1,\"x\":1}").unwrap();
    let error = transact(root, deadline, |_| Ok(())).unwrap_err();
    assert!(
        format!("{error:#}").contains("not a valid registry"),
        "{error:#}"
    );
    assert_eq!(
        std::fs::read_to_string(registry::registry_path(root)).unwrap(),
        "{\"schema\":1,\"x\":1}"
    );
}

#[test]
fn entries_without_configuration_are_dropped_unless_held() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let kept = "claude-0123456789abcdef01234567";
    let gone = "claude-1123456789abcdef01234567";
    let held = "codex-2123456789abcdef01234567";
    write_config(&root.join("environments").join(kept));
    let mut hold = new_entry(false);
    hold.hold = Some(Hold {
        pid: 1,
        started: "ticks:1".to_string(),
    });
    let mut registry = registry_with(&[
        (kept, new_entry(true)),
        (gone, new_entry(true)),
        (held, hold),
        ("not-an-id", new_entry(true)),
    ]);
    prune(root, &mut registry);
    let keys = registry.environments.keys().cloned().collect::<Vec<_>>();
    assert_eq!(
        keys,
        vec![kept.to_string(), held.to_string(), "not-an-id".to_string()]
    );
}

// Unix only: Windows reports a path below a regular file as NotFound (and
// a file there cannot hold a configuration anyway).
#[cfg(unix)]
#[test]
fn an_entry_whose_directory_cannot_be_inspected_is_kept() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let a = "claude-0123456789abcdef01234567";
    let b = "claude-1123456789abcdef01234567";
    write_config(&root.join("environments").join(a));
    // B's directory is a file: its config.json is not NotFound but an
    // error (works as root too, unlike a permission change).
    std::fs::write(root.join("environments").join(b), "x").unwrap();
    registry::write_registry(
        root,
        &registry_with(&[(a, new_entry(true)), (b, new_entry(true))]),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let (registry, ()) = transact(root, deadline, |registry| {
        registry.environments.get_mut(a).unwrap().restart += 1;
        Ok(())
    })
    .unwrap();
    assert!(registry.environments.contains_key(b));
}

#[test]
fn a_fresh_installation_has_no_configuration_and_no_old_service() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join(".aitp");
    assert!(fresh_installation(&root).unwrap());
    std::fs::create_dir_all(root.join("environments").join("claude-x")).unwrap();
    assert!(fresh_installation(&root).unwrap());
    // An old per-environment state file.
    std::fs::write(root.join(BRAND.service.pid_filename), "1").unwrap();
    assert!(!fresh_installation(&root).unwrap());
    std::fs::remove_file(root.join(BRAND.service.pid_filename)).unwrap();
    write_config(&root.join("environments").join("claude-x"));
    assert!(!fresh_installation(&root).unwrap());
}

#[test]
fn a_live_hold_is_another_process_and_a_dead_one_is_not() {
    let mine = own_hold().unwrap();
    assert_eq!(hold_state(&mine), HoldState::Alive);
    let mut dead = mine.clone();
    dead.started = "ticks:0".to_string();
    assert_eq!(hold_state(&dead), HoldState::Gone);
}

#[test]
fn every_failure_reason_has_a_command() {
    let env = EnvId::parse("claude-0123456789abcdef01234567").unwrap();
    for reason in [
        registry::reason::PORT_IN_USE,
        registry::reason::MISSING,
        registry::reason::DRAINING_STUCK,
        registry::reason::IDENTITY_UNCONFIRMED,
        registry::reason::CONFIG_UNREADABLE,
        "held",
        registry::reason::START_FAILED,
    ] {
        let hint = failure_hint(&env, reason);
        assert!(
            hint.contains(BRAND.binary_name)
                || hint.contains("initialization")
                || hint.contains("init"),
            "{reason}: {hint}"
        );
    }
    assert!(
        failure_hint(&env, registry::reason::PORT_IN_USE)
            .contains("--environment claude-0123456789abcdef01234567 restart")
    );
}

#[test]
fn an_old_layout_root_is_not_updated_to_0_4() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    // Nothing set up: any version.
    refuse_update_of(root, "0.4.0").unwrap();
    write_config(root);
    refuse_update_of(root, "0.3.9").unwrap();
    for version in ["0.4.0", "0.4.1", "1.0.0"] {
        let error = refuse_update_of(root, version).unwrap_err();
        assert!(format!("{error:#}").contains("migrate"), "{error:#}");
    }
    // The single service: any version.
    registry::write_registry(root, &Registry::new()).unwrap();
    refuse_update_of(root, "0.4.0").unwrap();
}

#[test]
fn only_a_root_proven_empty_is_exempt_from_the_0_4_gate() {
    let temp = tempfile::tempdir().unwrap();
    // `environments/` exists (even empty): not exempt.
    let root = temp.path().join("a");
    std::fs::create_dir_all(root.join("environments")).unwrap();
    assert!(refuse_update_of(&root, "0.4.0").is_err());
    refuse_update_of(&root, "0.3.9").unwrap();
    // Not readable as a directory: an error, never "nothing set up"
    // (Unix: Windows reports a path below a regular file as NotFound).
    #[cfg(unix)]
    {
        let file = temp.path().join("b");
        std::fs::write(&file, "x").unwrap();
        assert!(refuse_update_of(&file, "0.4.0").is_err());
        assert!(refuse_update_of(&file, "0.3.9").is_err());
    }
}

#[test]
fn log_lines_are_matched_by_their_prefix_only() {
    let id = "claude-0123456789abcdef01234567";
    assert_eq!(log_env_tag(&format!("[env={id}] started")), Some(id));
    assert_eq!(
        log_env_tag(&format!("[2026-12-15T00:00:00+00:00] [env={id}] started")),
        Some(id)
    );
    assert_eq!(log_env_tag(&format!("upstream said [env={id}] here")), None);
    assert_eq!(
        log_env_tag(&format!("[2026-12-15T00:00:00+00:00] text [env={id}]")),
        None
    );
}
