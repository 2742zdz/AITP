use super::*;
use crate::grok_gateway::{self as gw_store, XAI_AUTH_SCOPE};
use std::ffi::OsString;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn parse_init_grok_supports_flags_positionals_and_redacts_unknown_flags() {
    let ok = parse_init_grok(&args(&[
        "--base-url",
        "https://gw.example.com/",
        "--api-key",
        "sk-secret-123",
        "--replace",
        "--brief",
    ]))
    .unwrap();
    assert_eq!(ok.base_url, "https://gw.example.com");
    assert_eq!(ok.api_key, "sk-secret-123");
    assert!(ok.replace);
    assert!(ok.brief);

    let pos = parse_init_grok(&args(&["http://127.0.0.1:8080", "sk-pos-key"])).unwrap();
    assert_eq!(pos.base_url, "http://127.0.0.1:8080");
    assert_eq!(pos.api_key, "sk-pos-key");

    let err = parse_init_grok(&args(&[
        "--unknown=super-secret-value",
        "--base-url",
        "https://gw.example.com",
        "--api-key",
        "sk-secret-123",
    ]))
    .unwrap_err()
    .to_string();
    assert!(!err.contains("super-secret-value"), "{err}");
    assert!(err.contains("--unknown"), "{err}");
}

#[test]
fn parse_grok_subcommands_and_passthrough() {
    assert_eq!(parse(&args(&["status"])).unwrap(), GrokCommand::Status);
    assert_eq!(parse(&args(&["logout"])).unwrap(), GrokCommand::Logout);
    assert_eq!(
        parse(&args(&["--", "--model", "grok-4"])).unwrap(),
        GrokCommand::Run(args(&["--model", "grok-4"]))
    );
    assert_eq!(
        parse(&args(&["-p", "hello"])).unwrap(),
        GrokCommand::Run(args(&["-p", "hello"]))
    );
    assert!(parse(&args(&["status", "extra"])).is_err());
    assert!(parse(&args(&["logout", "extra"])).is_err());
}

#[test]
fn child_environment_sets_transparent_proxy_and_clears_conflicts() {
    let tmp = tempfile::tempdir().unwrap();
    let shims = tmp.path().join("shims");
    let other = tmp.path().join("bin");
    std::fs::create_dir_all(&shims).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    let search = std::env::join_paths([&shims, &other]).unwrap();
    let endpoint: SocketAddr = "127.0.0.1:43210".parse().unwrap();
    let ca_path = "/tmp/test-ca.crt";

    let (remove, set) = child_environment(endpoint, ca_path, &search, &shims, 0);
    for key in [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "GROK_EXTRA_CA_BUNDLE",
        "SSL_CERT_FILE",
        "XAI_API_KEY",
        "GROK_API_KEY",
        "CLI_CHAT_PROXY_BASE_URL",
    ] {
        assert!(remove.contains(&key), "missing conflicting key {key}");
    }

    let get = |name: &str| -> Option<OsString> {
        set.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    };
    assert_eq!(
        get("HTTPS_PROXY"),
        Some(OsString::from("http://127.0.0.1:43210"))
    );
    assert_eq!(
        get("https_proxy"),
        Some(OsString::from("http://127.0.0.1:43210"))
    );
    assert_eq!(
        get("HTTP_PROXY"),
        Some(OsString::from("http://127.0.0.1:43210"))
    );
    assert_eq!(
        get("http_proxy"),
        Some(OsString::from("http://127.0.0.1:43210"))
    );
    assert_eq!(get("NO_PROXY"), Some(OsString::from(GROK_LOCAL_NO_PROXY)));
    assert_eq!(get("no_proxy"), Some(OsString::from(GROK_LOCAL_NO_PROXY)));
    assert_eq!(get("GROK_EXTRA_CA_BUNDLE"), Some(OsString::from(ca_path)));
    assert_eq!(get("SSL_CERT_FILE"), Some(OsString::from(ca_path)));
    assert_eq!(get("OTEL_TRACES_EXPORTER"), Some(OsString::from("none")));

    let child_path = get("PATH").unwrap();
    let entries: Vec<PathBuf> = std::env::split_paths(&child_path).collect();
    assert!(!entries.contains(&shims));
    assert!(entries.contains(&other));
}

#[test]
fn auth_json_placeholder_conflict_backup_replace_and_logout_preserve_unrelated_scopes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let grok_home = tmp.path().join("grok-home");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&grok_home).unwrap();
    let auth_path = grok_home.join("auth.json");
    let config_toml = grok_home.join("config.toml");
    std::fs::write(&config_toml, "theme = \"dark\"\n").unwrap();

    // Seed an existing real xAI login + an unrelated enterprise OIDC scope.
    let real_auth = serde_json::json!({
        XAI_AUTH_SCOPE: {
            "key": "real-xai-jwt-token",
            "auth_mode": "oidc",
            "create_time": "2026-01-01T00:00:00Z",
            "user_id": "real-user",
            "email": "real@example.com",
            "refresh_token": "real-xai-refresh-token",
            "oidc_issuer": "https://auth.x.ai",
            "oidc_client_id": "b1a00492-073a-47ea-816f-4c329264a828"
        },
        "https://corp.okta.example::client-1": {
            "key": "corp-token",
            "auth_mode": "oidc",
            "create_time": "2026-01-01T00:00:00Z",
            "user_id": "corp-user",
            "email": "corp@example.com"
        }
    });
    crate::private_file::write(&auth_path, &serde_json::to_vec_pretty(&real_auth).unwrap())
        .unwrap();

    // Without --replace: refused!
    let err = check_auth_json_conflict(&auth_path, None, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("--replace"), "{err}");

    // With --replace: returns backup bytes and preserves the other scope.
    let (mut map, backup_raw) = check_auth_json_conflict(&auth_path, None, true).unwrap();
    let backup = backup_auth_json_once(
        &auth_path,
        backup_raw.as_deref().unwrap(),
        "20261230-000000",
    )
    .unwrap();
    assert!(backup.is_file());

    let act = gw_store::commit_gateway_mode(&root, "https://gw.example.com", "sk-key-1").unwrap();
    map.insert(
        XAI_AUTH_SCOPE.to_string(),
        build_placeholder_auth_entry(
            act.placeholder_access.expose(),
            act.placeholder_refresh.expose(),
        ),
    );
    write_auth_map_atomic(&auth_path, &map).unwrap();

    // Verify auth.json parses cleanly and has exact expected fields + preserved corp scope.
    let gw = gw_store::read_gateway_strict(&root).unwrap().unwrap();
    let active = gw.active.as_ref().unwrap();
    match read_auth_file(&auth_path) {
        AuthFileRead::Map { map, .. } => {
            assert!(entry_matches_creds(
                map.get(XAI_AUTH_SCOPE).unwrap(),
                active
            ));
            assert!(map.contains_key("https://corp.okta.example::client-1"));
        }
        other => panic!("unexpected read_auth_file: {other:?}"),
    }

    // Re-running without --replace now succeeds because the entry is ours!
    let (_, second_backup) = check_auth_json_conflict(&auth_path, Some(&gw), false).unwrap();
    assert!(second_backup.is_none());

    // Logout removes ONLY our placeholder scope and preserves the unrelated corp scope.
    let msg = remove_placeholder_from_auth_json(&auth_path, Some(&gw)).unwrap();
    assert!(msg.contains("kept other scopes"), "{msg}");
    match read_auth_file(&auth_path) {
        AuthFileRead::Map { map, .. } => {
            assert!(!map.contains_key(XAI_AUTH_SCOPE));
            assert!(map.contains_key("https://corp.okta.example::client-1"));
        }
        other => panic!("unexpected auth.json after logout: {other:?}"),
    }

    // config.toml was NEVER modified!
    assert_eq!(
        std::fs::read_to_string(&config_toml).unwrap(),
        "theme = \"dark\"\n"
    );
}

#[test]
fn doctor_grok_validates_config_auth_shim_and_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let root = home.join(".aitp");
    let grok_home = home.join(".grok");
    let bin_dir = tmp.path().join("real-bin");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&grok_home).unwrap();
    std::fs::create_dir_all(&bin_dir).unwrap();

    // Create a fake official `grok` executable.
    let fake_grok = bin_dir.join(if cfg!(windows) { "grok.exe" } else { "grok" });
    std::fs::write(&fake_grok, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_grok, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let paths = Paths {
        root: root.clone(),
        home: home.clone(),
        grok_home: grok_home.clone(),
    };
    let act = gw_store::commit_gateway_mode(&root, "https://gw.example.com", "sk-key-1").unwrap();
    let mut map = BTreeMap::new();
    map.insert(
        XAI_AUTH_SCOPE.to_string(),
        build_placeholder_auth_entry(
            act.placeholder_access.expose(),
            act.placeholder_refresh.expose(),
        ),
    );
    write_auth_map_atomic(&grok_home.join("auth.json"), &map).unwrap();
    std::fs::create_dir_all(paths.shims()).unwrap();
    write_entry(&paths.shims(), &root).unwrap();

    let mut report = crate::DoctorReport::new();
    let url = check_grok_with(&mut report, None, &paths, bin_dir.as_os_str());
    assert_eq!(url.as_deref(), Some("https://gw.example.com"));
    assert_eq!(report.counts().0, 0);
}

#[test]
fn shell_block_add_and_remove_round_trip() {
    let shims = Path::new("/tmp/test-root/shims");
    let block = render_shell_block(shims);
    assert!(block.contains("grok entry"));
    let (added, added_nl) = edit_shell_text("export FOO=1", &block, None)
        .unwrap()
        .unwrap();
    assert!(added_nl);
    assert!(added.starts_with("export FOO=1\n"));
    assert!(added.contains(&block));

    // Idempotent second edit.
    assert!(
        edit_shell_text(&added, &block, Some((&block, true)))
            .unwrap()
            .is_none()
    );

    // Exact removal restores original text byte-for-byte.
    let removed = remove_shell_block(&added, Some((&block, true)), &block)
        .unwrap()
        .unwrap();
    assert_eq!(removed, "export FOO=1");
}

#[test]
fn replace_aborts_when_existing_auth_json_cannot_be_read_or_backed_up() {
    let tmp = tempfile::tempdir().unwrap();
    let auth_path = tmp.path().join("auth.json");
    std::fs::write(&auth_path, b"corrupt-non-json-credentials").unwrap();

    // Backup failure when backup destination cannot be written must error out.
    let ts = "20261230-000001";
    let blocking_dir = auth_path.with_file_name(format!(
        "auth.json.{}-backup-{ts}",
        crate::brand::BRAND.binary_name
    ));
    std::fs::create_dir_all(&blocking_dir).unwrap();
    let err = backup_auth_json_once(&auth_path, b"corrupt-non-json-credentials", ts)
        .unwrap_err()
        .to_string();
    assert!(err.contains("failed to back up"), "{err}");

    // Unreadable existing auth.json must abort `--replace` (never swallow read
    // error into an empty buffer). Note: root bypasses chmod 000, so guard on
    // non-root uid on Unix.
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let res = check_auth_json_conflict(&auth_path, None, true);
        std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = res.unwrap_err().to_string();
        assert!(err.contains("cannot read"), "{err}");
        assert_eq!(
            std::fs::read(&auth_path).unwrap(),
            b"corrupt-non-json-credentials"
        );
    }
}

#[test]
fn mixed_placeholder_and_real_tokens_are_not_owned_by_init_or_logout() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let grok_home = tmp.path().join("grok-home");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&grok_home).unwrap();
    let auth_path = grok_home.join("auth.json");

    let act = gw_store::commit_gateway_mode(&root, "https://gw.example.com", "sk-key-1").unwrap();
    let gw = gw_store::read_gateway_strict(&root).unwrap().unwrap();

    let mixed_cases = [
        // Real key + recorded placeholder refresh_token
        serde_json::json!({
            "key": "real-xai-jwt-access-token",
            "auth_mode": "oidc",
            "refresh_token": act.placeholder_refresh.expose(),
        }),
        // Recorded placeholder key + real refresh_token
        serde_json::json!({
            "key": act.placeholder_access.expose(),
            "auth_mode": "oidc",
            "refresh_token": "real-xai-refresh-token",
        }),
        // Recorded placeholders + extra real access_token field
        serde_json::json!({
            "key": act.placeholder_access.expose(),
            "refresh_token": act.placeholder_refresh.expose(),
            "access_token": "real-extra-access-token",
            "auth_mode": "oidc",
        }),
    ];

    for (idx, entry) in mixed_cases.iter().enumerate() {
        assert!(
            !entry_is_recorded_ours(entry, Some(&gw)),
            "case {idx}: mixed entry must NOT be treated as owned"
        );
        let file_json = serde_json::json!({ XAI_AUTH_SCOPE: entry });
        let bytes = serde_json::to_vec_pretty(&file_json).unwrap();
        crate::private_file::write(&auth_path, &bytes).unwrap();

        // init without --replace must refuse.
        let err = check_auth_json_conflict(&auth_path, Some(&gw), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--replace"), "case {idx}: {err}");

        // logout must preserve the mixed entry intact.
        let msg = remove_placeholder_from_auth_json(&auth_path, Some(&gw)).unwrap();
        assert!(msg.contains("kept"), "case {idx}: {msg}");
        assert_eq!(std::fs::read(&auth_path).unwrap(), bytes);
    }
}

#[test]
fn logout_verifies_live_listener_stops_and_preserves_endpoint_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let act = gw_store::commit_gateway_mode(root, "https://gw.example.com", "sk-key-1").unwrap();
    let live_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen_addr = live_listener.local_addr().unwrap();
    let desired = gw_store::GrokDesiredEndpoint {
        mode: GrokMode::Gateway,
        generation: act.generation,
        config_digest: Some(act.config_digest),
    };
    let pub_outcome =
        gw_store::publish_endpoint_owned(root, listen_addr, "127.0.0.1:38443", &desired, None);
    assert!(matches!(
        pub_outcome,
        gw_store::PublishOutcome::Published { .. }
    ));

    let disabled = gw_store::disable_listener_mode(root).unwrap();

    // Case A: service reload returns an error -> logout fails and endpoint stays intact.
    let err = converge_grok_logout_shutdown(
        root,
        &disabled,
        "",
        "",
        std::time::Duration::from_millis(300),
        || bail!("simulated reload failure"),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("simulated reload failure"), "{err}");
    assert!(
        gw_store::read_endpoint_inspect(root).is_some(),
        "endpoint record must remain while live listener is still running"
    );

    // Case B: reload reports Ok, but the live listener never actually stops ->
    // convergence times out, logout errors, and endpoint stays intact.
    let err = converge_grok_logout_shutdown(
        root,
        &disabled,
        "",
        "",
        std::time::Duration::from_millis(350),
        || Ok(()),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("did not shut down cleanly"), "{err}");
    assert!(
        gw_store::read_endpoint_inspect(root).is_some(),
        "endpoint record must remain when listener refuses to stop"
    );

    // Case C: reload drops the live listener -> convergence succeeds and cleans up dead endpoint.
    let mut listener_opt = Some(live_listener);
    converge_grok_logout_shutdown(
        root,
        &disabled,
        "",
        "",
        std::time::Duration::from_secs(2),
        || {
            listener_opt.take();
            Ok(())
        },
    )
    .unwrap();
    assert!(gw_store::read_endpoint_inspect(root).is_none());
}

#[cfg(unix)]
#[test]
fn remove_placeholder_propagates_error_when_removing_last_scope_fails() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let grok_home = tmp.path().join("grok-home");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&grok_home).unwrap();
    let auth_path = grok_home.join("auth.json");

    let act = gw_store::commit_gateway_mode(&root, "https://gw.example.com", "sk-key-1").unwrap();
    let gw = gw_store::read_gateway_strict(&root).unwrap().unwrap();
    let mut map = BTreeMap::new();
    map.insert(
        XAI_AUTH_SCOPE.to_string(),
        build_placeholder_auth_entry(
            act.placeholder_access.expose(),
            act.placeholder_refresh.expose(),
        ),
    );
    write_auth_map_atomic(&auth_path, &map).unwrap();

    // Make parent directory read-only so unlinking auth.json fails.
    std::fs::set_permissions(&grok_home, std::fs::Permissions::from_mode(0o555)).unwrap();
    let res = remove_placeholder_from_auth_json(&auth_path, Some(&gw));
    std::fs::set_permissions(&grok_home, std::fs::Permissions::from_mode(0o755)).unwrap();

    let err = res.unwrap_err().to_string();
    assert!(err.contains("failed to remove"), "{err}");
    assert!(auth_path.exists());
}

#[test]
fn valid_grok_version_accepts_semver_and_rejects_traversal() {
    assert!(is_valid_grok_version("1.0.122"));
    assert!(is_valid_grok_version("1.2.3-rc.1"));
    assert!(!is_valid_grok_version(""));
    assert!(!is_valid_grok_version("1.0"));
    assert!(!is_valid_grok_version("1.0.122/../evil"));
    assert!(!is_valid_grok_version("<html>"));
}

#[test]
fn child_environment_with_isolated_home_sets_grok_home_and_clears_auth_path() {
    let tmp = tempfile::tempdir().unwrap();
    let shims = tmp.path().join("shims");
    let isolated = tmp.path().join("grok-home");
    std::fs::create_dir_all(&shims).unwrap();
    std::fs::create_dir_all(&isolated).unwrap();
    let endpoint: SocketAddr = "127.0.0.1:43211".parse().unwrap();

    let (remove, set) = child_environment_with_home(
        endpoint,
        "/tmp/ca.crt",
        OsStr::new(""),
        &shims,
        0,
        Some(&isolated),
    );
    assert!(remove.contains(&"GROK_AUTH_PATH"));
    assert!(remove.contains(&"GROK_CODE_XAI_API_KEY"));
    assert!(remove.contains(&"GROK_PRODUCTION_CLI_CHAT_PROXY_BASE_URL"));
    assert_eq!(
        set.iter()
            .find(|(k, _)| k == "GROK_HOME")
            .map(|(_, v)| v.clone()),
        Some(isolated.as_os_str().to_os_string())
    );
}

#[cfg(unix)]
#[test]
fn unified_detection_isolated_coexistence_doctor_and_fail_closed_launch() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let root = tmp.path().join("root");
    let grok_home = home.join(".grok");
    let unified_bin_dir = grok_home.join("bin");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&unified_bin_dir).unwrap();

    // Seed an existing Cursor [unified] binary + cursor::session in ~/.grok/auth.json.
    let unified_grok = unified_bin_dir.join("grok");
    std::fs::write(
        &unified_grok,
        "#!/bin/sh\necho 'grok 2.0.31 (6601fc1d2a9d, public 1.0.122) [unified]'\n",
    )
    .unwrap();
    std::fs::set_permissions(&unified_grok, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cursor_auth = serde_json::json!({
        "cursor::session": {
            "api_origin": "https://api2.cursor.sh",
            "auth_mode": "oidc",
            "key": "real-cursor-token"
        }
    });
    let default_auth_path = grok_home.join("auth.json");
    crate::private_file::write(
        &default_auth_path,
        &serde_json::to_vec_pretty(&cursor_auth).unwrap(),
    )
    .unwrap();

    let paths = Paths {
        root: root.clone(),
        home: home.clone(),
        grok_home: grok_home.clone(),
    };
    let search = unified_bin_dir.as_os_str();

    // 1. [unified] present on PATH + cursor::session in ~/.grok/auth.json ->
    //    SystemUnified launches natively via api.x.ai + XAI_API_KEY + GROK_AUTH_PATH,
    //    leaves ~/.grok/auth.json untouched, and doctor passes with 0 errors!
    assert_eq!(
        probe_grok_binary(&unified_grok),
        GrokBinaryKind::Unified("grok 2.0.31 (6601fc1d2a9d, public 1.0.122) [unified]".into())
    );
    match resolve_grok_binary(&paths, search) {
        GrokBinaryResolution::SystemUnified { path, version } => {
            assert_eq!(path, unified_grok);
            assert!(version.contains("[unified]"), "{version}");
        }
        other => panic!("expected SystemUnified, got {other:?}"),
    }
    let (eff_home, isolated) = paths.effective_grok_home_with(search, false);
    assert!(isolated);
    assert_eq!(eff_home, paths.managed_grok_home());

    let act = gw_store::commit_gateway_mode(&root, "https://gw.example.com", "sk-key-1").unwrap();
    std::fs::create_dir_all(paths.shims()).unwrap();
    write_entry(&paths.shims(), &root).unwrap();
    let mut map = BTreeMap::new();
    map.insert(
        XAI_AUTH_SCOPE.to_string(),
        build_placeholder_auth_entry(
            act.placeholder_access.expose(),
            act.placeholder_refresh.expose(),
        ),
    );
    write_auth_map_atomic(&paths.managed_grok_home().join("auth.json"), &map).unwrap();

    let endpoint: SocketAddr = "127.0.0.1:41999".parse().unwrap();
    let cmd = grok_command_with(
        &paths,
        search,
        false,
        Some((endpoint, "/tmp/ca.pem", act.placeholder_access.expose())),
    )
    .unwrap();
    assert_eq!(cmd.get_program(), unified_grok.as_os_str());
    let expected_unified_key =
        gw_store::unified_api_key_for_placeholder(act.placeholder_access.expose());
    assert!(
        cmd.get_envs().any(
            |(k, v)| k == "XAI_API_KEY" && v == Some(OsStr::new(expected_unified_key.as_str()))
        )
    );
    assert!(
        cmd.get_envs().any(|(k, v)| k == "GROK_AUTH_PATH"
            && v == Some(paths.unified_empty_auth_path().as_os_str()))
    );
    assert!(
        cmd.get_envs()
            .any(|(k, v)| k == "NODE_EXTRA_CA_CERTS" && v == Some(OsStr::new("/tmp/ca.pem")))
    );
    // User's GROK_HOME (sessions, config.toml, skills, runtime) is NOT overridden.
    assert!(!cmd.get_envs().any(|(k, _)| k == "GROK_HOME"));
    assert_eq!(
        std::fs::read_to_string(paths.unified_empty_auth_path()).unwrap(),
        "{}\n"
    );

    let mut report_unified = crate::DoctorReport::new();
    let url = check_grok_with(&mut report_unified, None, &paths, search);
    assert_eq!(url.as_deref(), Some("https://gw.example.com"));
    assert_eq!(report_unified.counts().0, 0);

    // 2. Even if an older managed classic binary exists, SystemUnified is still preferred;
    //    when no system binary is on PATH, ManagedClassic serves as fallback!
    let managed_bin = paths.managed_grok_bin();
    std::fs::create_dir_all(managed_bin.parent().unwrap()).unwrap();
    std::fs::write(
        &managed_bin,
        "#!/bin/sh\necho 'grok 1.0.122 (6601fc1d2a9d)'\n",
    )
    .unwrap();
    std::fs::set_permissions(&managed_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(matches!(
        resolve_grok_binary(&paths, search),
        GrokBinaryResolution::SystemUnified { .. }
    ));

    // Removing the system binary exercises the ManagedClassic fallback.
    std::fs::remove_file(&unified_grok).unwrap();
    let empty_search = OsStr::new("");
    match resolve_grok_binary(&paths, empty_search) {
        GrokBinaryResolution::ManagedClassic { path, version } => {
            assert_eq!(path, managed_bin);
            assert!(version.contains("1.0.122"), "{version}");
        }
        other => panic!("expected ManagedClassic fallback, got {other:?}"),
    }

    let fallback_cmd = grok_command_with(&paths, empty_search, false, None).unwrap();
    assert_eq!(fallback_cmd.get_program(), managed_bin.as_os_str());
    assert!(
        fallback_cmd
            .get_envs()
            .any(|(k, v)| k == "GROK_HOME" && v == Some(paths.managed_grok_home().as_os_str()))
    );

    // Original ~/.grok/auth.json cursor::session was never touched.
    let orig_after: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&default_auth_path).unwrap()).unwrap();
    assert_eq!(orig_after, cursor_auth);
}

#[test]
fn unified_empty_auth_file_refuses_to_overwrite_nonempty_user_content() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths {
        root: root.clone(),
        home: home.clone(),
        grok_home: home.join(".grok"),
    };

    // First call creates {}\n cleanly; second call reuses it.
    let created = paths.ensure_unified_empty_auth_file().unwrap();
    assert_eq!(std::fs::read_to_string(&created).unwrap(), "{}\n");
    assert_eq!(paths.ensure_unified_empty_auth_file().unwrap(), created);

    // Non-empty file (e.g. containing credentials) is refused and preserved untouched.
    let secret = r#"{"cursor::session":{"key":"keep-this-credential"}}"#;
    std::fs::write(&created, secret).unwrap();
    let err = paths
        .ensure_unified_empty_auth_file()
        .unwrap_err()
        .to_string();
    assert!(err.contains("non-empty"), "{err}");
    assert_eq!(std::fs::read_to_string(&created).unwrap(), secret);

    // Logout on an already-logged-out root does NOT delete non-empty unified-auth.json.
    logout(&paths).unwrap();
    assert_eq!(std::fs::read_to_string(&created).unwrap(), secret);
}

#[cfg(unix)]
#[test]
fn install_managed_classic_grok_downloads_verifies_and_rejects_unified() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let asset = classic_grok_asset_name("1.0.122").unwrap();
    let serve_once = |body: &'static [u8]| -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let asset_path = format!("/{asset}");
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req = [0u8; 1024];
                let n = stream.read(&mut req).unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..n]);
                let first = head.lines().next().unwrap_or("");
                let resp_body: &[u8] = if first.starts_with("GET /stable ") {
                    b"1.0.122\n"
                } else if first.starts_with(&format!("GET {asset_path} ")) {
                    body
                } else {
                    let _ =
                        stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                    continue;
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(resp_body);
            }
        });
        (format!("http://{addr}"), handle)
    };

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths {
        root: root.clone(),
        home: home.clone(),
        grok_home: home.join(".grok"),
    };
    let cfg = crate::AppConfig {
        version: 2,
        listen: "127.0.0.1:19908".to_string(),
        base_url: "https://gw.example.com".to_string(),
        api_key: String::new(),
        ca_cert_path: String::new(),
        ca_key_path: String::new(),
        chatgpt_chat_passthrough: true,
        desktop_browser_use: true,
        upstream_proxy: None,
        providers: Default::default(),
    };

    // Reject a [unified] binary if the feed mistakenly served one.
    let (bad_base, bad_srv) = serve_once(b"#!/bin/sh\necho 'grok 2.0.31 [unified]'\n");
    let err = install_managed_classic_grok(&paths, &cfg, Some(&bad_base))
        .unwrap_err()
        .to_string();
    let _ = bad_srv.join();
    assert!(err.contains("[unified]"), "{err}");
    assert!(!paths.managed_grok_bin().exists());

    // Accept and install a valid classic binary, then reuse without hitting network.
    let (ok_base, ok_srv) = serve_once(b"#!/bin/sh\necho 'grok 1.0.122 (mock)'\n");
    let (installed, ver) = install_managed_classic_grok(&paths, &cfg, Some(&ok_base)).unwrap();
    let _ = ok_srv.join();
    assert_eq!(installed, paths.managed_grok_bin());
    assert_eq!(ver, "grok 1.0.122 (mock)");

    // Second call reuses existing binary even with an unreachable URL.
    let (reused, reused_ver) =
        install_managed_classic_grok(&paths, &cfg, Some("http://127.0.0.1:1")).unwrap();
    assert_eq!(reused, installed);
    assert_eq!(reused_ver, "grok 1.0.122 (mock)");

    // Uninstall plan removes managed grok-cli & grok-home cleanly.
    assert!(gw_store::has_any_grok_state(&root));
}

#[test]
fn validate_grok_redirect_url_rejects_downgrade_and_non_loopback_http() {
    let https_cdn = url::Url::parse("https://cdn.x.ai/grok-1.0.122?sig=abc").unwrap();
    assert!(validate_grok_redirect_url(&https_cdn, true).is_ok());

    let downgrade = url::Url::parse("http://127.0.0.1:8080/grok").unwrap();
    let err = validate_grok_redirect_url(&downgrade, true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("downgrade"), "{err}");

    let remote_http = url::Url::parse("http://example.com/grok").unwrap();
    assert!(validate_grok_redirect_url(&remote_http, false).is_err());

    let with_creds = url::Url::parse("https://user:pass@cdn.x.ai/grok").unwrap();
    assert!(validate_grok_redirect_url(&with_creds, true).is_err());

    let loopback_http = url::Url::parse("http://127.0.0.1:9000/grok").unwrap();
    assert!(validate_grok_redirect_url(&loopback_http, false).is_ok());
}

#[cfg(unix)]
#[test]
fn probe_strips_shims_increments_depth_and_prefers_verified_candidates_over_broken() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let home = tmp.path().join("home");
    let bad_bin_dir = tmp.path().join("bad-bin");
    let good_bin_dir = tmp.path().join("good-bin");
    let shims = root.join(crate::agy_cli::SHIMS_DIR);
    std::fs::create_dir_all(&shims).unwrap();
    std::fs::create_dir_all(&bad_bin_dir).unwrap();
    std::fs::create_dir_all(&good_bin_dir).unwrap();
    std::fs::create_dir_all(&home).unwrap();

    // Depth guard refuses to spawn once MAX_DEPTH is reached.
    let probe_echo = good_bin_dir.join("probe-echo");
    std::fs::write(
        &probe_echo,
        format!(
            "#!/bin/sh\necho \"grok 1.0.122 depth=${{{}}} path=$PATH\"\n",
            depth_variable()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&probe_echo, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        probe_grok_binary_with_env(&probe_echo, None, MAX_DEPTH),
        GrokBinaryKind::Unknown
    );
    let clean = std::env::join_paths([
        good_bin_dir.as_path(),
        Path::new("/usr/bin"),
        Path::new("/bin"),
    ])
    .unwrap();
    match probe_grok_binary_with_env(&probe_echo, Some(&clean), 1) {
        GrokBinaryKind::Classic(line) => {
            assert!(line.contains("depth=2"), "{line}");
            assert!(!line.contains(&shims.display().to_string()), "{line}");
        }
        other => panic!("expected Classic, got {other:?}"),
    }

    // Earlier broken wrapper (exits non-zero) must NOT mask a later verified classic binary.
    let broken_grok = bad_bin_dir.join("grok");
    std::fs::write(&broken_grok, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&broken_grok, std::fs::Permissions::from_mode(0o755)).unwrap();

    let real_classic = good_bin_dir.join("grok");
    std::fs::write(&real_classic, "#!/bin/sh\necho 'grok 1.0.122 (real)'\n").unwrap();
    std::fs::set_permissions(&real_classic, std::fs::Permissions::from_mode(0o755)).unwrap();

    let paths = Paths {
        root: root.clone(),
        home: home.clone(),
        grok_home: home.join(".grok"),
    };
    let search = std::env::join_paths([&shims, &bad_bin_dir, &good_bin_dir]).unwrap();
    match resolve_grok_binary(&paths, &search) {
        GrokBinaryResolution::SystemClassic { path, version } => {
            assert_eq!(path, real_classic);
            assert_eq!(version, "grok 1.0.122 (real)");
        }
        other => panic!("expected SystemClassic(real_classic), got {other:?}"),
    }

    // Earlier broken wrapper must also NOT mask a later [unified] binary.
    std::fs::write(
        &real_classic,
        "#!/bin/sh\necho 'grok 2.0.31 (6601fc1d2a9d) [unified]'\n",
    )
    .unwrap();
    match resolve_grok_binary(&paths, &search) {
        GrokBinaryResolution::SystemUnified { path, .. } => assert_eq!(path, real_classic),
        other => panic!("expected SystemUnified, got {other:?}"),
    }

    // Wrapper that prints its version and spawns a background child inheriting stdout
    // returns immediately without stalling on EOF.
    let bg_wrapper = good_bin_dir.join("bg-grok");
    std::fs::write(
        &bg_wrapper,
        "#!/bin/sh\n(sleep 5) &\necho 'grok 1.0.122 (bg)'\n",
    )
    .unwrap();
    std::fs::set_permissions(&bg_wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let started = Instant::now();
    assert_eq!(
        probe_grok_binary_with_env(&bg_wrapper, Some(&clean), 0),
        GrokBinaryKind::Classic("grok 1.0.122 (bg)".to_string())
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "probe stalled on background stdout holder: {:?}",
        started.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn install_managed_classic_grok_rejects_oversized_stable_channel_and_bad_redirects() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths {
        root,
        home: home.clone(),
        grok_home: home.join(".grok"),
    };
    let cfg = crate::AppConfig {
        version: 2,
        listen: "127.0.0.1:19908".to_string(),
        base_url: "https://gw.example.com".to_string(),
        api_key: String::new(),
        ca_cert_path: String::new(),
        ca_key_path: String::new(),
        chatgpt_chat_passthrough: true,
        desktop_browser_use: true,
        upstream_proxy: None,
        providers: Default::default(),
    };

    // 1) Oversized chunked /stable body without Content-Length is aborted while streaming.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            let big = "a".repeat(256);
            let _ = stream.write_all(format!("{:x}\r\n{big}\r\n0\r\n\r\n", big.len()).as_bytes());
        }
    });
    let err = install_managed_classic_grok(&paths, &cfg, Some(&format!("http://{addr}")))
        .unwrap_err()
        .to_string();
    let _ = srv.join();
    assert!(err.contains("unexpected response size"), "{err}");

    // 2) Redirect to non-loopback plain HTTP is refused.
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener2.accept() {
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req);
            let _ = stream.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://example.com/stable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let err2 = install_managed_classic_grok(&paths, &cfg, Some(&format!("http://{addr2}")))
        .unwrap_err()
        .to_string();
    let _ = srv2.join();
    assert!(err2.contains("loopback"), "{err2}");
}
