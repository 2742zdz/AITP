use super::*;
use crate::agy_credentials::{Credential, PendingCredential};

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|arg| arg.to_string()).collect()
}

#[test]
fn commands_parse() {
    // Cli::Single refuses Broker `login` and points to `init-antigravity`.
    let err = parse_with_cli(&args(&["login"]), crate::product_policy::Cli::Single)
        .unwrap_err()
        .to_string();
    assert!(err.contains("init-antigravity"), "{err}");
    // Cli::Multi parses Broker `login`.
    assert_eq!(
        parse_with_cli(&args(&["login"]), crate::product_policy::Cli::Multi).unwrap(),
        AgyCommand::Login {
            no_browser: false,
            replace: false
        }
    );
    assert_eq!(
        parse_with_cli(
            &args(&["login", "--replace", "--no-browser"]),
            crate::product_policy::Cli::Multi
        )
        .unwrap(),
        AgyCommand::Login {
            no_browser: true,
            replace: true
        }
    );
    assert!(
        parse_with_cli(
            &args(&["login", "--force"]),
            crate::product_policy::Cli::Multi
        )
        .is_err()
    );
    assert_eq!(parse(&args(&["logout"])).unwrap(), AgyCommand::Logout);
    assert_eq!(parse(&args(&["status"])).unwrap(), AgyCommand::Status);
    assert!(parse(&args(&["status", "x"])).is_err());
    assert!(parse(&args(&["logout", "--all"])).is_err());
    // Everything else is agy's.
    assert_eq!(parse(&args(&[])).unwrap(), AgyCommand::Run(vec![]));
    assert_eq!(
        parse(&args(&["-p", "hi"])).unwrap(),
        AgyCommand::Run(args(&["-p", "hi"]))
    );
    assert_eq!(
        parse(&args(&["--", "login"])).unwrap(),
        AgyCommand::Run(args(&["login"]))
    );
    assert!(AgyCommand::Logout.writes_private_state());
    assert!(!AgyCommand::Status.writes_private_state());
    assert!(!AgyCommand::Run(vec![]).writes_private_state());
}

#[test]
fn the_entry_keeps_sign_in_for_this_program() {
    // On both Unix and Windows, managed subcommand refusal enforces login/logout
    // ownership while preserving login --status, status, and `-- x` (`B9`).
    assert!(refuse_managed_agy_subcommand(&args(&["login"]), true).is_err());
    assert!(refuse_managed_agy_subcommand(&args(&["login"]), false).is_err());
    assert!(refuse_managed_agy_subcommand(&args(&["login", "--no-browser"]), true).is_err());
    assert!(refuse_managed_agy_subcommand(&args(&["logout"]), true).is_err());
    refuse_managed_agy_subcommand(&args(&["login", "--status"]), true).unwrap();
    refuse_managed_agy_subcommand(&args(&["status"]), true).unwrap();
    refuse_managed_agy_subcommand(&args(&["--", "x"]), true).unwrap();

    #[cfg(not(windows))]
    {
        assert!(parse_entry(&args(&["login"])).is_err());
        assert!(parse_entry(&args(&["login", "--no-browser"])).is_err());
        assert!(parse_entry(&args(&["logout"])).is_err());
    }
    #[cfg(windows)]
    {
        // Windows forwards through `prepare_entry` to `<program> agy -- <args>`
        // where `launch` enforces `refuse_managed_agy_subcommand` with resolved mode.
        assert_eq!(
            parse_entry(&args(&["login"])).unwrap(),
            AgyCommand::Run(args(&["login"]))
        );
    }
    assert_eq!(
        parse_entry(&args(&["login", "--status"])).unwrap(),
        AgyCommand::Run(args(&["login", "--status"]))
    );
    // `status` and `--` are agy's own here.
    assert_eq!(
        parse_entry(&args(&["status"])).unwrap(),
        AgyCommand::Run(args(&["status"]))
    );
    assert_eq!(
        parse_entry(&args(&["--", "x"])).unwrap(),
        AgyCommand::Run(args(&["--", "x"]))
    );
}

fn recorded(active: &str, pending: Option<&str>) -> CredentialFile {
    let mut file = CredentialFile::empty();
    file.active = Some(Credential {
        refresh_token: "1//real".into(),
        placeholder: active.into(),
        created_at: "2026-12-17T00:00:00Z".into(),
    });
    file.pending = pending.map(|pending| PendingCredential {
        login_id: "id".into(),
        refresh_token: "1//pending".into(),
        placeholder: pending.into(),
        created_at: "2026-12-17T00:00:00Z".into(),
    });
    file
}

/// Only a placeholder this root recorded (and of the generated shape)
/// proves the file is this root's: a forged or another home's one never.
#[test]
fn only_recorded_placeholders_are_this_roots() {
    let placeholder = creds::new_placeholder();
    assert!(creds::is_placeholder_shape(&placeholder));
    for other in [
        "1//0gREALGOOGLEREFRESHTOKEN",
        "",
        &format!("{placeholder}x"),
        &placeholder[..placeholder.len() - 1],
        &placeholder.replace("-agy-", "-agz-"),
        &format!("x{placeholder}"),
    ] {
        assert!(!creds::is_placeholder_shape(other), "{other}");
    }
    let mut bad = placeholder.clone();
    bad.pop();
    bad.push('+');
    assert!(!creds::is_placeholder_shape(&bad));
    // The shape alone (another home, forged, no record) is not enough.
    assert!(!is_recorded_placeholder(&placeholder, None));
    let pending = creds::new_placeholder();
    let file = recorded(&placeholder, Some(&pending));
    assert!(is_recorded_placeholder(&placeholder, Some(&file)));
    assert!(is_recorded_placeholder(&pending, Some(&file)));
    assert!(!is_recorded_placeholder(
        &creds::new_placeholder(),
        Some(&file)
    ));
    // A record that is not of the generated shape (damaged) proves nothing.
    let damaged = recorded("1//0gREALGOOGLEREFRESHTOKEN", None);
    assert!(!is_recorded_placeholder(
        "1//0gREALGOOGLEREFRESHTOKEN",
        Some(&damaged)
    ));
    assert!(!is_recorded_placeholder("1//real", Some(&file)));
}

fn write_token(path: &Path, refresh_token: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let body = serde_json::json!({
        "token": {
            "access_token": "ya29.x",
            "token_type": "Bearer",
            "refresh_token": refresh_token,
            "expiry": "2026-12-17T00:00:00Z"
        },
        "auth_method": "oauth",
        "unified": true
    });
    std::fs::write(path, serde_json::to_vec(&body).unwrap()).unwrap();
}

#[test]
fn agy_token_files_are_read_strictly() {
    let dir = tempfile::tempdir().unwrap();
    let path = agy_token_path(dir.path());
    assert_eq!(read_agy_token(&path), AgyToken::Missing);
    write_token(&path, "abc");
    assert_eq!(read_agy_token(&path), AgyToken::RefreshToken("abc".into()));
    std::fs::write(&path, b"not json").unwrap();
    assert!(matches!(read_agy_token(&path), AgyToken::Unusable(_)));
    std::fs::write(&path, br#"{"token":{"refresh_token":""}}"#).unwrap();
    assert!(matches!(read_agy_token(&path), AgyToken::Unusable(_)));
    std::fs::write(&path, vec![b' '; AGY_TOKEN_MAX + 1]).unwrap();
    assert!(matches!(read_agy_token(&path), AgyToken::Unusable(_)));
    // A key given twice is refused (the last one would otherwise win).
    std::fs::write(
        &path,
        br#"{"token":{"refresh_token":"1//native","refresh_token":"aitp-agy-x"}}"#,
    )
    .unwrap();
    assert!(matches!(read_agy_token(&path), AgyToken::Unusable(_)));
    std::fs::write(
        &path,
        br#"{"token":{"refresh_token":"1//native"},"token":{"refresh_token":"x"}}"#,
    )
    .unwrap();
    assert!(matches!(read_agy_token(&path), AgyToken::Unusable(_)));
    std::fs::create_dir_all(dir.path().join("d")).unwrap();
    assert_eq!(read_agy_token(&dir.path().join("d")), AgyToken::NotRegular);
    #[cfg(unix)]
    {
        let real = dir.path().join("real");
        write_token(&real, "abc");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert_eq!(read_agy_token(&path), AgyToken::NotRegular);
    }
}

#[test]
fn logout_removes_only_a_placeholder_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let path = agy_token_path(dir.path());
    let session = agy_session_path(&path);
    let ours = creds::new_placeholder();
    let file = recorded(&ours, None);
    // agy's own sign-in: kept, marker too.
    write_token(&path, "1//0gREAL");
    std::fs::write(&session, b"").unwrap();
    remove_agy_files_if_ours(&path, &root, Some(&file), None).unwrap();
    assert!(path.exists() && session.exists());
    // Unreadable: kept.
    std::fs::write(&path, b"{").unwrap();
    remove_agy_files_if_ours(&path, &root, Some(&file), None).unwrap();
    assert!(path.exists() && session.exists());
    // Another home's placeholder (or a forged one): kept.
    write_token(&path, &creds::new_placeholder());
    remove_agy_files_if_ours(&path, &root, Some(&file), None).unwrap();
    assert!(path.exists() && session.exists());
    // No record at all: kept.
    write_token(&path, &ours);
    remove_agy_files_if_ours(&path, &root, None, None).unwrap();
    assert!(path.exists() && session.exists());
    // This root's placeholder: both go, nothing set aside is left.
    remove_agy_files_if_ours(&path, &root, Some(&file), None).unwrap();
    assert!(!path.exists() && !session.exists());
    assert_eq!(
        std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
        0
    );
    // A session marker that is not a regular file stays.
    write_token(&path, &ours);
    std::fs::create_dir_all(&session).unwrap();
    remove_agy_files_if_ours(&path, &root, Some(&file), None).unwrap();
    assert!(!path.exists() && session.is_dir());
    // Nothing there: no error.
    remove_agy_files_if_ours(&path, &root, Some(&file), None).unwrap();
    // An unowned empty marker (no durable logout-pending marker): KEPT (`B8`).
    std::fs::remove_dir(&session).unwrap();
    std::fs::write(&session, b"").unwrap();
    remove_agy_files_if_ours(&path, &root, Some(&file), None).unwrap();
    assert!(session.exists());
    // With a durable logout-pending marker for THIS root: removed on retry.
    write_logout_pending_marker(&path, &root).unwrap();
    remove_agy_files_if_ours(&path, &root, Some(&file), None).unwrap();
    assert!(!session.exists());
    assert!(!logout_pending_marker_path(&path).exists());
    std::fs::write(&session, b"x").unwrap();
    remove_agy_files_if_ours(&path, &root, Some(&file), None).unwrap();
    assert!(session.exists());
}

#[test]
fn only_proxies_at_this_programs_listeners_are_dropped() {
    let own: Vec<SocketAddr> = vec![
        "127.0.0.1:4555".parse().unwrap(),
        "127.0.0.1:8080".parse().unwrap(),
    ];
    for value in [
        "http://127.0.0.1:4555",
        "http://localhost:8080/",
        "127.0.0.1:4555",
        "http://user:pw@127.0.0.1:4555",
        "http://[::1]:8080",
        "socks5://0.0.0.0:4555",
    ] {
        assert!(points_at(value, &own), "{value}");
    }
    for value in [
        "http://127.0.0.1:3128",
        "http://proxy.corp:4555",
        "http://10.0.0.1:8080",
        "",
        "http://127.0.0.1",
    ] {
        assert!(!points_at(value, &own), "{value}");
    }
}

#[test]
fn the_agy_child_gets_only_this_programs_route() {
    let endpoint: SocketAddr = "127.0.0.1:4555".parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let shims = dir.path().join("root").join(SHIMS_DIR);
    std::fs::create_dir_all(&shims).unwrap();
    let search = std::env::join_paths([shims.clone(), PathBuf::from("/usr/bin")]).unwrap();
    let (remove, set) = child_environment(endpoint, "/ca.pem", &search, &shims, 0);
    for name in [
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "AGY_ADC_AUTH",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "HTTPS_PROXY",
        "https_proxy",
        "NO_PROXY",
        "AGY_CA_CERT",
    ] {
        assert!(remove.contains(&name), "{name}");
    }
    let value = |name: &str| {
        set.iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.to_string_lossy().into_owned())
    };
    for name in PROXY_ENV {
        assert_eq!(value(name).as_deref(), Some("http://127.0.0.1:4555"));
    }
    assert_eq!(
        value("NO_PROXY").as_deref(),
        Some(crate::claude_launcher::LOCAL_NO_PROXY)
    );
    assert_eq!(value("AGY_CA_CERT").as_deref(), Some("/ca.pem"));
    assert_eq!(
        value("AGY_CLI_FORCE_FILE_TOKEN_STORAGE").as_deref(),
        Some("1")
    );
    assert_eq!(value(&depth_variable()).as_deref(), Some("1"));
    // The entry is not on the child's PATH; SSL_CERT_FILE is not touched.
    assert_eq!(value("PATH").as_deref(), Some("/usr/bin"));
    assert!(value("SSL_CERT_FILE").is_none());
    assert!(!remove.contains(&"SSL_CERT_FILE"));
}

#[cfg(unix)]
fn executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn the_official_agy_is_found_past_the_entry() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let shims = dir.path().join("root").join(SHIMS_DIR);
    let exe = std::env::current_exe().unwrap();
    std::fs::create_dir_all(&shims).unwrap();
    std::os::unix::fs::symlink(&exe, shims.join("agy")).unwrap();
    // Another link to this program (an entry of another root).
    let other = dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::os::unix::fs::symlink(&exe, other.join("agy")).unwrap();
    // A copy marked as an entry.
    let marked = dir.path().join("marked");
    executable(&marked.join("agy"));
    std::fs::write(marked.join(SHIM_RECORD), b"{}").unwrap();
    // Not executable.
    let plain = dir.path().join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    std::fs::write(plain.join("agy"), b"").unwrap();
    let real = dir.path().join("real");
    executable(&real.join("agy"));
    let search = std::env::join_paths([&shims, &other, &marked, &plain, &real]).unwrap();
    assert_eq!(
        find_real_agy(&search, &home, &shims),
        Some(real.join("agy"))
    );
    // Not on PATH: the official install location.
    let search = std::env::join_paths([&shims, &other]).unwrap();
    assert_eq!(find_real_agy(&search, &home, &shims), None);
    executable(&home.join(".local/bin/agy"));
    assert_eq!(
        find_real_agy(&search, &home, &shims),
        Some(home.join(".local/bin/agy"))
    );
}

#[test]
fn shell_blocks_are_added_once_and_only_as_written() {
    let shims = Path::new("/home/u/.aitp/shims");
    let block = render_shell_block(shims);
    let ours = Some((block.as_str(), false));
    // Added to an empty file, and after text without a final newline (the
    // added line break is recorded and goes again with the block).
    assert_eq!(
        edit_shell_text("", &block, None).unwrap(),
        Some((block.clone(), false))
    );
    let text = "export A=1";
    let (added, newline) = edit_shell_text(text, &block, None).unwrap().unwrap();
    assert!(newline);
    assert_eq!(added, format!("export A=1\n{block}"));
    assert_eq!(
        remove_shell_block(&added, Some((&block, true)), &block).unwrap(),
        Some(text.to_string())
    );
    // Run again: unchanged.
    assert_eq!(edit_shell_text(&added, &block, None).unwrap(), None);
    let with_tail = format!("{added}alias x=y\n");
    // Text after the block: the line break stays (it separates them now).
    assert_eq!(
        remove_shell_block(&with_tail, Some((&block, true)), &block).unwrap(),
        Some("export A=1\nalias x=y\n".into())
    );
    // Rewritten in place only when it is the recorded block (its line
    // break record is kept).
    let moved = render_shell_block(Path::new("/srv/aitp/shims"));
    assert!(edit_shell_text(&with_tail, &moved, None).is_err());
    let (replaced, newline) = edit_shell_text(&with_tail, &moved, Some((&block, true)))
        .unwrap()
        .unwrap();
    assert!(newline);
    assert_eq!(replaced, format!("export A=1\n{moved}alias x=y\n"));
    // Another home's block is neither rewritten nor removed.
    assert!(remove_shell_block(&replaced, ours, &block).is_err());
    assert!(remove_shell_block(&replaced, None, &block).is_err());
    // A block changed by hand (both directories too) stays.
    let edited = with_tail.replace("/home/u/.aitp/shims", "/home/u/tools");
    assert!(edit_shell_text(&edited, &block, ours).is_err());
    assert!(remove_shell_block(&edited, ours, &block).is_err());
    assert!(remove_shell_block(&edited, None, &block).is_err());
    // Removal: the recorded block, or without a record the one this root
    // would write; the rest stays byte for byte.
    assert_eq!(
        remove_shell_block(&with_tail, ours, &block).unwrap(),
        Some("export A=1\nalias x=y\n".into())
    );
    assert_eq!(
        remove_shell_block(&with_tail, None, &block).unwrap(),
        Some("export A=1\nalias x=y\n".into())
    );
    assert_eq!(
        remove_shell_block("export A=1\n", None, &block).unwrap(),
        None
    );
    // Windows line endings: not edited.
    assert!(edit_shell_text("export A=1\r\n", &block, None).is_err());
    // Damaged markers: refused.
    let (start, end) = markers();
    for damaged in [
        format!("{start}\n"),
        format!("{end}\n{start}\n"),
        format!("{block}{block}"),
        format!("x\n{end}\n"),
        format!("x{block}"),
        block.replace(&end, &format!("{end} x")),
        format!("# >>> {} agy entry\n", BRAND.binary_name),
    ] {
        assert!(
            edit_shell_text(&damaged, &block, ours).is_err(),
            "{damaged}"
        );
        assert!(
            remove_shell_block(&damaged, ours, &block).is_err(),
            "{damaged}"
        );
    }
}

#[cfg(unix)]
#[test]
fn the_shell_block_puts_the_entry_first_once() {
    let dir = tempfile::tempdir().unwrap();
    let shims = dir.path().join("it's a dir").join(SHIMS_DIR);
    let rc = dir.path().join("rc");
    std::fs::write(&rc, render_shell_block(&shims)).unwrap();
    let path_after = |path: String| {
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(r#". "$1"; . "$1"; printf %s "$PATH""#)
            .arg("sh")
            .arg(&rc)
            .env("PATH", path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let shims = shims.display().to_string();
    assert_eq!(
        path_after("/usr/bin:/bin".into()),
        format!("{shims}:/usr/bin:/bin")
    );
    // Already first: unchanged.
    assert_eq!(
        path_after(format!("{shims}:/usr/bin")),
        format!("{shims}:/usr/bin")
    );
    assert_eq!(path_after(shims.clone()), shims);
    // Further back: put in front all the same.
    assert_eq!(
        path_after(format!("/usr/bin:{shims}")),
        format!("{shims}:/usr/bin:{shims}")
    );
}

#[cfg(unix)]
#[test]
fn shell_files_are_edited_in_place_never_through_links() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let shims = dir.path().join(SHIMS_DIR);
    let apply = |path: &Path, create: bool| {
        let plan = plan_shell_block(path, &shims, None, create).unwrap();
        if let ShellPlan::Write {
            text,
            next,
            mode,
            create,
            ..
        } = &plan
        {
            commit_shell_block(path, text, next, *mode, *create).unwrap();
        }
        plan
    };
    // A login profile that does not exist is skipped; an rc file is created.
    let profile = dir.path().join(".profile");
    assert!(matches!(apply(&profile, false), ShellPlan::Skipped));
    let bashrc = dir.path().join(".bashrc");
    assert!(matches!(apply(&bashrc, true), ShellPlan::Write { .. }));
    // The mode is kept.
    std::fs::write(&profile, "umask 022\n").unwrap();
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(apply(&profile, false), ShellPlan::Write { .. }));
    let meta = std::fs::metadata(&profile).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert!(
        std::fs::read_to_string(&profile)
            .unwrap()
            .starts_with("umask 022\n# >>>")
    );
    assert!(matches!(apply(&profile, false), ShellPlan::Unchanged(_)));
    // Changed between the read and the write: not replaced.
    let ShellPlan::Write {
        text,
        next,
        mode,
        create,
        ..
    } = plan_shell_block(&dir.path().join(".zprofile"), &shims, None, true).unwrap()
    else {
        panic!("a new file is written");
    };
    std::fs::write(dir.path().join(".zprofile"), "mine\n").unwrap();
    assert!(commit_shell_block(&dir.path().join(".zprofile"), &text, &next, mode, create).is_err());
    assert_eq!(
        std::fs::read_to_string(dir.path().join(".zprofile")).unwrap(),
        "mine\n"
    );
    // A symbolic link is not followed.
    let zshrc = dir.path().join(".zshrc");
    std::os::unix::fs::symlink(&bashrc, &zshrc).unwrap();
    let before = std::fs::read(&bashrc).unwrap();
    assert!(matches!(apply(&zshrc, true), ShellPlan::Refused(_)));
    assert_eq!(std::fs::read(&bashrc).unwrap(), before);
}

#[test]
fn shell_files_follow_the_login_shell() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let paths = |shell: &str| {
        shell_files(shell, home)
            .into_iter()
            .map(|file| (file.path, file.create))
            .collect::<Vec<_>>()
    };
    assert_eq!(paths("/bin/bash"), vec![(home.join(".bashrc"), true)]);
    std::fs::write(home.join(".profile"), "").unwrap();
    assert_eq!(
        paths("/usr/bin/bash"),
        vec![(home.join(".bashrc"), true), (home.join(".profile"), false)]
    );
    std::fs::write(home.join(".bash_profile"), "").unwrap();
    assert_eq!(
        paths("bash"),
        vec![
            (home.join(".bashrc"), true),
            (home.join(".bash_profile"), false)
        ]
    );
    assert_eq!(paths("/bin/sh"), vec![(home.join(".profile"), false)]);
    assert_eq!(paths(""), vec![(home.join(".profile"), false)]);
    let zsh = paths("/bin/zsh");
    assert_eq!(zsh.len(), 1);
    assert!(zsh[0].0.ends_with(".zshrc") && zsh[0].1);
}

#[test]
fn probe_refuses_what_is_not_this_programs_agy_listener() {
    use std::io::{Read, Write};
    let ca = {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).unwrap().pem()
    };
    // Refuses the CONNECT.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0_u8; 512];
        let _ = stream.read(&mut buffer);
        stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
    });
    assert!(probe(address, &ca).is_err());
    server.join().unwrap();
    // Accepts it, then no TLS.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0_u8; 512];
        let _ = stream.read(&mut buffer);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nnot tls at all\r\n")
            .unwrap();
    });
    assert!(probe(address, &ca).is_err());
    server.join().unwrap();
    // Nothing listening.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    assert!(probe(address, &ca).is_err());
}

/// A login that did not finish closes its window and drops its pending
/// credential; the active one stays, a newer login is not touched.
#[test]
fn a_failed_login_closes_only_its_window() {
    let dir = tempfile::tempdir().unwrap();
    let store = CredentialStore::new(dir.path().to_path_buf());
    let first = creds::arm_login(&store).unwrap();
    let (placeholder, _) = creds::record_pending(&store, &first, "1//first").unwrap();
    creds::promote(&store, &first, &placeholder.unwrap(), true).unwrap();
    let second = creds::arm_login(&store).unwrap();
    creds::record_pending(&store, &second, "1//second").unwrap();
    // Another login's id: nothing changes.
    creds::cancel_login(&store, &first).unwrap();
    let file = store.load().unwrap().unwrap();
    assert!(file.pending.is_some() && file.pending_login.is_some());
    let pending = file.pending.unwrap().placeholder;
    creds::cancel_login(&store, &second).unwrap();
    let file = store.load().unwrap().unwrap();
    assert!(file.pending.is_none() && file.pending_login.is_none());
    assert_eq!(file.state, CredState::Active);
    // agy may hold the dropped placeholder: still this root's.
    assert!(is_recorded_placeholder(&pending, Some(&file)));
    assert_eq!(file.active.unwrap().refresh_token, "1//first");
}

/// Retired placeholders: from a dropped pending login, a cancelled one and
/// a logout; at most [`creds::MAX_RETIRED`], the newest kept; never a
/// sign-in.
#[test]
fn retired_placeholders_stay_this_roots() {
    let dir = tempfile::tempdir().unwrap();
    let store = CredentialStore::new(dir.path().to_path_buf());
    let mut seen = Vec::new();
    for round in 0..(creds::MAX_RETIRED + 3) {
        let login = creds::arm_login(&store).unwrap();
        let (placeholder, _) = creds::record_pending(&store, &login, "1//x").unwrap();
        let placeholder = placeholder.unwrap();
        if round % 2 == 0 {
            // Left pending: the next arm drops (and retires) it.
            seen.push(placeholder);
            continue;
        }
        creds::promote(&store, &login, &placeholder, true).unwrap();
        creds::forget(&store).unwrap();
        seen.push(placeholder);
    }
    creds::forget(&store).unwrap();
    let file = store.load().unwrap().unwrap();
    assert!(file.active.is_none() && file.pending.is_none());
    assert_eq!(file.retired.len(), creds::MAX_RETIRED);
    for (index, placeholder) in seen.iter().enumerate() {
        assert_eq!(
            is_recorded_placeholder(placeholder, Some(&file)),
            index >= seen.len() - creds::MAX_RETIRED,
            "{index}"
        );
    }
    // Damaged records are refused as a whole.
    let mut bad = file.clone();
    bad.retired.push("1//real".into());
    let bytes = serde_json::to_vec(&bad).unwrap();
    std::fs::write(store.path(), bytes).unwrap();
    assert!(store.load().is_err());
}

fn sandbox_paths(dir: &Path) -> Paths {
    let root = dir.join("root");
    crate::private_file::create_state_dir(&root).unwrap();
    Paths {
        root,
        home: dir.join("home"),
    }
}

/// A stand-in for `agy login`: once the login window is armed, records a
/// pending credential (as the proxy does on the code exchange) and lets
/// the script write it to agy's file; `exit` and `session` shape how the
/// script ends.
#[cfg(unix)]
fn fake_agy_login(
    paths: &Paths,
    exit: u8,
    session: bool,
) -> (std::process::Command, std::thread::JoinHandle<String>) {
    fake_agy_login_with_handshake(paths, exit, session, None)
}

#[cfg(unix)]
fn fake_agy_login_with_handshake(
    paths: &Paths,
    exit: u8,
    session: bool,
    handshake: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
) -> (std::process::Command, std::thread::JoinHandle<String>) {
    let handoff = paths.root.join("placeholder.txt");
    let script = r#"i=0
while [ ! -s "$HANDOFF" ]; do i=$((i+1)); [ $i -gt 400 ] && exit 9; sleep 0.05; done
mkdir -p "$(dirname "$TOKEN")"
printf '{"token":{"access_token":"a","token_type":"Bearer","refresh_token":"%s","expiry":"2026-01-01T00:00:00Z"},"auth_method":"consumer","unified":true}' "$(cat "$HANDOFF")" > "$TOKEN"
[ "$SESSION" = 1 ] && : > "$TOKEN-session"
exit "$CODE""#;
    let mut command = std::process::Command::new("sh");
    command
        .arg("-c")
        .arg(script)
        .env("HANDOFF", &handoff)
        .env("TOKEN", paths.agy_token())
        .env("SESSION", if session { "1" } else { "0" })
        .env("CODE", exit.to_string());
    let root = paths.root.clone();
    let proxy = std::thread::spawn(move || {
        let store = CredentialStore::new(root);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(window) = store.load().ok().flatten().and_then(|f| f.pending_login) {
                let (placeholder, _) =
                    creds::record_pending(&store, &window.login_id, "1//0gREAL").unwrap();
                let placeholder = placeholder.unwrap();
                if let Some((recorded_tx, armed_rx)) = handshake {
                    recorded_tx.send(()).unwrap();
                    armed_rx.recv().unwrap();
                }
                std::fs::write(&handoff, &placeholder).unwrap();
                return placeholder;
            }
            assert!(Instant::now() < deadline, "no login window");
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    (command, proxy)
}

/// agy wrote this login's placeholder, then the login failed (agy exited
/// with an error, left no session marker, or the promotion could not be
/// written): the placeholder in agy's file is still this root's; a plain
/// login may replace it and the logout removes it.
#[cfg(unix)]
#[test]
fn a_placeholder_left_by_a_failed_login_stays_this_roots() {
    for case in ["exit 1", "no session", "promotion fails"] {
        let dir = tempfile::tempdir().unwrap();
        let paths = sandbox_paths(dir.path());
        let store = paths.store();
        let (proxy, result) = if case == "promotion fails" {
            let (recorded_tx, recorded_rx) = std::sync::mpsc::channel();
            let (armed_tx, armed_rx) = std::sync::mpsc::channel();
            let (mut command, proxy) =
                fake_agy_login_with_handshake(&paths, 0, true, Some((recorded_tx, armed_rx)));
            // The promotion's write fails (and the cancel's with it).
            let result = {
                let store = &store;
                std::thread::scope(|scope| {
                    let waiter = scope.spawn(move || {
                        recorded_rx.recv().unwrap();
                        *store.fault.lock().unwrap() = Some(creds::WriteFault::BeforeRename);
                        armed_tx.send(()).unwrap();
                    });
                    let result = finish_login(&paths, store, &mut command);
                    waiter.join().unwrap();
                    result
                })
            };
            *store.fault.lock().unwrap() = None;
            (proxy, result)
        } else {
            let (mut command, proxy) = match case {
                "exit 1" => fake_agy_login(&paths, 1, true),
                _ => fake_agy_login(&paths, 0, false),
            };
            let result = finish_login(&paths, &store, &mut command);
            (proxy, result)
        };
        assert!(result.is_err(), "{case}");
        let placeholder = proxy.join().unwrap();
        assert_eq!(
            read_agy_token(&paths.agy_token()),
            AgyToken::RefreshToken(placeholder.clone()),
            "{case}"
        );
        let file = store.load().unwrap();
        assert!(
            is_recorded_placeholder(&placeholder, file.as_ref()),
            "{case}"
        );
        assert!(
            file.as_ref().is_none_or(|file| file.active.is_none()),
            "{case}"
        );
        may_replace_agy_token(&paths, file.as_ref(), None, false).unwrap();
        logout(&paths).unwrap();
        assert_eq!(
            read_agy_token(&paths.agy_token()),
            AgyToken::Missing,
            "{case}"
        );
        assert_eq!(
            read_session(&agy_session_path(&paths.agy_token())),
            Session::Missing,
            "{case}"
        );
    }
}

/// An interrupt from the terminal during `agy login` ends agy, not this
/// process: the login is cancelled afterwards.
#[cfg(unix)]
#[test]
fn an_interrupted_agy_login_is_cancelled() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let store = paths.store();
    // The terminal sends SIGINT to the whole foreground group: here to
    // this process (the parent) and to agy.
    let mut command = std::process::Command::new("sh");
    command.arg("-c").arg(
        "kill -INT $PPID; sleep 0.2; kill -QUIT $PPID; sleep 0.2; kill -INT $$; sleep 5; exit 0",
    );
    let result = finish_login(&paths, &store, &mut command);
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("did not finish"), "{error}");
    let file = store.load().unwrap().unwrap();
    assert!(file.pending_login.is_none() && file.pending.is_none());

    // An interrupt after agy exited, while the login is checked: this
    // process still settles it (an ended process would leave it open).
    static RAISED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    fn interrupt() {
        // SAFETY: raise has no preconditions.
        unsafe {
            libc::raise(libc::SIGINT);
            libc::raise(libc::SIGQUIT);
        }
        RAISED.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    *AFTER_AGY_LOGIN.lock().unwrap() = Some(interrupt);
    let mut command = std::process::Command::new("sh");
    command.arg("-c").arg("exit 1");
    assert!(finish_login(&paths, &store, &mut command).is_err());
    assert!(RAISED.load(std::sync::atomic::Ordering::SeqCst));
    let file = store.load().unwrap().unwrap();
    assert!(file.pending_login.is_none() && file.pending.is_none());
}

/// One `agy login`/`agy logout` at a time: another one fails at once.
#[cfg(unix)]
#[test]
fn agy_commands_take_turns() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let held = lock_command(&paths.root).unwrap();
    let started = Instant::now();
    let error = format!("{:#}", logout(&paths).unwrap_err());
    assert!(error.contains("in progress"), "{error}");
    assert!(lock_command(&paths.root).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    // The credential file was not touched.
    assert!(paths.store().load().unwrap().is_none());
    drop(held);
    logout(&paths).unwrap();
}

/// agy's session marker as this program knows it is an empty file;
/// anything else blocks a login (also with --replace) and is never
/// removed.
#[cfg(unix)]
#[test]
fn only_an_empty_session_marker_is_agys() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let token = paths.agy_token();
    let session = agy_session_path(&token);
    std::fs::create_dir_all(token.parent().unwrap()).unwrap();
    assert_eq!(read_session(&session), Session::Missing);
    std::fs::write(&session, b"").unwrap();
    assert_eq!(read_session(&session), Session::Empty);
    may_replace_agy_token(&paths, None, None, false).unwrap();
    for other in ["content", "dir", "link"] {
        let _ = std::fs::remove_file(&session);
        let _ = std::fs::remove_dir(&session);
        match other {
            "content" => std::fs::write(&session, b"x").unwrap(),
            "dir" => std::fs::create_dir(&session).unwrap(),
            _ => std::os::unix::fs::symlink("/dev/null", &session).unwrap(),
        }
        assert_eq!(read_session(&session), Session::Other, "{other}");
        assert!(
            may_replace_agy_token(&paths, None, None, true).is_err(),
            "{other}"
        );
        // The logout removes this root's placeholder but not the marker.
        let file = recorded(&creds::new_placeholder(), None);
        write_token(&token, &file.active.as_ref().unwrap().placeholder);
        remove_agy_files_if_ours(&token, &paths.root, Some(&file), None).unwrap();
        assert_eq!(read_agy_token(&token), AgyToken::Missing, "{other}");
        assert_eq!(read_session(&session), Session::Other, "{other}");
    }
}

#[test]
fn entry_leftovers_are_matched_exactly() {
    let id = "0123456789abcdef0123456789abcdef";
    assert!(is_entry_leftover(&format!(".agy.{id}.tmp")));
    assert!(is_entry_leftover(&format!(".agy-old-{id}.exe")));
    for name in [
        ".agy-old-notes",
        ".agy-old-backup.exe",
        ".agy.personal.tmp",
        &format!(".agy.{id}x.tmp"),
        &format!(".agy-old-{id}.exe.bak"),
        "agy",
    ] {
        assert!(!is_entry_leftover(name), "{name}");
    }
}

#[cfg(unix)]
#[test]
fn the_entry_never_replaces_what_this_program_did_not_make() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let shims = root.join(SHIMS_DIR);
    std::fs::create_dir_all(&shims).unwrap();
    assert_eq!(entry_owner(&shims), EntryOwner::Absent);
    // A program of the user's in the entry's place: kept.
    executable(&shims.join("agy"));
    assert_eq!(entry_owner(&shims), EntryOwner::Foreign);
    assert!(write_entry(&shims, &root).is_err());
    assert_eq!(std::fs::read(shims.join("agy")).unwrap(), b"#!/bin/sh\n");
    // A link to another program: kept as well.
    std::fs::remove_file(shims.join("agy")).unwrap();
    std::os::unix::fs::symlink("/bin/true", shims.join("agy")).unwrap();
    assert_eq!(entry_owner(&shims), EntryOwner::Foreign);
    assert!(write_entry(&shims, &root).is_err());
    assert_eq!(
        std::fs::read_link(shims.join("agy")).unwrap(),
        Path::new("/bin/true")
    );
    // A link to a program of this name (an older install): replaced.
    std::fs::remove_file(shims.join("agy")).unwrap();
    std::os::unix::fs::symlink(
        dir.path().join("old").join(BRAND.binary_name),
        shims.join("agy"),
    )
    .unwrap();
    assert_eq!(entry_owner(&shims), EntryOwner::Ours);
    assert!(write_entry(&shims, &root).unwrap());
    assert_eq!(entry_owner(&shims), EntryOwner::Ours);
    assert!(entry_is_current(&shims));
    assert!(!write_entry(&shims, &root).unwrap());
    // An entry directory reached through a link: not written through.
    let other = dir.path().join("other");
    let tools = dir.path().join("tools");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::create_dir_all(&tools).unwrap();
    std::os::unix::fs::symlink(&tools, other.join(SHIMS_DIR)).unwrap();
    assert!(write_entry(&other.join(SHIMS_DIR), &other).is_err());
    assert_eq!(std::fs::read_dir(&tools).unwrap().count(), 0);
}

/// Another program root's entry (another copy of this program) is not the
/// official agy and is not on the agy child's PATH.
#[cfg(unix)]
#[test]
fn other_roots_entries_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let shims = dir.path().join("root").join(SHIMS_DIR);
    std::fs::create_dir_all(&shims).unwrap();
    let other_root = dir.path().join("other");
    let other_shims = other_root.join(SHIMS_DIR);
    executable(&other_shims.join("agy"));
    std::fs::write(other_root.join(SHELL_STATE_FILE), b"{}").unwrap();
    let real = dir.path().join("real");
    executable(&real.join("agy"));
    let search = std::env::join_paths([&other_shims, &real]).unwrap();
    assert_eq!(
        find_real_agy(&search, &home, &shims),
        Some(real.join("agy"))
    );
    assert_eq!(
        path_without(&search, &shims),
        std::env::join_paths([&real]).unwrap()
    );
    // A directory merely called `shims` (no root state next to it) counts.
    let plain = dir.path().join("plain").join(SHIMS_DIR);
    executable(&plain.join("agy"));
    let search = std::env::join_paths([&plain, &real]).unwrap();
    assert_eq!(
        find_real_agy(&search, &home, &shims),
        Some(plain.join("agy"))
    );
}

/// The status line of the last token request: only for this sign-in, with
/// a plain hint for a failure.
#[test]
fn the_last_refresh_is_described_for_this_sign_in() {
    let outcome = |status, reason: &str, generation| {
        Some(creds::LastRefresh::new(
            "refresh_token",
            status,
            reason,
            Some(generation),
        ))
    };
    assert_eq!(describe_last_refresh(None, 1), "none since this sign-in");
    assert_eq!(
        describe_last_refresh(outcome(200, "ok", 1), 2),
        "none since this sign-in"
    );
    assert!(describe_last_refresh(outcome(200, "ok", 2), 2).ends_with("refresh succeeded"));
    let unknown = describe_last_refresh(outcome(502, "unknown_field", 2), 2);
    assert!(unknown.contains("failed (502 unknown_field)"), "{unknown}");
    assert!(unknown.contains("does not know"), "{unknown}");
    assert!(unknown.contains("The sign-in is kept"), "{unknown}");
    let refused = describe_last_refresh(outcome(400, "invalid_grant", 2), 2);
    assert!(refused.contains("agy login"), "{refused}");
    let busy = describe_last_refresh(outcome(503, "upstream_rate_limited", 2), 2);
    assert!(busy.contains("temporary"), "{busy}");
    for (reason, says) in [
        ("upstream_denied", "account or permission"),
        ("upstream_proxy_auth", "proxy"),
        ("upstream_5xx", "temporary"),
        ("upstream_network", "could not reach Google"),
        ("duplicate_field", "update"),
    ] {
        let line = describe_last_refresh(outcome(502, reason, 2), 2);
        assert!(line.contains(says), "{reason}: {line}");
    }
    // Refused before the credential was read: shown for any sign-in.
    let unread = Some(creds::LastRefresh::new("none", 502, "unknown_field", None));
    assert!(describe_last_refresh(unread, 7).contains("unknown_field"));
}

/// `agy --version` of the official agy for the status: its first line, or
/// nothing when it does not answer in time.
#[cfg(unix)]
#[test]
fn the_official_agys_version_is_asked_with_a_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let agy = paths.home.join(".local/bin/agy");
    std::fs::create_dir_all(agy.parent().unwrap()).unwrap();
    let write = |script: &str| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&agy, script).unwrap();
        std::fs::set_permissions(&agy, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    if find_real_agy(
        &std::env::var_os("PATH").unwrap_or_default(),
        &paths.home,
        &paths.shims(),
    )
    .is_some()
    {
        // An agy on this machine's PATH would be asked instead.
        return;
    }
    write("#!/bin/sh\n[ \"$1\" = --version ] && printf '\\n1.5.32\\nmore\\n'\n");
    assert_eq!(agy_version(&paths).as_deref(), Some("1.5.32"));
    write("#!/bin/sh\nsleep 30\n");
    let started = Instant::now();
    assert_eq!(agy_version(&paths), None);
    assert!(started.elapsed() < Duration::from_secs(7));
    // It ends at once, but leaves a process behind holding its output.
    write("#!/bin/sh\n(sleep 30) &\necho 1.5.32\nexit 0\n");
    let started = Instant::now();
    assert_eq!(agy_version(&paths), None);
    assert!(started.elapsed() < Duration::from_secs(7));
}

#[test]
fn parse_init_antigravity_rejects_unknown_flags_without_echoing_secrets() {
    let args = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let ok = parse_init_antigravity(&args(&[
        "--base-url",
        "https://gw.example.com/",
        "--api-key",
        "sk-good-key",
        "--replace",
        "--brief",
    ]))
    .unwrap();
    assert_eq!(ok.base_url, "https://gw.example.com");
    assert_eq!(ok.api_key, "sk-good-key");
    assert!(ok.replace && ok.brief);

    let pos = parse_init_antigravity(&args(&["http://127.0.0.1:8080", "sk-pos-key"])).unwrap();
    assert_eq!(pos.base_url, "http://127.0.0.1:8080");
    assert_eq!(pos.api_key, "sk-pos-key");

    // Unknown option with `=SECRET` never echoes the secret value.
    let err = parse_init_antigravity(&args(&[
        "--configure-vscode-editor=SECRET_LEAK_CANARY",
        "--base-url",
        "https://gw.example.com",
        "--api-key",
        "sk-good",
    ]))
    .unwrap_err()
    .to_string();
    assert!(!err.contains("SECRET_LEAK_CANARY"), "leaked secret: {err}");

    // Extra positional never echoes its value.
    let err2 = parse_init_antigravity(&args(&[
        "https://gw.example.com",
        "sk-good",
        "EXTRA_SECRET_CANARY",
    ]))
    .unwrap_err()
    .to_string();
    assert!(
        !err2.contains("EXTRA_SECRET_CANARY"),
        "leaked extra positional: {err2}"
    );
}

#[test]
fn gateway_token_publish_checks_snapshot_and_matches_both_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let token_path = paths.agy_token();
    let session_path = agy_session_path(&token_path);
    let act =
        crate::agy_gateway::commit_gateway_mode(&paths.root, "https://gw.example.com", "sk-1")
            .unwrap();
    let gw = crate::agy_gateway::read_gateway_strict(&paths.root)
        .unwrap()
        .unwrap()
        .active
        .unwrap();

    // Snapshot mismatch aborts without overwriting a newly written native token.
    std::fs::create_dir_all(token_path.parent().unwrap()).unwrap();
    std::fs::write(
        &token_path,
        b"{\"token\":{\"refresh_token\":\"1//0gLATE\"}}",
    )
    .unwrap();
    let err = publish_gateway_token_atomic(
        &token_path,
        &AgyToken::Missing,
        None,
        &Session::Missing,
        act.placeholder_refresh.expose(),
        act.placeholder_access.expose(),
    );
    assert!(err.is_err());
    assert!(
        std::fs::read_to_string(&token_path)
            .unwrap()
            .contains("1//0gLATE")
    );

    // B5: Missing -> NotRegular (symlink/dir) fails closed even though both have bytes == None.
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&token_path);
        std::os::unix::fs::symlink("/dev/null", &token_path).unwrap();
        let err_nr = publish_gateway_token_atomic(
            &token_path,
            &AgyToken::Missing,
            None,
            &Session::Missing,
            act.placeholder_refresh.expose(),
            act.placeholder_access.expose(),
        );
        assert!(err_nr.is_err(), "Missing -> NotRegular must fail closed");
        std::fs::remove_file(&token_path).unwrap();
        std::fs::write(
            &token_path,
            b"{\"token\":{\"refresh_token\":\"1//0gLATE\"}}",
        )
        .unwrap();
    }

    // B5: Unknown-byte Unusable snapshot (`before_bytes == None`) must fail
    // closed instead of equating two `(Unusable, None)` reads.
    let err_unreadable = publish_gateway_token_atomic(
        &token_path,
        &AgyToken::Unusable("unreadable"),
        None,
        &Session::Missing,
        act.placeholder_refresh.expose(),
        act.placeholder_access.expose(),
    );
    assert!(
        err_unreadable.is_err(),
        "Unusable with unknown bytes must fail closed"
    );
    assert!(
        std::fs::read_to_string(&token_path)
            .unwrap()
            .contains("1//0gLATE")
    );

    // Matching snapshot writes valid Phase 0 schema with both tokens + empty -session.
    let (before_kind, before_bytes) = read_agy_token_bytes(&token_path);
    publish_gateway_token_atomic(
        &token_path,
        &before_kind,
        before_bytes.as_deref(),
        &Session::Missing,
        act.placeholder_refresh.expose(),
        act.placeholder_access.expose(),
    )
    .unwrap();
    let written = std::fs::read(&token_path).unwrap();
    assert!(matches_gateway_token_bytes(&written, &gw));
    assert_eq!(read_session(&session_path), Session::Empty);

    // Tampering with access_token fails matches_gateway_token_bytes (`N3`).
    let tampered = String::from_utf8(written)
        .unwrap()
        .replace(act.placeholder_access.expose(), "wrong-access-token");
    assert!(!matches_gateway_token_bytes(tampered.as_bytes(), &gw));
}

#[cfg(unix)]
#[test]
fn token_lock_fails_non_blockingly_when_busy_and_stays_persistent() {
    let dir = tempfile::tempdir().unwrap();
    let held = try_lock_token_file(dir.path()).unwrap();
    let lock_path = agy_token_lock_path(dir.path());
    assert!(lock_path.exists());
    let err = try_lock_token_file(dir.path()).unwrap_err().to_string();
    assert!(err.contains("shared agy token file"), "{err}");
    // B8: try_lock_token_file_if_present also fails closed without unlinking.
    assert!(try_lock_token_file_if_present(dir.path()).is_err());
    assert!(lock_path.exists());
    drop(held);
    let _again = try_lock_token_file_if_present(dir.path()).unwrap().unwrap();
    drop(_again);
    assert!(lock_path.exists(), "shared token lock must stay persistent");
}

#[cfg(unix)]
#[test]
fn unix_tty_secret_prompt_restores_echo_on_success_and_eof() {
    use std::io::Write;
    use std::os::unix::io::FromRawFd;
    for input in [b"sk-secret-line\n".as_slice(), b"".as_slice()] {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed");
        let mut master_file = unsafe { std::fs::File::from_raw_fd(master) };
        let slave_file = unsafe { std::fs::File::from_raw_fd(slave) };
        let mut before: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(slave, &mut before) }, 0);
        assert_ne!(before.c_lflag & libc::ECHO, 0, "PTY should start with ECHO");

        let expected = if input.is_empty() {
            ""
        } else {
            "sk-secret-line"
        };
        let handle = std::thread::spawn(move || read_secret_from_tty_file(slave_file, "key: "));
        if !input.is_empty() {
            master_file.write_all(input).unwrap();
            master_file.flush().unwrap();
        } else {
            // Send EOF (Ctrl-D in canonical mode) to trigger read termination.
            master_file.write_all(&[0x04]).unwrap();
            master_file.flush().unwrap();
        }
        let got = handle.join().unwrap().unwrap();
        assert_eq!(got, expected);

        let mut after: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(master, &mut after) }, 0);
        assert_ne!(
            after.c_lflag & libc::ECHO,
            0,
            "ECHO must be restored on the terminal (B1)"
        );
    }
}

#[test]
fn gateway_logout_marker_protects_unowned_session_and_retires_creds() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let token_path = paths.agy_token();
    let session_path = agy_session_path(&token_path);
    std::fs::create_dir_all(token_path.parent().unwrap()).unwrap();

    // Unowned empty -session without marker is NOT deleted.
    std::fs::write(&session_path, b"").unwrap();
    let act =
        crate::agy_gateway::commit_gateway_mode(&paths.root, "https://gw.example.com", "sk-1")
            .unwrap();
    let gw = crate::agy_gateway::read_gateway_strict(&paths.root)
        .unwrap()
        .unwrap();
    remove_agy_files_if_ours(&token_path, &paths.root, None, Some(&gw)).unwrap();
    assert!(session_path.exists());

    // Marker for another root does NOT allow deletion.
    write_logout_pending_marker(&token_path, &paths.home.join("other-root")).unwrap();
    remove_agy_files_if_ours(&token_path, &paths.root, None, Some(&gw)).unwrap();
    assert!(session_path.exists());

    // Marker for THIS root removes the empty -session and clears the marker
    // even when invoked through `logout()` itself with no endpoint (`B3`).
    write_logout_pending_marker(&token_path, &paths.root).unwrap();
    let _ = crate::agy_gateway::disable_listener_mode(&paths.root).unwrap();
    crate::agy_gateway::retire_gateway_credentials(&paths.root).unwrap();
    logout(&paths).unwrap();
    assert!(
        !session_path.exists(),
        "retry via logout() must remove -session"
    );
    assert!(
        !logout_pending_marker_path(&token_path).exists(),
        "retry via logout() must clear pending marker"
    );

    // Gateway placeholder token + empty session removed together.
    let act2 =
        crate::agy_gateway::commit_gateway_mode(&paths.root, "https://gw.example.com", "sk-2")
            .unwrap();
    let gw2 = crate::agy_gateway::read_gateway_strict(&paths.root)
        .unwrap()
        .unwrap();
    let payload = build_gateway_token_payload(
        act2.placeholder_refresh.expose(),
        act2.placeholder_access.expose(),
    )
    .unwrap();
    std::fs::write(&token_path, &payload).unwrap();
    std::fs::write(&session_path, b"").unwrap();
    remove_agy_files_if_ours(&token_path, &paths.root, None, Some(&gw2)).unwrap();
    assert!(!token_path.exists());
    assert!(!session_path.exists());
    let _ = act;
}

#[test]
fn require_absent_or_our_ca_refuses_unknown_and_foreign_files() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("ca.crt");
    let key = dir.path().join("ca.key");
    // Absent -> Ok(false).
    assert!(!require_absent_or_our_ca(&cert).unwrap());
    // Unknown cert bytes -> refused (`B9`).
    std::fs::write(&cert, b"not-our-ca").unwrap();
    assert!(require_absent_or_our_ca(&cert).is_err());
    // Key without cert -> refused (`B9`).
    std::fs::remove_file(&cert).unwrap();
    std::fs::write(&key, b"orphan-key").unwrap();
    assert!(ensure_private_installation_ca(&cert, &key, "20261223-000000").is_err());
    assert_eq!(std::fs::read(&key).unwrap(), b"orphan-key");

    // Owned CA cert paired with an existing mismatched/unrelated key -> refused,
    // leaving the existing key bytes untouched (`B9`).
    let (our_cert, _our_key) = crate::generate_installation_ca().unwrap();
    std::fs::write(&cert, our_cert.as_bytes()).unwrap();
    std::fs::write(&key, b"mismatched-existing-key").unwrap();
    let err = ensure_private_installation_ca(&cert, &key, "20261223-000000")
        .unwrap_err()
        .to_string();
    assert!(err.contains("does not match"), "{err}");
    assert_eq!(std::fs::read(&key).unwrap(), b"mismatched-existing-key");
}

#[test]
fn plan_or_commit_gateway_rotates_healthy_and_resumes_interrupted() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let base_url = "https://gw.example.com";
    let api_key = "sk-gw-b6";

    // First commit -> generation 1, must write both CLI and standalone tokens.
    let (gen1, _d1, rt1, at1, write_cli1, write_sa1) = plan_or_commit_gateway(
        &paths.root,
        base_url,
        api_key,
        None,
        &Session::Missing,
        None,
        &Session::Missing,
        None,
    )
    .unwrap();
    assert_eq!(gen1, 1);
    assert!(write_cli1);
    assert!(write_sa1);
    let payload1 = build_gateway_token_payload(rt1.expose(), at1.expose()).unwrap();

    // Interrupted CLI token publication (missing `-session`) -> resumes gen 1, writes CLI token.
    let (gen_resume_tok, _d, rt_r, at_r, write_cli_r, write_sa_r) = plan_or_commit_gateway(
        &paths.root,
        base_url,
        api_key,
        Some(&payload1),
        &Session::Missing,
        Some(&payload1),
        &Session::Empty,
        None,
    )
    .unwrap();
    assert_eq!(gen_resume_tok, 1);
    assert_eq!(rt_r.expose(), rt1.expose());
    assert_eq!(at_r.expose(), at1.expose());
    assert!(write_cli_r);
    assert!(!write_sa_r);

    // Interrupted standalone token publication -> resumes gen 1, writes standalone only.
    let (gen_resume_sa, _d, rt_s, at_s, write_cli_s, write_sa_s) = plan_or_commit_gateway(
        &paths.root,
        base_url,
        api_key,
        Some(&payload1),
        &Session::Empty,
        None,
        &Session::Missing,
        None,
    )
    .unwrap();
    assert_eq!(gen_resume_sa, 1);
    assert_eq!(rt_s.expose(), rt1.expose());
    assert_eq!(at_s.expose(), at1.expose());
    assert!(!write_cli_s);
    assert!(write_sa_s);

    // Healthy tokens + empty `-session` + residual Broker creds -> resumes gen 1, skips token writes.
    let broker_residual = recorded(&creds::new_placeholder(), None);
    let (gen_resume_broker, _d, rt_b, at_b, write_cli_b, write_sa_b) = plan_or_commit_gateway(
        &paths.root,
        base_url,
        api_key,
        Some(&payload1),
        &Session::Empty,
        Some(&payload1),
        &Session::Empty,
        Some(&broker_residual),
    )
    .unwrap();
    assert_eq!(gen_resume_broker, 1);
    assert_eq!(rt_b.expose(), rt1.expose());
    assert_eq!(at_b.expose(), at1.expose());
    assert!(!write_cli_b);
    assert!(!write_sa_b);

    // Healthy repeat init (matching tokens + empty `-session` + no residual Broker) -> rotates to gen 2.
    let (gen2, _d2, rt2, at2, write_cli2, write_sa2) = plan_or_commit_gateway(
        &paths.root,
        base_url,
        api_key,
        Some(&payload1),
        &Session::Empty,
        Some(&payload1),
        &Session::Empty,
        None,
    )
    .unwrap();
    assert_eq!(gen2, 2);
    assert!(write_cli2);
    assert!(write_sa2);
    assert_ne!(rt2.expose(), rt1.expose());
    assert_ne!(at2.expose(), at1.expose());
}

#[test]
fn logout_with_disabled_listener_propagates_corrupt_config() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    // Put listener in V2(Disabled) with NO endpoint file.
    crate::agy_gateway::commit_gateway_mode(&paths.root, "https://gw.example.com", "sk-1").unwrap();
    let _ = crate::agy_gateway::disable_listener_mode(&paths.root).unwrap();
    // Corrupt config file in paths.root: logout MUST enter convergence even
    // with V2(Disabled) + no endpoint, and propagate the read error (`B3`/`B4`).
    let cfg_path = paths.root.join(crate::CONFIG_FILENAME.get());
    std::fs::write(&cfg_path, b"{not-valid-json").unwrap();
    let err = format!("{:#}", logout(&paths).unwrap_err());
    assert!(
        err.contains("cannot read configuration during agy logout"),
        "expected propagated config error, got: {err}"
    );
}

#[cfg(windows)]
#[test]
fn windows_orphan_shim_record_requires_v2_brand_and_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let shims = root.join(SHIMS_DIR);
    std::fs::create_dir_all(&shims).unwrap();
    let record_path = shims.join(SHIM_RECORD);

    // Both agy.exe and agy-shim.json absent -> Absent.
    assert_eq!(entry_owner(&shims), EntryOwner::Absent);

    // Brandless v1 orphan record without agy.exe -> Foreign.
    let v1 = serde_json::json!({
        "version": 1,
        "program": root.join("bin.exe"),
        "root": root,
        "sha256": "0".repeat(64),
    });
    std::fs::write(&record_path, serde_json::to_vec(&v1).unwrap()).unwrap();
    assert_eq!(entry_owner(&shims), EntryOwner::Foreign);

    // Mismatched v2 brand orphan record -> Foreign.
    let v2_other = ShimRecord {
        version: 2,
        brand: Some("other-brand".to_string()),
        program: root.join("bin.exe"),
        root: root.clone(),
        sha256: "0".repeat(64),
        previous_sha256: None,
    };
    std::fs::write(&record_path, serde_json::to_vec(&v2_other).unwrap()).unwrap();
    assert_eq!(entry_owner(&shims), EntryOwner::Foreign);

    // Valid v2 matching brand + canonical root -> Ours.
    let v2_ours = ShimRecord {
        version: 2,
        brand: Some(BRAND.binary_name.to_string()),
        program: root.join("bin.exe"),
        root: root.clone(),
        sha256: "0".repeat(64),
        previous_sha256: None,
    };
    std::fs::write(&record_path, serde_json::to_vec(&v2_ours).unwrap()).unwrap();
    assert_eq!(entry_owner(&shims), EntryOwner::Ours);

    // Valid v2 matching brand + absolute root inside ~/.gemini/bin (mixed case) -> Ours.
    let gemini_bin = dir.path().join("home").join(".Gemini").join("Bin");
    std::fs::create_dir_all(&gemini_bin).unwrap();
    let vscode_record = gemini_bin.join(SHIM_RECORD);
    std::fs::write(&vscode_record, serde_json::to_vec(&v2_ours).unwrap()).unwrap();
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Ours);

    // When agy.exe is absent and `root` owns agy-shim.json, only `root` matches
    // for refresh — another root must never hijack it.
    let other_root = dir.path().join("other-root");
    std::fs::create_dir_all(&other_root).unwrap();
    assert!(vscode_bin_owned_by_root_for_refresh(&gemini_bin, &root));
    assert!(!vscode_bin_owned_by_root_for_refresh(
        &gemini_bin,
        &other_root
    ));

    // Foreign-brand v2 record inside ~/.gemini/bin -> Foreign.
    std::fs::write(&vscode_record, serde_json::to_vec(&v2_other).unwrap()).unwrap();
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Foreign);
    assert!(!vscode_bin_owned_by_root_for_refresh(&gemini_bin, &root));
}

fn write_fake_official_agy(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(if cfg!(windows) { "agy.exe" } else { "agy" });
    std::fs::write(&path, b"#!/bin/sh\necho 1.0.0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

fn setup_active_gateway_with_shim(dir: &Path) -> (Paths, PathBuf) {
    let paths = sandbox_paths(dir);
    let (_gen, _d, rt, at, _write_cli, _write_sa) = plan_or_commit_gateway(
        &paths.root,
        "https://gw.example.com",
        "sk-test-key",
        None,
        &Session::Missing,
        None,
        &Session::Missing,
        None,
    )
    .unwrap();
    let payload = build_gateway_token_payload(rt.expose(), at.expose()).unwrap();
    for token_path in [paths.agy_token(), paths.agy_standalone_token()] {
        std::fs::create_dir_all(token_path.parent().unwrap()).unwrap();
        crate::private_file::write(&token_path, &payload).unwrap();
        crate::private_file::write(&agy_session_path(&token_path), b"").unwrap();
    }
    std::fs::create_dir_all(paths.shims()).unwrap();
    write_entry(&paths.shims(), &paths.root).unwrap();
    std::fs::create_dir_all(paths.vscode_bin()).unwrap();
    write_entry_at(&paths.vscode_bin(), &paths.root, true).unwrap();
    let entry = entry_path(&paths.shims());
    assert!(entry_is_current(&paths.shims()));
    (paths, entry)
}

#[test]
fn doctor_antigravity_path_check_ok_when_shim_is_first() {
    let dir = tempfile::tempdir().unwrap();
    let (paths, entry) = setup_active_gateway_with_shim(dir.path());
    let official_dir = dir.path().join("official");
    write_fake_official_agy(&official_dir);

    let search = std::env::join_paths([paths.shims(), official_dir]).unwrap();
    assert_eq!(
        evaluate_agy_on_path(&paths, &entry, &search),
        AgyPathStatus::Ok(format!("{} (managed shim)", entry.display()))
    );

    let mut report = crate::DoctorReport::new();
    let gw_url = check_antigravity_with(&mut report, None, &paths, &search);
    assert_eq!(gw_url.as_deref(), Some("https://gw.example.com"));
    assert_eq!(report.counts(), (0, 0));
}

#[test]
fn doctor_antigravity_path_check_warns_when_official_agy_shadows_shim() {
    let dir = tempfile::tempdir().unwrap();
    let (paths, entry) = setup_active_gateway_with_shim(dir.path());
    let official_dir = dir.path().join("official");
    let official_agy = write_fake_official_agy(&official_dir);

    let search = std::env::join_paths([official_dir, paths.shims()]).unwrap();
    let status = evaluate_agy_on_path(&paths, &entry, &search);
    match status {
        AgyPathStatus::Warn(detail) => {
            assert!(
                detail.contains(&official_agy.display().to_string()),
                "{detail}"
            );
            assert!(detail.contains(&entry.display().to_string()), "{detail}");
            assert!(
                detail.contains(&format!("{} agy", BRAND.binary_name)),
                "{detail}"
            );
            #[cfg(not(windows))]
            assert!(detail.contains("export PATH="), "{detail}");
            #[cfg(windows)]
            assert!(detail.contains("first on PATH"), "{detail}");
        }
        AgyPathStatus::Ok(detail) => panic!("expected warning, got ok: {detail}"),
    }

    let mut report = crate::DoctorReport::new();
    check_antigravity_with(&mut report, None, &paths, &search);
    assert_eq!(report.counts(), (0, 1));
}

#[test]
fn doctor_antigravity_path_check_warns_when_agy_missing_from_path() {
    let dir = tempfile::tempdir().unwrap();
    let (paths, entry) = setup_active_gateway_with_shim(dir.path());
    let empty_dir = dir.path().join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();

    let search = std::env::join_paths([&empty_dir]).unwrap();
    let status = evaluate_agy_on_path(&paths, &entry, &search);
    match status {
        AgyPathStatus::Warn(detail) => {
            assert!(detail.contains("not found on current PATH"), "{detail}");
            assert!(
                detail.contains(&format!("{} agy", BRAND.binary_name)),
                "{detail}"
            );
            #[cfg(not(windows))]
            assert!(detail.contains("export PATH="), "{detail}");
            #[cfg(windows)]
            assert!(detail.contains("first on PATH"), "{detail}");
        }
        AgyPathStatus::Ok(detail) => panic!("expected warning, got ok: {detail}"),
    }

    // Neither shim nor official agy exists on PATH or ~/.local/bin:
    // 1 warning for `official agy` + 1 warning for `agy on PATH`.
    let mut report = crate::DoctorReport::new();
    check_antigravity_with(&mut report, None, &paths, &search);
    assert_eq!(report.counts(), (0, 2));

    // Official agy installed in ~/.local/bin (outside current PATH):
    // `official agy` is OK, so `agy on PATH` is the sole warning.
    write_fake_official_agy(&paths.home.join(".local").join("bin"));
    let mut report_with_fallback = crate::DoctorReport::new();
    check_antigravity_with(&mut report_with_fallback, None, &paths, &search);
    assert_eq!(report_with_fallback.counts(), (0, 1));
}

#[test]
fn doctor_antigravity_path_check_skipped_when_not_configured() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    // Install a valid current shim AND put official agy ahead on PATH so that
    // the check would warn if it were not gated on active mode.
    std::fs::create_dir_all(paths.shims()).unwrap();
    write_entry(&paths.shims(), &paths.root).unwrap();
    assert!(entry_is_current(&paths.shims()));
    let official_dir = dir.path().join("official");
    write_fake_official_agy(&official_dir);

    let search = std::env::join_paths([official_dir]).unwrap();
    let mut report = crate::DoctorReport::new();
    let gw_url = check_antigravity_with(&mut report, None, &paths, &search);
    assert!(gw_url.is_none());
    assert_eq!(report.counts(), (0, 0));
}

#[cfg(not(windows))]
#[test]
fn path_fix_hint_quotes_special_unix_paths() {
    let bin = BRAND.binary_name;
    let plain = path_fix_hint(Path::new("/home/alice/.aitp/shims"));
    assert_eq!(
        plain,
        format!(
            "open a new terminal, run `export PATH=\"/home/alice/.aitp/shims:$PATH\" && hash -r`, or run `{bin} agy`"
        )
    );
    let spaced = path_fix_hint(Path::new("/tmp/my $dir/shims"));
    assert_eq!(
        spaced,
        format!(
            "open a new terminal, run `export PATH='/tmp/my $dir/shims':\"$PATH\" && hash -r`, or run `{bin} agy`"
        )
    );
    let colon = path_fix_hint(Path::new("/tmp/a:b/shims"));
    assert!(colon.contains("cannot add"), "{colon}");
    assert!(colon.contains(&format!("run `{bin} agy`")), "{colon}");
}

#[test]
fn standalone_token_conflict_guard_and_conflicting_env() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let standalone = paths.agy_standalone_token();
    std::fs::create_dir_all(standalone.parent().unwrap()).unwrap();

    // Real Google OAuth login in standalone token file is refused without --replace.
    let real_token = serde_json::json!({
        "token": { "refresh_token": "1//0gRealGoogleRefreshToken" },
        "auth_method": "consumer",
        "unified": true,
    });
    std::fs::write(&standalone, serde_json::to_vec(&real_token).unwrap()).unwrap();
    let err = check_gateway_token_conflict(&paths, None, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("own Google login"), "{err}");
    check_gateway_token_conflict(&paths, None, true).unwrap();

    // Conflicting VS Code proxy/CA env vars are removed while Hub vars are preserved.
    for name in [
        "AGY_LLM_GATEWAY_CA_CERT",
        "AGY_LLM_GATEWAY_PROXY_URL",
        "AGY_PROXY_STRICT_SSL",
    ] {
        assert!(
            CONFLICTING_ENV.contains(&name),
            "missing {name} in CONFLICTING_ENV"
        );
    }
    for keep in [
        "AGY_ENABLE_HUB",
        "AGY_REQUIRE_AUTHENTICATED_UI_BOOTSTRAP",
        "ANTIGRAVITY_VSCODE_HOST",
        "ANTIGRAVITY_AUTH_SUCCESS_APP",
        "ANTIGRAVITY_SERVER_CSRF_TOKEN",
        "ANTIGRAVITY_REMOTE_OOB_AUTH",
    ] {
        assert!(!CONFLICTING_ENV.contains(&keep), "must not strip {keep}");
    }
}

#[cfg(unix)]
#[test]
fn vscode_shim_preserves_restores_real_binary_and_resolves_root() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let gemini_bin = paths.vscode_bin();
    let real_bytes = b"#!/bin/sh\necho official-agy-vscode\n";
    std::fs::create_dir_all(&gemini_bin).unwrap();
    let gemini_entry = entry_path(&gemini_bin);
    std::fs::write(&gemini_entry, real_bytes).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&gemini_entry, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(
        vscode_version_sidecar_path(&gemini_bin),
        b"{\"version\":\"1.6.4\"}",
    )
    .unwrap();
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Foreign);

    // Precheck finds the real official binary in ~/.gemini/bin even with empty PATH.
    assert_eq!(
        find_real_agy_for_paths(OsStr::new(""), &paths),
        Some(gemini_entry.clone())
    );

    // Installing VS Code integration preserves the binary, writes shim + record,
    // removes stale version sidecar.
    let lines = install_vscode_integration(&paths).unwrap();
    assert!(
        lines.iter().any(|l| l.contains("preserved official")),
        "{lines:?}"
    );
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Ours);
    assert!(entry_is_current_for(&gemini_bin, &paths.root));
    assert!(!vscode_version_sidecar_path(&gemini_bin).exists());

    let backup = vscode_real_backup_path(&paths.root);
    assert_eq!(std::fs::read(&backup).unwrap(), real_bytes);

    // unix_entry_root_for resolves `<root>` from `~/.gemini/bin/agy` sibling record.
    let exe = std::env::current_exe().unwrap();
    assert_eq!(
        unix_entry_root_for(&gemini_entry, &exe),
        Some(paths.root.clone())
    );

    // find_real_agy_for_paths skips our `~/.gemini/bin/agy` shim and returns the backup!
    let search = std::env::join_paths([&gemini_bin]).unwrap();
    assert_eq!(
        find_real_agy_for_paths(&search, &paths),
        Some(backup.clone())
    );
    // path_without strips ~/.gemini/bin when it holds our shim.
    assert!(path_without(&search, &paths.shims()).is_empty());

    // Removing VS Code integration removes shim + record and restores original binary.
    let _ = remove_vscode_integration(&paths);
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Foreign);
    assert_eq!(std::fs::read(&gemini_entry).unwrap(), real_bytes);
    assert!(!gemini_bin.join(SHIM_RECORD).exists());
    assert!(!paths.root.join(VSCODE_STATE_FILE).exists());
    assert!(!paths.root.join(VSCODE_REAL_DIR).exists());
}

#[test]
fn doctor_antigravity_reports_foreign_vscode_shim_and_missing_standalone_token() {
    let dir = tempfile::tempdir().unwrap();
    let (paths, _entry) = setup_active_gateway_with_shim(dir.path());
    let official_dir = dir.path().join("official");
    write_fake_official_agy(&official_dir);
    let search = std::env::join_paths([paths.shims(), official_dir]).unwrap();

    // Remove standalone token -> 1 error (standalone token; session marker still present).
    std::fs::remove_file(paths.agy_standalone_token()).unwrap();
    // Overwrite VS Code shim with a foreign binary -> 1 warning.
    let gemini_entry = entry_path(&paths.vscode_bin());
    std::fs::remove_file(&gemini_entry).unwrap();
    std::fs::write(&gemini_entry, b"#!/bin/sh\necho overwritten\n").unwrap();
    let mut report = crate::DoctorReport::new();
    check_antigravity_with(&mut report, None, &paths, &search);
    assert_eq!(report.counts(), (1, 1));
}

#[test]
fn uninstall_lock_if_present_handles_standalone_without_creating_gemini_dir() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    // Neither ~/.gemini nor ~/.gemini/antigravity-cli exists -> Ok(None), never created.
    assert!(try_lock_token_file_if_present(&home).unwrap().is_none());
    assert!(!home.join(".gemini").exists());

    // Only standalone token exists (no antigravity-cli dir) -> locks standalone lock file.
    let sa = agy_standalone_token_path(&home);
    std::fs::create_dir_all(sa.parent().unwrap()).unwrap();
    std::fs::write(&sa, b"{}").unwrap();
    let lock = try_lock_token_file_if_present(&home).unwrap();
    assert!(lock.is_some());
    assert!(agy_standalone_token_lock_path(&home).exists());
    assert!(!home.join(".gemini").join("antigravity-cli").exists());
    assert!(try_lock_token_file_if_present(&home).is_err());
    drop(lock);
}

#[cfg(unix)]
#[test]
fn vscode_shim_preserves_foreign_symlink_named_like_brand_or_agy() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let gemini_bin = paths.vscode_bin();
    std::fs::create_dir_all(&gemini_bin).unwrap();
    let gemini_entry = entry_path(&gemini_bin);

    // Case 1: symlink ~/.gemini/bin/agy -> /.../official/ktest (matches BRAND.binary_name!)
    // without a valid agy-shim.json MUST still be classified as Foreign and backed up.
    let official_dir = dir.path().join("official");
    std::fs::create_dir_all(&official_dir).unwrap();
    let official_target = official_dir.join(BRAND.binary_name);
    let official_bytes = b"#!/bin/sh\necho official-symlink-target\n";
    std::fs::write(&official_target, official_bytes).unwrap();
    std::fs::set_permissions(&official_target, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&official_target, &gemini_entry).unwrap();

    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Foreign);
    let lines = install_vscode_integration(&paths).unwrap();
    assert!(
        lines.iter().any(|l| l.contains("preserved official")),
        "{lines:?}"
    );
    let backup = vscode_real_backup_path(&paths.root);
    assert_eq!(std::fs::read(&backup).unwrap(), official_bytes);
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Ours);

    // Logout restores the official binary cleanly.
    let _ = remove_vscode_integration(&paths);
    assert_eq!(std::fs::read(&gemini_entry).unwrap(), official_bytes);
    assert!(!backup.exists());
    assert!(!gemini_bin.join(SHIM_RECORD).exists());

    // Case 2: symlink ~/.gemini/bin/agy -> /.../official/agy even WITH a stale
    // agy-shim.json naming our executable MUST still be classified as Foreign!
    std::fs::remove_file(&gemini_entry).unwrap();
    let official_agy = official_dir.join("agy");
    std::fs::write(&official_agy, official_bytes).unwrap();
    std::fs::set_permissions(&official_agy, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&official_agy, &gemini_entry).unwrap();
    let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let stale_rec = ShimRecord {
        version: 2,
        brand: Some(BRAND.binary_name.to_string()),
        program: exe,
        root: paths.root.clone(),
        sha256: "0".repeat(64),
        previous_sha256: None,
    };
    std::fs::write(
        gemini_bin.join(SHIM_RECORD),
        serde_json::to_vec(&stale_rec).unwrap(),
    )
    .unwrap();
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Foreign);
    let _ = install_vscode_integration(&paths).unwrap();
    assert_eq!(std::fs::read(&backup).unwrap(), official_bytes);
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Ours);
    let _ = remove_vscode_integration(&paths);
    assert_eq!(std::fs::read(&gemini_entry).unwrap(), official_bytes);
}

#[cfg(unix)]
#[test]
fn logout_preserves_other_active_roots_vscode_shim_and_updater_guard() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let root_a = dir.path().join("root-a");
    let root_b = dir.path().join("root-b");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&root_a).unwrap();
    std::fs::create_dir_all(&root_b).unwrap();
    let vscode_dir = home.join(".vscode-server/data/Machine");
    std::fs::create_dir_all(&vscode_dir).unwrap();
    let settings = vscode_dir.join("settings.json");
    std::fs::write(
        &settings,
        "{\n  \"http.proxy\": \"http://127.0.0.1:9999\"\n}\n",
    )
    .unwrap();

    let paths_a = Paths {
        root: root_a.clone(),
        home: home.clone(),
    };
    let paths_b = Paths {
        root: root_b.clone(),
        home: home.clone(),
    };

    // Root A installs first, then Root B takes over ~/.gemini/bin/agy.
    let _ = install_vscode_integration(&paths_a).unwrap();
    let updated = match crate::vscode::merge_antigravity_release_base_url(
        &std::fs::read_to_string(&settings).unwrap(),
    )
    .unwrap()
    {
        crate::vscode::AntigravityMerge::Updated(text) => text,
        crate::vscode::AntigravityMerge::Unchanged => std::fs::read_to_string(&settings).unwrap(),
        other => panic!("unexpected merge result: {other:?}"),
    };
    std::fs::write(&settings, &updated).unwrap();
    let mut state_a = read_vscode_state(&root_a);
    state_a.settings_paths = vec![settings.clone()];
    write_vscode_state(&root_a, &state_a).unwrap();

    let _ = install_vscode_integration(&paths_b).unwrap();
    let mut state_b = read_vscode_state(&root_b);
    state_b.settings_paths = vec![settings.clone()];
    write_vscode_state(&root_b, &state_b).unwrap();

    assert!(vscode_shim_owned_by_root(&home, &root_b));
    assert!(vscode_shim_owned_by_other_root(&home, &root_a));
    assert!(!vscode_shim_owned_by_other_root(&home, &root_b));

    // Root A logs out -> Root B's shim AND updater guard MUST remain intact!
    let lines_a = remove_vscode_integration(&paths_a);
    assert!(
        lines_a
            .iter()
            .any(|l| l.contains("kept Antigravity VS Code updater guard")),
        "{lines_a:?}"
    );
    assert!(vscode_shim_owned_by_root(&home, &root_b));
    let after_a = std::fs::read_to_string(&settings).unwrap();
    assert!(crate::vscode::has_managed_antigravity_updater_guard(
        &after_a
    ));
    assert_eq!(
        crate::vscode::antigravity_release_base_url_value(&after_a).as_deref(),
        Some(crate::vscode::ANTIGRAVITY_UPDATER_DISABLED_URL)
    );
    assert!(!root_a.join(VSCODE_STATE_FILE).exists());

    // Root B logs out -> shim AND updater guard are cleanly removed while http.proxy stays!
    let _ = remove_vscode_integration(&paths_b);
    assert!(!entry_path(&vscode_bin_dir(&home)).exists());
    assert!(!vscode_bin_dir(&home).join(SHIM_RECORD).exists());
    let after_b = std::fs::read_to_string(&settings).unwrap();
    assert!(!crate::vscode::has_managed_antigravity_updater_guard(
        &after_b
    ));
    assert!(after_b.contains("\"http.proxy\": \"http://127.0.0.1:9999\""));
}

#[cfg(unix)]
#[test]
fn remove_vscode_integration_keeps_backup_when_restore_fails() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let gemini_bin = paths.vscode_bin();
    let real_bytes = b"#!/bin/sh\necho official-keep-on-fail\n";
    std::fs::create_dir_all(&gemini_bin).unwrap();
    let gemini_entry = entry_path(&gemini_bin);
    std::fs::write(&gemini_entry, real_bytes).unwrap();
    std::fs::set_permissions(&gemini_entry, std::fs::Permissions::from_mode(0o755)).unwrap();

    let _ = install_vscode_integration(&paths).unwrap();
    let backup = vscode_real_backup_path(&paths.root);
    assert_eq!(std::fs::read(&backup).unwrap(), real_bytes);

    let lines = remove_vscode_integration_with(&paths, |_from, _to| {
        anyhow::bail!("simulated restore failure")
    });
    assert!(
        lines
            .iter()
            .any(|l| l.contains("kept preserved official VS Code backend backup")),
        "{lines:?}"
    );
    assert!(
        backup.is_file(),
        "backup must be preserved when restore fails"
    );
    assert_eq!(std::fs::read(&backup).unwrap(), real_bytes);
    assert!(
        paths.root.join(VSCODE_STATE_FILE).is_file(),
        "agy-vscode.json must be preserved when restore fails"
    );
}

#[cfg(unix)]
#[test]
fn takeover_root_adopts_previous_roots_preserved_official_binary() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let root_a = dir.path().join("root-a");
    let root_b = dir.path().join("root-b");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&root_a).unwrap();
    std::fs::create_dir_all(&root_b).unwrap();

    let gemini_bin = vscode_bin_dir(&home);
    std::fs::create_dir_all(&gemini_bin).unwrap();
    let gemini_entry = entry_path(&gemini_bin);
    let real_bytes = b"#!/bin/sh\necho official-before-takeover\n";
    std::fs::write(&gemini_entry, real_bytes).unwrap();
    std::fs::set_permissions(&gemini_entry, std::fs::Permissions::from_mode(0o755)).unwrap();

    let paths_a = Paths {
        root: root_a.clone(),
        home: home.clone(),
    };
    let paths_b = Paths {
        root: root_b.clone(),
        home: home.clone(),
    };

    // Root A installs -> preserves official binary.
    let _ = install_vscode_integration(&paths_a).unwrap();
    assert_eq!(
        std::fs::read(vscode_real_backup_path(&root_a)).unwrap(),
        real_bytes
    );

    // Root B takes over -> adopts Root A's backup before overwriting agy-shim.json.
    let lines_b = install_vscode_integration(&paths_b).unwrap();
    assert!(
        lines_b
            .iter()
            .any(|l| l.contains("adopted preserved official")),
        "{lines_b:?}"
    );
    assert_eq!(
        std::fs::read(vscode_real_backup_path(&root_b)).unwrap(),
        real_bytes
    );

    // Root A logs out -> Root B's shim and backup remain intact.
    let _ = remove_vscode_integration(&paths_a);
    assert!(vscode_shim_owned_by_root(&home, &root_b));
    assert!(!root_a.join(VSCODE_STATE_FILE).exists());
    assert!(!root_a.join(VSCODE_REAL_DIR).exists());

    // Root B logs out -> original official binary is restored to ~/.gemini/bin/agy!
    let _ = remove_vscode_integration(&paths_b);
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Foreign);
    assert_eq!(std::fs::read(&gemini_entry).unwrap(), real_bytes);
    assert!(!gemini_bin.join(SHIM_RECORD).exists());
    assert!(!root_b.join(VSCODE_STATE_FILE).exists());
    assert!(!root_b.join(VSCODE_REAL_DIR).exists());
}

#[test]
fn desktop_only_init_target_and_doctor_allow_missing_cli() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let vscode_bin = paths.vscode_bin();

    // Neither CLI nor Desktop -> fails closed mentioning both.
    let err = resolve_init_install_targets(false, false, &paths.home, &vscode_bin)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("agy") && err.contains("Antigravity Desktop App"),
        "{err}"
    );
    // Desktop-only -> succeeds and skips CLI shim installation.
    assert!(!resolve_init_install_targets(false, true, &paths.home, &vscode_bin).unwrap());
    // CLI present -> installs CLI shims.
    assert!(resolve_init_install_targets(true, false, &paths.home, &vscode_bin).unwrap());
    assert!(resolve_init_install_targets(true, true, &paths.home, &vscode_bin).unwrap());

    // Gateway mode active with NO CLI binary, NO shims, NO ~/.gemini tokens.
    crate::agy_gateway::commit_gateway_mode(
        &paths.root,
        "https://gw.example.com",
        "sk-desktop-only-test-key",
    )
    .unwrap();
    let mut report = crate::DoctorReport::new();
    check_antigravity_with_desktop(&mut report, None, &paths, std::ffi::OsStr::new(""), true);
    assert_eq!(report.counts(), (0, 0));
}

#[test]
fn seed_cli_onboarding_creates_merges_preserves_and_guards() {
    // 1. Creates file when missing.
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let settings = home.join(CLI_SETTINGS_FILE);
    assert!(seed_cli_onboarding_settings(&home).is_empty());
    let raw = std::fs::read_to_string(&settings).unwrap();
    assert!(raw.ends_with('\n'));
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["onboardingComplete"], true);
    assert_eq!(parsed["consumerOnboardingComplete"], true);

    // 2. Preserves existing keys and adds only missing onboarding keys.
    let dir2 = tempfile::tempdir().unwrap();
    let home2 = dir2.path().join("home");
    let settings2 = home2.join(CLI_SETTINGS_FILE);
    std::fs::create_dir_all(settings2.parent().unwrap()).unwrap();
    std::fs::write(&settings2, r#"{"theme":"dark","onboardingComplete":false}"#).unwrap();
    assert!(seed_cli_onboarding_settings(&home2).is_empty());
    let parsed2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&settings2).unwrap()).unwrap();
    assert_eq!(parsed2["theme"], "dark");
    // Explicit existing value (even false) is never overwritten.
    assert_eq!(parsed2["onboardingComplete"], false);
    assert_eq!(parsed2["consumerOnboardingComplete"], true);

    // 3. Does not rewrite when no keys are missing (preserves exact bytes).
    let compact = br#"{"onboardingComplete":false,"consumerOnboardingComplete":true,"x":1}"#;
    std::fs::write(&settings2, compact).unwrap();
    assert!(seed_cli_onboarding_settings(&home2).is_empty());
    assert_eq!(std::fs::read(&settings2).unwrap(), compact);

    // 4. Invalid JSON and non-object JSON are left untouched with a warning.
    for bad in [b"{not-json".as_slice(), b"[1,2,3]".as_slice()] {
        std::fs::write(&settings2, bad).unwrap();
        let warnings = seed_cli_onboarding_settings(&home2);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with("warning:"), "{warnings:?}");
        assert_eq!(std::fs::read(&settings2).unwrap(), bad);
    }

    // 5. Symlinked .gemini, .gemini/antigravity-cli, or settings.json are refused.
    #[cfg(unix)]
    {
        let target_dir = dir2.path().join("outside-dir");
        let target_file = dir2.path().join("outside.json");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(&target_file, b"{}").unwrap();

        // Symlinked settings.json
        let sym_home_file = dir2.path().join("sym-file-home");
        let sym_settings = sym_home_file.join(CLI_SETTINGS_FILE);
        std::fs::create_dir_all(sym_settings.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target_file, &sym_settings).unwrap();
        let w = seed_cli_onboarding_settings(&sym_home_file);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].starts_with("warning:") && w[0].contains("symlink"),
            "{w:?}"
        );
        assert_eq!(std::fs::read(&target_file).unwrap(), b"{}");

        // Symlinked .gemini/antigravity-cli
        let sym_home_cli = dir2.path().join("sym-cli-home");
        std::fs::create_dir_all(sym_home_cli.join(".gemini")).unwrap();
        std::os::unix::fs::symlink(&target_dir, sym_home_cli.join(".gemini/antigravity-cli"))
            .unwrap();
        let w = seed_cli_onboarding_settings(&sym_home_cli);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].starts_with("warning:") && w[0].contains("symlink"),
            "{w:?}"
        );
        assert!(!target_dir.join("settings.json").exists());

        // Symlinked .gemini
        let sym_home_gemini = dir2.path().join("sym-gemini-home");
        std::fs::create_dir_all(&sym_home_gemini).unwrap();
        std::os::unix::fs::symlink(&target_dir, sym_home_gemini.join(".gemini")).unwrap();
        let w = seed_cli_onboarding_settings(&sym_home_gemini);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].starts_with("warning:") && w[0].contains("symlink"),
            "{w:?}"
        );
        assert!(!target_dir.join("antigravity-cli/settings.json").exists());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&settings).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn seed_cli_onboarding_handles_concurrent_create_and_edit() {
    // 1. Concurrent create while absent -> retries and merges instead of clobbering.
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let settings = home.join(CLI_SETTINGS_FILE);
    let warnings = seed_cli_onboarding_settings_with_hook(&home, |attempt| {
        if attempt == 0 {
            std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
            std::fs::write(&settings, r#"{"theme":"solarized"}"#).unwrap();
        }
    });
    assert!(warnings.is_empty(), "{warnings:?}");
    let merged: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&settings).unwrap()).unwrap();
    assert_eq!(merged["theme"], "solarized");
    assert_eq!(merged["onboardingComplete"], true);
    assert_eq!(merged["consumerOnboardingComplete"], true);

    // 2. Concurrent edit on existing file -> retries and merges latest content.
    let dir2 = tempfile::tempdir().unwrap();
    let home2 = dir2.path().join("home");
    let settings2 = home2.join(CLI_SETTINGS_FILE);
    std::fs::create_dir_all(settings2.parent().unwrap()).unwrap();
    std::fs::write(&settings2, r#"{"a":1}"#).unwrap();
    let warnings = seed_cli_onboarding_settings_with_hook(&home2, |attempt| {
        if attempt == 0 {
            std::fs::write(&settings2, r#"{"a":2,"onboardingComplete":false}"#).unwrap();
        }
    });
    assert!(warnings.is_empty(), "{warnings:?}");
    let merged2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&settings2).unwrap()).unwrap();
    assert_eq!(merged2["a"], 2);
    assert_eq!(merged2["onboardingComplete"], false);
    assert_eq!(merged2["consumerOnboardingComplete"], true);

    // 3. Persistent concurrent edits -> exhausts retries, warns, keeps latest user data.
    let dir3 = tempfile::tempdir().unwrap();
    let home3 = dir3.path().join("home");
    let settings3 = home3.join(CLI_SETTINGS_FILE);
    std::fs::create_dir_all(settings3.parent().unwrap()).unwrap();
    std::fs::write(&settings3, r#"{"seq":0}"#).unwrap();
    let warnings = seed_cli_onboarding_settings_with_hook(&home3, |attempt| {
        std::fs::write(&settings3, format!(r#"{{"seq":{}}}"#, attempt + 1)).unwrap();
    });
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("warning:") && warnings[0].contains("concurrently"),
        "{warnings:?}"
    );
    let final_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&settings3).unwrap()).unwrap();
    assert_eq!(final_val["seq"], 3);
    assert!(final_val.get("onboardingComplete").is_none());
}

#[test]
fn orphan_shim_record_validation_handles_shims_vscode_bin_and_rejections() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let shims = root.join(SHIMS_DIR);
    let vscode_lower = dir.path().join("home").join(".gemini").join("bin");
    let vscode_mixed = dir.path().join("home").join(".Gemini").join("Bin");
    let random_dir = dir.path().join("other").join("bin");
    let v2_ours = ShimRecord {
        version: 2,
        brand: Some(BRAND.binary_name.to_string()),
        program: root.join("bin.exe"),
        root: root.clone(),
        sha256: "0".repeat(64),
        previous_sha256: None,
    };
    let v2_other = ShimRecord {
        brand: Some("other-brand".to_string()),
        ..v2_ours.clone()
    };
    let v1_brandless = ShimRecord {
        version: 1,
        brand: None,
        ..v2_ours.clone()
    };
    let v2_relative_root = ShimRecord {
        root: PathBuf::from("relative/root"),
        ..v2_ours.clone()
    };

    // `<root>/shims` accepts matching v2 record.
    assert!(is_valid_orphan_shim_record(
        &v2_ours,
        &shims,
        Some(&shims),
        false
    ));
    // `<home>/.gemini/bin` accepts matching v2 record even though dir != `<root>/shims`.
    assert!(is_valid_orphan_shim_record(
        &v2_ours,
        &vscode_lower,
        Some(&shims),
        false
    ));
    // Windows case-insensitive check accepts `.Gemini/Bin`; Unix exact check rejects it.
    assert!(is_valid_orphan_shim_record(
        &v2_ours,
        &vscode_mixed,
        Some(&shims),
        true
    ));
    assert!(!is_valid_orphan_shim_record(
        &v2_ours,
        &vscode_mixed,
        Some(&shims),
        false
    ));
    assert!(dir_is_vscode_bin_with_case(&vscode_mixed, true));
    assert!(!dir_is_vscode_bin_with_case(&vscode_mixed, false));
    // Rejects wrong brand, v1 brandless, relative root, and unrelated dir.
    assert!(!is_valid_orphan_shim_record(
        &v2_other,
        &vscode_lower,
        Some(&shims),
        true
    ));
    assert!(!is_valid_orphan_shim_record(
        &v1_brandless,
        &vscode_lower,
        Some(&shims),
        true
    ));
    assert!(!is_valid_orphan_shim_record(
        &v2_relative_root,
        &vscode_lower,
        Some(&shims),
        true
    ));
    assert!(!is_valid_orphan_shim_record(
        &v2_ours,
        &random_dir,
        Some(&shims),
        true
    ));
}

#[cfg(unix)]
#[test]
fn install_vscode_refuses_foreign_brand_and_invalid_shim_records() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let gemini_bin = paths.vscode_bin();
    std::fs::create_dir_all(&gemini_bin).unwrap();
    let gemini_entry = entry_path(&gemini_bin);
    let record_path = gemini_bin.join(SHIM_RECORD);
    let entry_bytes = b"#!/bin/sh\necho some-binary\n";
    std::fs::write(&gemini_entry, entry_bytes).unwrap();
    std::fs::set_permissions(&gemini_entry, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Foreign-brand v2 record: refused cleanly, entry untouched, no backup created.
    let foreign_rec = ShimRecord {
        version: 2,
        brand: Some("other-brand".to_string()),
        program: paths.root.join("other-brand"),
        root: paths.root.clone(),
        sha256: "0".repeat(64),
        previous_sha256: None,
    };
    std::fs::write(&record_path, serde_json::to_vec(&foreign_rec).unwrap()).unwrap();
    let err = install_vscode_integration(&paths).unwrap_err().to_string();
    assert!(err.contains("other-brand"), "{err}");
    assert!(err.contains(SHIM_RECORD), "{err}");
    assert!(
        err.contains(gemini_entry.file_name().unwrap().to_str().unwrap()),
        "{err}"
    );
    assert_eq!(std::fs::read(&gemini_entry).unwrap(), entry_bytes);
    assert!(!vscode_real_backup_path(&paths.root).exists());

    // 2. Corrupt/unparseable agy-shim.json: refused cleanly naming agy-shim.json, entry untouched.
    std::fs::write(&record_path, b"{not json").unwrap();
    let err = install_vscode_integration(&paths).unwrap_err().to_string();
    assert!(err.contains(SHIM_RECORD), "{err}");
    assert!(err.contains("not a valid"), "{err}");
    assert_eq!(std::fs::read(&gemini_entry).unwrap(), entry_bytes);
    assert!(!vscode_real_backup_path(&paths.root).exists());

    // 3. Brandless v1 agy-shim.json: refused cleanly naming agy-shim.json, entry untouched.
    let v1 = serde_json::json!({
        "version": 1,
        "program": paths.root.join("old-bin"),
        "root": paths.root,
        "sha256": "0".repeat(64),
    });
    std::fs::write(&record_path, serde_json::to_vec(&v1).unwrap()).unwrap();
    let err = install_vscode_integration(&paths).unwrap_err().to_string();
    assert!(err.contains(SHIM_RECORD), "{err}");
    assert_eq!(std::fs::read(&gemini_entry).unwrap(), entry_bytes);
    assert!(!vscode_real_backup_path(&paths.root).exists());

    // 4. Symlink agy-shim.json: refused cleanly naming agy-shim.json, entry untouched.
    std::fs::remove_file(&record_path).unwrap();
    let target = dir.path().join("record-target.json");
    std::fs::write(&target, b"{}").unwrap();
    std::os::unix::fs::symlink(&target, &record_path).unwrap();
    let err = install_vscode_integration(&paths).unwrap_err().to_string();
    assert!(err.contains(SHIM_RECORD), "{err}");
    assert_eq!(std::fs::read(&gemini_entry).unwrap(), entry_bytes);
    assert!(!vscode_real_backup_path(&paths.root).exists());
}

#[cfg(unix)]
#[test]
fn install_vscode_backs_up_official_binary_when_our_stale_record_exists() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let gemini_bin = paths.vscode_bin();
    std::fs::create_dir_all(&gemini_bin).unwrap();
    let gemini_entry = entry_path(&gemini_bin);
    let official_bytes = b"#!/bin/sh\necho official-after-vscode-autoupdate\n";
    std::fs::write(&gemini_entry, official_bytes).unwrap();
    std::fs::set_permissions(&gemini_entry, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Simulate VS Code auto-update overwriting `agy` while our own brand's v2
    // `agy-shim.json` remains beside it.
    let stale_rec = ShimRecord {
        version: 2,
        brand: Some(BRAND.binary_name.to_string()),
        program: std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap(),
        root: paths.root.clone(),
        sha256: "0".repeat(64),
        previous_sha256: None,
    };
    std::fs::write(
        gemini_bin.join(SHIM_RECORD),
        serde_json::to_vec(&stale_rec).unwrap(),
    )
    .unwrap();
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Foreign);

    let lines = install_vscode_integration(&paths).unwrap();
    assert!(
        lines.iter().any(|l| l.contains("preserved official")),
        "{lines:?}"
    );
    let backup = vscode_real_backup_path(&paths.root);
    assert_eq!(std::fs::read(&backup).unwrap(), official_bytes);
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Ours);

    let _ = remove_vscode_integration(&paths);
    assert_eq!(std::fs::read(&gemini_entry).unwrap(), official_bytes);
    assert!(!gemini_bin.join(SHIM_RECORD).exists());
    assert!(!backup.exists());
}

#[test]
fn shim_record_matches_root_rejects_other_root_and_foreign_brand() {
    let dir = tempfile::tempdir().unwrap();
    let root_a = dir.path().join("root-a");
    let root_b = dir.path().join("root-b");
    std::fs::create_dir_all(&root_a).unwrap();
    std::fs::create_dir_all(&root_b).unwrap();
    let record_path = dir.path().join(SHIM_RECORD);

    let rec_b = ShimRecord {
        version: 2,
        brand: Some(BRAND.binary_name.to_string()),
        program: root_b.join("bin"),
        root: root_b.clone(),
        sha256: "0".repeat(64),
        previous_sha256: None,
    };
    std::fs::write(&record_path, serde_json::to_vec(&rec_b).unwrap()).unwrap();
    assert!(shim_record_matches_root(&record_path, &root_b));
    assert!(!shim_record_matches_root(&record_path, &root_a));

    let foreign = ShimRecord {
        brand: Some("other-brand".to_string()),
        ..rec_b.clone()
    };
    std::fs::write(&record_path, serde_json::to_vec(&foreign).unwrap()).unwrap();
    assert!(!shim_record_matches_root(&record_path, &root_b));

    let rel_root = ShimRecord {
        root: PathBuf::from("relative/root"),
        ..rec_b
    };
    std::fs::write(&record_path, serde_json::to_vec(&rel_root).unwrap()).unwrap();
    assert!(!shim_record_matches_root(&record_path, &root_b));

    std::fs::write(&record_path, b"{bad json").unwrap();
    assert!(!shim_record_matches_root(&record_path, &root_b));
}

#[cfg(unix)]
#[test]
fn refresh_helper_does_not_claim_other_roots_vscode_shim() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let root_a = dir.path().join("root-a");
    let root_b = dir.path().join("root-b");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&root_a).unwrap();
    std::fs::create_dir_all(&root_b).unwrap();
    let paths_b = Paths {
        root: root_b.clone(),
        home: home.clone(),
    };
    let _ = install_vscode_integration(&paths_b).unwrap();
    let gemini_bin = vscode_bin_dir(&home);
    assert!(vscode_bin_owned_by_root_for_refresh(&gemini_bin, &root_b));
    assert!(!vscode_bin_owned_by_root_for_refresh(&gemini_bin, &root_a));
    let _ = remove_vscode_integration(&paths_b);
}

#[cfg(unix)]
#[test]
fn install_vscode_validates_orphan_shim_record_when_entry_absent() {
    let dir = tempfile::tempdir().unwrap();
    let paths = sandbox_paths(dir.path());
    let gemini_bin = paths.vscode_bin();
    std::fs::create_dir_all(&gemini_bin).unwrap();
    let gemini_entry = entry_path(&gemini_bin);
    let record_path = gemini_bin.join(SHIM_RECORD);
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Absent);

    // 1. Absent entry + foreign-brand agy-shim.json -> refused cleanly.
    let foreign_raw = serde_json::to_vec(&ShimRecord {
        version: 2,
        brand: Some("aitp-other".to_string()),
        program: paths.root.join("aitp-other"),
        root: paths.root.clone(),
        sha256: "0".repeat(64),
        previous_sha256: None,
    })
    .unwrap();
    std::fs::write(&record_path, &foreign_raw).unwrap();
    let err = install_vscode_integration(&paths).unwrap_err().to_string();
    assert!(err.contains("aitp-other"), "{err}");
    assert!(err.contains(SHIM_RECORD), "{err}");
    assert!(!gemini_entry.exists());
    assert_eq!(std::fs::read(&record_path).unwrap(), foreign_raw);

    // 2. Absent entry + corrupt agy-shim.json -> refused cleanly.
    std::fs::write(&record_path, b"{corrupt").unwrap();
    let err = install_vscode_integration(&paths).unwrap_err().to_string();
    assert!(err.contains(SHIM_RECORD), "{err}");
    assert!(!gemini_entry.exists());
    assert_eq!(std::fs::read(&record_path).unwrap(), b"{corrupt");

    // 3. Absent entry + brandless v1 agy-shim.json -> refused cleanly.
    let v1_raw = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "program": paths.root.join("old-bin"),
        "root": paths.root,
        "sha256": "0".repeat(64),
    }))
    .unwrap();
    std::fs::write(&record_path, &v1_raw).unwrap();
    let err = install_vscode_integration(&paths).unwrap_err().to_string();
    assert!(err.contains(SHIM_RECORD), "{err}");
    assert!(!gemini_entry.exists());
    assert_eq!(std::fs::read(&record_path).unwrap(), v1_raw);

    // 4. Absent entry + symlink agy-shim.json -> refused cleanly.
    std::fs::remove_file(&record_path).unwrap();
    let target = dir.path().join("orphan-target.json");
    std::fs::write(&target, b"{}").unwrap();
    std::os::unix::fs::symlink(&target, &record_path).unwrap();
    let err = install_vscode_integration(&paths).unwrap_err().to_string();
    assert!(err.contains(SHIM_RECORD), "{err}");
    assert!(!gemini_entry.exists());
    assert!(
        std::fs::symlink_metadata(&record_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // 5. Absent entry + valid same-brand v2 agy-shim.json -> recovers cleanly.
    std::fs::remove_file(&record_path).unwrap();
    let valid_ours = ShimRecord {
        version: 2,
        brand: Some(BRAND.binary_name.to_string()),
        program: std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap(),
        root: paths.root.clone(),
        sha256: "0".repeat(64),
        previous_sha256: None,
    };
    std::fs::write(&record_path, serde_json::to_vec(&valid_ours).unwrap()).unwrap();
    let _ = install_vscode_integration(&paths).unwrap();
    assert_eq!(entry_owner(&gemini_bin), EntryOwner::Ours);
    let _ = remove_vscode_integration(&paths);
}
