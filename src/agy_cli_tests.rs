use super::*;
use crate::agy_credentials::{Credential, PendingCredential};

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|arg| arg.to_string()).collect()
}

#[test]
fn commands_parse() {
    assert_eq!(
        parse(&args(&["login"])).unwrap(),
        AgyCommand::Login {
            no_browser: false,
            replace: false
        }
    );
    assert_eq!(
        parse(&args(&["login", "--replace", "--no-browser"])).unwrap(),
        AgyCommand::Login {
            no_browser: true,
            replace: true
        }
    );
    assert!(parse(&args(&["login", "--force"])).is_err());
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
    assert!(parse_entry(&args(&["login"])).is_err());
    assert!(parse_entry(&args(&["login", "--no-browser"])).is_err());
    assert!(parse_entry(&args(&["logout"])).is_err());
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

#[test]
fn placeholders_are_recognized_by_shape_or_record() {
    let placeholder = creds::new_placeholder();
    assert!(creds::is_placeholder_shape(&placeholder));
    assert!(is_own_placeholder(&placeholder, None));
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
    // A recorded placeholder of another shape still counts.
    let mut file = CredentialFile::empty();
    file.active = Some(Credential {
        refresh_token: "1//real".into(),
        placeholder: "recorded-placeholder".into(),
        created_at: "2026-12-17T00:00:00Z".into(),
    });
    file.pending = Some(PendingCredential {
        login_id: "id".into(),
        refresh_token: "1//pending".into(),
        placeholder: "pending-placeholder".into(),
        created_at: "2026-12-17T00:00:00Z".into(),
    });
    assert!(is_own_placeholder("recorded-placeholder", Some(&file)));
    assert!(is_own_placeholder("pending-placeholder", Some(&file)));
    // The real token is never "ours".
    assert!(!is_own_placeholder("1//real", Some(&file)));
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
    #[cfg(unix)]
    {
        let real = dir.path().join("real");
        write_token(&real, "abc");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert!(matches!(read_agy_token(&path), AgyToken::Unusable(_)));
    }
}

#[test]
fn logout_removes_only_a_placeholder_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    let path = agy_token_path(dir.path());
    let session = agy_session_path(&path);
    // agy's own sign-in: kept, marker too.
    write_token(&path, "1//0gREAL");
    std::fs::write(&session, b"").unwrap();
    remove_agy_files_if_ours(&path, None).unwrap();
    assert!(path.exists() && session.exists());
    // Unreadable: kept.
    std::fs::write(&path, b"{").unwrap();
    remove_agy_files_if_ours(&path, None).unwrap();
    assert!(path.exists() && session.exists());
    // A placeholder: both go.
    write_token(&path, &creds::new_placeholder());
    remove_agy_files_if_ours(&path, None).unwrap();
    assert!(!path.exists() && !session.exists());
    // Nothing there: no error.
    remove_agy_files_if_ours(&path, None).unwrap();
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
    assert!(is_rendered_block(&block));
    // Added to an empty file, and after text without a final newline.
    assert_eq!(
        edit_shell_text("", &block, None).unwrap(),
        Some(block.clone())
    );
    let text = "export A=1";
    let added = edit_shell_text(text, &block, None).unwrap().unwrap();
    assert_eq!(added, format!("export A=1\n{block}"));
    // Run again: unchanged.
    assert_eq!(edit_shell_text(&added, &block, None).unwrap(), None);
    // Another root: the block is replaced in place, text around it kept.
    let moved = render_shell_block(Path::new("/srv/aitp/shims"));
    let with_tail = format!("{added}alias x=y\n");
    let replaced = edit_shell_text(&with_tail, &moved, None).unwrap().unwrap();
    assert_eq!(replaced, format!("export A=1\n{moved}alias x=y\n"));
    // A block changed by hand is never rewritten nor removed.
    let edited = with_tail.replace("export PATH ;;", "export PATH; echo hi ;;");
    assert!(edit_shell_text(&edited, &moved, None).is_err());
    assert!(remove_shell_block(&edited, None).is_err());
    // ... unless it is exactly what was recorded.
    let recorded = &edited[edited.find("# >>>").unwrap()..edited.find("alias").unwrap()];
    assert_eq!(
        remove_shell_block(&edited, Some(recorded)).unwrap(),
        Some("export A=1\nalias x=y\n".into())
    );
    // Damaged markers: refused.
    let (start, end) = markers();
    for damaged in [
        format!("{start}\n"),
        format!("{end}\n{start}\n"),
        format!("{block}{block}"),
        format!("x\n{end}\n"),
    ] {
        assert!(
            edit_shell_text(&damaged, &block, None).is_err(),
            "{damaged}"
        );
        assert!(remove_shell_block(&damaged, None).is_err(), "{damaged}");
    }
    // Removal leaves the rest byte for byte.
    assert_eq!(
        remove_shell_block(&with_tail, None).unwrap(),
        Some("export A=1\nalias x=y\n".into())
    );
    assert_eq!(remove_shell_block("export A=1\n", None).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn the_shell_block_puts_the_entry_first_once() {
    let dir = tempfile::tempdir().unwrap();
    let shims = dir.path().join("it's a dir").join(SHIMS_DIR);
    let rc = dir.path().join("rc");
    std::fs::write(&rc, render_shell_block(&shims)).unwrap();
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(r#". "$1"; . "$1"; printf %s "$PATH""#)
        .arg("sh")
        .arg(&rc)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{}:/usr/bin:/bin", shims.display())
    );
}

#[cfg(unix)]
#[test]
fn shell_files_are_edited_in_place_never_through_links() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let shims = dir.path().join(SHIMS_DIR);
    // A login profile that does not exist is skipped; an rc file is created.
    let profile = dir.path().join(".profile");
    assert_eq!(
        apply_shell_block(&profile, &shims, None, false).unwrap(),
        ShellEdit::Skipped
    );
    let bashrc = dir.path().join(".bashrc");
    assert!(matches!(
        apply_shell_block(&bashrc, &shims, None, true).unwrap(),
        ShellEdit::Written(_)
    ));
    // The mode is kept.
    std::fs::write(&profile, "umask 022\n").unwrap();
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        apply_shell_block(&profile, &shims, None, false).unwrap(),
        ShellEdit::Written(_)
    ));
    let meta = std::fs::metadata(&profile).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert!(
        std::fs::read_to_string(&profile)
            .unwrap()
            .starts_with("umask 022\n# >>>")
    );
    assert!(matches!(
        apply_shell_block(&profile, &shims, None, false).unwrap(),
        ShellEdit::Unchanged(_)
    ));
    // A symbolic link is not followed.
    let zshrc = dir.path().join(".zshrc");
    std::os::unix::fs::symlink(&bashrc, &zshrc).unwrap();
    let before = std::fs::read(&bashrc).unwrap();
    assert!(matches!(
        apply_shell_block(&zshrc, &shims, None, true).unwrap(),
        ShellEdit::Refused(_)
    ));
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
