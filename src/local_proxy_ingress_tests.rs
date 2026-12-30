//! Wire-level regressions for shared versus Desktop-only proxy ingress.
use super::tests::{capture_gateway_requests, proof_test_state, test_ca};
use super::*;

fn state(root: Option<&std::path::Path>, upstream: Option<String>) -> Arc<State> {
    let (ca_cert_pem, ca_key_pem) = test_ca();
    Arc::new(
        State::for_process(Config {
            listen: "127.0.0.1:0".into(),
            base_url: "http://127.0.0.1:1".into(),
            api_key: "MOCK_GATEWAY".into(),
            claude: None,
            codex: None,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: false,
            desktop_browser_use: true,
            gateway_state_dir: None,
            desktop_config_root: root.map(std::path::Path::to_path_buf),
            upstream_proxy: upstream,
        })
        .unwrap(),
    )
}

async fn connection(
    state: Arc<State>,
    entry: EntryPoint,
) -> (TcpStream, tokio::task::JoinHandle<Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        handle_client_on(state, stream, peer, entry).await
    });
    (TcpStream::connect(address).await.unwrap(), task)
}

async fn head(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
        assert!(bytes.len() < 16384);
    }
    bytes
}

async fn tls_request(state: Arc<State>, entry: EntryPoint, host: &str, request: &[u8]) -> Vec<u8> {
    tls_round_trip(state, entry, host, request, false).await
}

/// Like `tls_request`, but an upgraded (101) or kept-alive answer ends the
/// exchange instead of waiting for the proxy to close the connection.
async fn tls_exchange(state: Arc<State>, entry: EntryPoint, host: &str, request: &[u8]) -> Vec<u8> {
    tls_round_trip(state, entry, host, request, true).await
}

async fn tls_round_trip(
    state: Arc<State>,
    entry: EntryPoint,
    host: &str,
    request: &[u8],
    open_ended: bool,
) -> Vec<u8> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(&state.ca_cert_pem)) {
        roots.add(cert.unwrap()).unwrap();
    }
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let (mut stream, task) = connection(state, entry).await;
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        head(&mut stream).await,
        b"HTTP/1.1 200 Connection Established\r\n\r\n"
    );
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    let mut tls = connector.connect(name, stream).await.unwrap();
    tls.write_all(request).await.unwrap();
    let mut response = Vec::new();
    while open_ended && !response.ends_with(b"\r\n\r\n") {
        match timeout(Duration::from_secs(5), tls.read_u8())
            .await
            .unwrap()
        {
            Ok(byte) => response.push(byte),
            Err(_) => break,
        }
    }
    if response.starts_with(b"HTTP/1.1 101") {
        // An upgraded relay stays open; the head is the answer.
        task.abort();
        return response;
    }
    let head_text = String::from_utf8_lossy(&response).to_ascii_lowercase();
    if !head_text.contains("\r\nconnection: close\r\n")
        && let Some(length) = head_text
            .split("\r\n")
            .find_map(|line| line.strip_prefix("content-length: "))
            .and_then(|value| value.trim().parse::<usize>().ok())
    {
        // A kept-alive answer ends at its declared length.
        let mut body = vec![0; length];
        timeout(Duration::from_secs(5), tls.read_exact(&mut body))
            .await
            .unwrap()
            .unwrap();
        response.extend(body);
        task.abort();
        return response;
    }
    // The existing server closes the TCP stream without a TLS close_notify.
    let result = timeout(Duration::from_secs(5), tls.read_to_end(&mut response))
        .await
        .unwrap();
    if let Err(error) = result {
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }
    task.await.unwrap().unwrap();
    response
}

#[tokio::test]
async fn main_claude_connect_is_a_byte_tunnel_with_or_without_desktop_identity() {
    let root = tempfile::tempdir().unwrap();
    for initialized in [false, true] {
        if initialized {
            crate::claude_desktop::Identity::prepare(root.path()).unwrap();
        }
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = upstream.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let request = read_http_request(&mut reader).await.unwrap();
            assert_eq!(request.method, "CONNECT");
            assert_eq!(request.target, "claude.ai:443");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut opaque = [0u8; 12];
            reader.read_exact(&mut opaque).await.unwrap();
            assert_eq!(&opaque, b"NOT_TLS_DATA");
            reader.get_mut().write_all(b"UPSTREAM_REPLY").await.unwrap();
        });
        let (mut client, task) = connection(
            state(Some(root.path()), Some(format!("http://{address}"))),
            EntryPoint::Main,
        )
        .await;
        client
            .write_all(b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(
            head(&mut client).await,
            b"HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        client.write_all(b"NOT_TLS_DATA").await.unwrap();
        let mut reply = [0u8; 14];
        timeout(Duration::from_secs(5), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"UPSTREAM_REPLY");
        drop(client);
        server.await.unwrap();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn main_oauth_update_and_profile_keep_the_original_response_bytes() {
    let root = tempfile::tempdir().unwrap();
    crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    // Corrupt Desktop state must also have no effect on main-port CLI clients.
    fs::write(
        root.path().join("desktop/claude/state/identity.json"),
        b"broken",
    )
    .unwrap();
    for path in ["/v1/oauth/token", "/api/desktop/linux/x64/deb/latest"] {
        let raw = format!(
            "POST {path} HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
        let response = tls_request(
            state(Some(root.path()), None),
            EntryPoint::Main,
            ANTHROPIC_HOST,
            raw.as_bytes(),
        )
        .await;
        assert_eq!(
            response,
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
    }
    let response = tls_request(
        state(Some(root.path()), None),
        EntryPoint::Main,
        ANTHROPIC_HOST,
        b"GET /api/oauth/profile HTTP/1.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response, b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}");
}

#[tokio::test]
async fn main_preserves_provider_and_reserved_bearers_and_does_not_inspect_email() {
    let (url, server) = capture_gateway_requests(2, 0).await;
    let (mut state, root) = proof_test_state(&url);
    state.gateway_session = std::sync::OnceLock::new();
    crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    fs::write(
        root.path().join("desktop/claude/state/identity.json"),
        b"broken",
    )
    .unwrap();
    let state = Arc::new(state);
    let body = r#"{"system":"The user's email address is fixture@example.invalid"}"#;
    let tokens = ["sk-ant-MOCK_ONLY", "ktest-desktop-claude-FOREIGN"];
    for token in tokens {
        let raw = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer {token}\r\nCookie: original-cookie\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = tls_request(
            Arc::clone(&state),
            EntryPoint::Main,
            ANTHROPIC_HOST,
            raw.as_bytes(),
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
    }
    let (requests, _) = server.await.unwrap();
    for (request, token) in requests.iter().zip(tokens) {
        assert_eq!(
            header_value(&request.headers, "authorization"),
            Some(format!("Bearer {token}").as_str())
        );
        assert_eq!(
            header_value(&request.headers, "cookie"),
            Some("original-cookie")
        );
        assert!(header_value(&request.headers, "x-api-key").is_none());
        assert_eq!(request.body, body.as_bytes());
    }
}

/// The Preserve table without provider profiles. Refused in every
/// distribution (401, nothing sent): several `Authorization` or `x-api-key`
/// headers, both kinds together, a non-Bearer scheme, and any program's
/// local secret (another's or this program's own exact shape) in either
/// header. Unchanged: one Bearer forwarded as it is and signed with it
/// (also look-alikes of the shape), only `x-api-key` forwarded together
/// with the filled route Bearer, and no credential filled with the route
/// Bearer.
#[tokio::test]
async fn main_preserve_refuses_ambiguous_and_foreign_credentials_and_keeps_the_rest() {
    let other = format!("other-local-{}", "A".repeat(43));
    let aitp = format!("aitp-local-{}", "Zz09-_".repeat(7) + "w");
    let own = crate::local_secret::issue();
    let placeholder = format!("ktest-local-proxy-placeholder-{}", "A".repeat(25));
    // (extra request headers, forwarded Authorization values, forwarded
    // x-api-key values, signed bearer)
    type Row<'a> = (Vec<(&'a str, String)>, Vec<String>, Vec<&'a str>, String);
    let allowed: Vec<Row> = vec![
        (
            vec![("Authorization", "Bearer sk-test-client".into())],
            vec!["Bearer sk-test-client".into()],
            vec![],
            "sk-test-client".into(),
        ),
        (
            vec![("x-api-key", "sk-test-only-key".into())],
            vec!["Bearer MOCK_ONLY_GATEWAY".into()],
            vec!["sk-test-only-key"],
            "MOCK_ONLY_GATEWAY".into(),
        ),
        (
            vec![],
            vec!["Bearer MOCK_ONLY_GATEWAY".into()],
            vec![],
            "MOCK_ONLY_GATEWAY".into(),
        ),
        (
            vec![("Authorization", format!("Bearer {placeholder}"))],
            vec![format!("Bearer {placeholder}")],
            vec![],
            placeholder.clone(),
        ),
    ];
    let refused: Vec<(Vec<(&str, String)>, &str)> = vec![
        (
            vec![
                ("Authorization", "Bearer sk-test-client".into()),
                ("Authorization", "Bearer sk-test-other".into()),
            ],
            "重复或冲突",
        ),
        (
            vec![
                ("Authorization", "Bearer sk-test-client".into()),
                ("x-api-key", "sk-test-client".into()),
            ],
            "重复或冲突",
        ),
        (
            vec![
                ("x-api-key", "sk-test-a".into()),
                ("X-API-Key", "sk-test-b".into()),
            ],
            "重复或冲突",
        ),
        (
            vec![("Authorization", "Basic c2stdGVzdA==".into())],
            "非 Bearer",
        ),
        (vec![("Authorization", format!("Bearer {other}"))], "other"),
        (vec![("x-api-key", other.clone())], "other"),
        (vec![("Authorization", format!("Bearer {aitp}"))], "aitp"),
        // This program's own exact shape: no local secret is used without
        // provider profiles.
        (
            vec![("Authorization", format!("Bearer {own}"))],
            "这个版本不使用本机密钥",
        ),
        (vec![("x-api-key", own.clone())], "这个版本不使用本机密钥"),
    ];
    let (url, server) = capture_gateway_requests(allowed.len(), 0).await;
    let (state, _root) = proof_test_state(&url);
    let state = Arc::new(state);
    let request = |headers: &[(&str, String)]| {
        let mut raw = String::from("POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n");
        for (name, value) in headers {
            raw.push_str(&format!("{name}: {value}\r\n"));
        }
        raw.push_str("Connection: close\r\nContent-Length: 2\r\n\r\n{}");
        raw
    };
    for (headers, text) in &refused {
        let response = tls_request(
            Arc::clone(&state),
            EntryPoint::Main,
            ANTHROPIC_HOST,
            request(headers).as_bytes(),
        )
        .await;
        let text_response = String::from_utf8_lossy(&response);
        assert!(
            text_response.starts_with("HTTP/1.1 401"),
            "{headers:?}: {text_response}"
        );
        assert!(text_response.contains(text), "{headers:?}: {text_response}");
        assert!(text_response.contains("authentication_error"));
        assert!(
            !text_response.contains(&other)
                && !text_response.contains(&aitp)
                && !text_response.contains(&own),
            "the refused value is never echoed: {text_response}"
        );
    }
    for (headers, ..) in &allowed {
        let response = tls_request(
            Arc::clone(&state),
            EntryPoint::Main,
            ANTHROPIC_HOST,
            request(headers).as_bytes(),
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 200"), "{headers:?}");
    }
    // Only the allowed requests arrived, in order, with the credential
    // headers and signature the unchanged forwarder gives them (values and
    // count per header; the forwarder itself is not changed).
    let (captured, _) = server.await.unwrap();
    assert_eq!(captured.len(), allowed.len());
    for (request, (_, authorization, api_keys, signed)) in captured.iter().zip(&allowed) {
        let values = |name: &str| -> Vec<&str> {
            request
                .headers
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
                .collect()
        };
        assert_eq!(&values("authorization"), authorization);
        assert_eq!(&values("x-api-key"), api_keys);
        assert_eq!(
            values(crate::gateway_test::SIGNATURE_HEADER),
            [super::tests::test_signature("POST", &url, "/v1/messages", signed).as_str()]
        );
        assert_eq!(request.body, b"{}");
    }
}

#[tokio::test]
async fn desktop_missing_and_corrupt_identity_are_explicit_http_errors() {
    let root = tempfile::tempdir().unwrap();
    for corrupt in [false, true] {
        if corrupt {
            crate::claude_desktop::Identity::prepare(root.path()).unwrap();
            fs::write(
                root.path().join("desktop/claude/state/identity.json"),
                b"{MOCK_SECRET_BROKEN",
            )
            .unwrap();
        }
        for (host, path) in [
            ("claude.ai", "/api/account"),
            (ANTHROPIC_HOST, "/v1/oauth/token"),
            (ANTHROPIC_HOST, "/v1/messages"),
        ] {
            let response = tls_request(
                state(Some(root.path()), None),
                EntryPoint::ClaudeDesktop,
                host,
                format!("GET {path} HTTP/1.1\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await;
            let text = String::from_utf8(response).unwrap();
            assert!(text.starts_with("HTTP/1.1 503"));
            assert!(text.contains(if corrupt {
                "desktop_identity_invalid"
            } else {
                "desktop_identity_missing"
            }));
            assert!(!text.contains("MOCK_SECRET"));
        }
    }
}

#[tokio::test]
async fn desktop_classification_works_without_client_proof_storage() {
    let root = tempfile::tempdir().unwrap();
    crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    let state = state(Some(root.path()), None);
    assert!(state.gateway_state_dir.is_none());
    for (host, path, code) in [
        ("claude.ai", "/api/account", 200),
        ("claude.ai", "/api/unknown", 501),
        ("claude.ai", "/%61pi/account", 400),
        (ANTHROPIC_HOST, "/v1/oauth/token", 400),
        (ANTHROPIC_HOST, "/api/desktop/linux/x64/deb/latest", 204),
    ] {
        let method = if path == "/v1/oauth/token" {
            "POST"
        } else {
            "GET"
        };
        let response = tls_request(
            Arc::clone(&state),
            EntryPoint::ClaudeDesktop,
            host,
            format!("{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert!(
            String::from_utf8(response)
                .unwrap()
                .starts_with(&format!("HTTP/1.1 {code}"))
        );
    }
    for token in ["sk-ant-MOCK_ONLY", "ktest-desktop-claude-FOREIGN"] {
        let response = tls_request(Arc::clone(&state), EntryPoint::ClaudeDesktop, ANTHROPIC_HOST,
            format!("POST /v1/messages HTTP/1.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes()).await;
        assert!(response.starts_with(b"HTTP/1.1 401"));
    }
}

#[tokio::test]
async fn certificate_control_identifies_the_entry_without_changing_main_bytes() {
    for (entry, count) in [(EntryPoint::Main, 4), (EntryPoint::ClaudeDesktop, 2)] {
        let (mut stream, task) = connection(state(None, None), entry).await;
        stream
            .write_all(b"CONNECT certificate.ktest.local:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let response = String::from_utf8(head(&mut stream).await).unwrap();
        let pins = response
            .lines()
            .find_map(|l| l.strip_prefix("x-ktest-leaf-spki-sha256: "))
            .unwrap();
        assert_eq!(pins.split(',').count(), count);
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn run_without_desktop_identity_keeps_only_main_entry_and_creates_no_desktop_state() {
    let root = tempfile::tempdir().unwrap();
    assert!(
        crate::claude_desktop::bind_if_initialized(Some(root.path()), "127.0.0.1:0")
            .await
            .unwrap()
            .is_none()
    );
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap();
    let (ca_cert_pem, ca_key_pem) = test_ca();
    let cfg = Config {
        listen: address.to_string(),
        base_url: "http://127.0.0.1:1".into(),
        api_key: "MOCK_ONLY".into(),
        claude: None,
        codex: None,
        ca_cert_pem,
        ca_key_pem,
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: true,
        gateway_state_dir: None,
        desktop_config_root: Some(root.path().to_path_buf()),
        upstream_proxy: Some("direct".into()),
    };
    drop(reservation);
    let task = tokio::spawn(run(cfg));
    let mut stream = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(stream) = TcpStream::connect(address).await {
                break stream;
            }
            assert!(
                !task.is_finished(),
                "proxy exited before accepting connections"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    stream
        .write_all(b"CONNECT certificate.ktest.local:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    // A control response proves run() has completed listener setup.
    let response = timeout(Duration::from_secs(5), head(&mut stream))
        .await
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(!root.path().join("desktop/claude").exists());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

/// Like the Ctrl-C listener it replaces, a shutdown future is made anew for
/// every turn of the accept loop, and the one that completes ends the run.
#[tokio::test]
async fn run_makes_a_shutdown_future_for_every_accept_turn() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap();
    let (ca_cert_pem, ca_key_pem) = test_ca();
    let cfg = Config {
        listen: address.to_string(),
        base_url: "http://127.0.0.1:1".into(),
        api_key: "MOCK_ONLY".into(),
        claude: None,
        codex: None,
        ca_cert_pem,
        ca_key_pem,
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: true,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".into()),
    };
    drop(reservation);
    let made = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(AtomicBool::new(false));
    let shutdown = {
        let (made, release) = (Arc::clone(&made), Arc::clone(&release));
        move || {
            made.fetch_add(1, Ordering::SeqCst);
            let stop = release.load(Ordering::SeqCst);
            async move {
                if stop {
                    Ok(())
                } else {
                    std::future::pending().await
                }
            }
        }
    };
    let task = tokio::spawn(run_with_profiles(
        cfg,
        None,
        EnvContext::process(),
        shutdown,
    ));
    // One answered connection is one more turn of the accept loop.
    let answered = || async {
        let mut stream = timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(stream) = TcpStream::connect(address).await {
                    break stream;
                }
                assert!(!task.is_finished(), "proxy exited early");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        stream
            .write_all(b"CONNECT certificate.ktest.local:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let response = timeout(Duration::from_secs(5), head(&mut stream))
            .await
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"));
    };
    for turn in 1..=3 {
        answered().await;
        // The first turn's future, then one per accepted connection.
        assert_eq!(made.load(Ordering::SeqCst), turn + 1);
    }
    assert!(!task.is_finished());
    release.store(true, Ordering::SeqCst);
    answered().await;
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(made.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn main_openai_replace_drops_a_stray_x_api_key() {
    let (url, server) = capture_gateway_requests(1, 0).await;
    let (mut state, _root) = proof_test_state(&url);
    state.gateway_session = std::sync::OnceLock::new();
    let response = tls_request(
        Arc::new(state),
        EntryPoint::Main,
        OPENAI_HOST,
        b"POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer MOCK_PLACEHOLDER\r\nx-api-key: original-key\r\nCookie: original-cookie\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    let (requests, _) = server.await.unwrap();
    assert_eq!(
        header_value(&requests[0].headers, "authorization"),
        Some("Bearer MOCK_ONLY_GATEWAY")
    );
    assert_eq!(header_value(&requests[0].headers, "cookie"), None);
    assert_eq!(header_value(&requests[0].headers, "x-api-key"), None);
}

#[tokio::test]
async fn desktop_plaintext_canonical_hosts_are_rejected() {
    for host in ["claude.ai.", "CLAUDE.AI.", "API.ANTHROPIC.COM."] {
        let (mut stream, task) = connection(state(None, None), EntryPoint::ClaudeDesktop).await;
        stream.write_all(format!("GET http://{host}/api/account HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer MOCK_ONLY\r\nCookie: sessionKey=MOCK_ONLY\r\n\r\n").as_bytes()).await.unwrap();
        assert!(head(&mut stream).await.starts_with(b"HTTP/1.1 400"));
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn desktop_settings_put_requires_session_and_fragment_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    let id = crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    let state = state(Some(root.path()), None);
    for (cookie, status) in [("", "401"), ("sessionKey=wrong", "401")] {
        let raw = format!(
            "PUT /api/claude_code/organizations/{}/user_settings HTTP/1.1\r\nHost: claude.ai\r\nCookie: {cookie}\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}",
            id.organization
        );
        let response = tls_request(
            Arc::clone(&state),
            EntryPoint::ClaudeDesktop,
            "claude.ai",
            raw.as_bytes(),
        )
        .await;
        assert!(String::from_utf8_lossy(&response).starts_with(&format!("HTTP/1.1 {status}")));
        assert!(
            !root
                .path()
                .join("desktop/claude/state/settings.json")
                .exists()
        );
    }
    let raw = format!(
        "PUT /api/claude_code/organizations/{}/user_settings HTTP/1.1\r\nHost: claude.ai\r\nCookie: sessionKey={}\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}",
        id.organization, id.session
    );
    assert!(
        tls_request(
            Arc::clone(&state),
            EntryPoint::ClaudeDesktop,
            "claude.ai",
            raw.as_bytes()
        )
        .await
        .starts_with(b"HTTP/1.1 200")
    );
    for path in [
        "/api#x",
        "/page?query=#x",
        "/api/desktop/linux/x64/deb/latest#x",
    ] {
        let raw = format!("GET {path} HTTP/1.1\r\nHost: claude.ai\r\nConnection: close\r\n\r\n");
        assert!(
            tls_request(
                Arc::clone(&state),
                EntryPoint::ClaudeDesktop,
                "claude.ai",
                raw.as_bytes()
            )
            .await
            .starts_with(b"HTTP/1.1 400")
        );
    }
}

#[tokio::test]
async fn desktop_never_injects_the_route_key_without_its_placeholder() {
    let root = tempfile::tempdir().unwrap();
    crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    let state = state(Some(root.path()), None);
    for headers in [
        "Connection: close\r\n",
        "x-api-key: ktest-desktop-claude-FOREIGN\r\nConnection: close\r\n",
        "x-api-key: MOCK_ONLY\r\nCookie: sessionKey=MOCK_ONLY\r\nConnection: close\r\n",
        "Authorization: Bearer ordinary-ktest-key\r\nConnection: close\r\n",
        "Authorization: Bearer ordinary-ktest-key\r\nConnection: authorization, close\r\n",
    ] {
        for path in ["/v1/messages", "/v1/messages/count_tokens", "/v1/models"] {
            let response = tls_request(
                Arc::clone(&state),
                EntryPoint::ClaudeDesktop,
                ANTHROPIC_HOST,
                format!("POST {path} HTTP/1.1\r\n{headers}Content-Length: 2\r\n\r\n{{}}")
                    .as_bytes(),
            )
            .await;
            let text = String::from_utf8(response).unwrap();
            assert!(
                text.starts_with("HTTP/1.1 401"),
                "{headers:?} {path}: {text}"
            );
            assert!(text.contains("invalid_local_desktop_token"));
        }
    }
}

#[tokio::test]
async fn desktop_listener_does_not_mitm_openai_hosts() {
    for host in [
        OPENAI_HOST,
        CHATGPT_HOST,
        CHAT_OPENAI_HOST,
        CHATGPT_AUX_HOST,
    ] {
        assert!(EntryPoint::Main.manages(host));
        assert!(!EntryPoint::ClaudeDesktop.manages(host));
        let (mut stream, task) = connection(state(None, None), EntryPoint::ClaudeDesktop).await;
        stream
            .write_all(
                format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        assert!(head(&mut stream).await.starts_with(b"HTTP/1.1 502"));
        assert!(task.await.unwrap().is_err());
    }
    for host in ["claude.ai", ANTHROPIC_HOST] {
        assert!(EntryPoint::ClaudeDesktop.manages(host));
    }
    assert!(!EntryPoint::Main.manages("claude.ai"));
}

/// The third signing exit: every page of the Claude Desktop model catalog is
/// signed for its final target (encoded `after_id`) with the route key.
#[tokio::test]
async fn claude_model_catalog_pages_are_each_signed_with_the_route_key() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut captured = Vec::new();
        for body in [
            r#"{"data":[{"id":"m-1"}],"has_more":true,"last_id":"m 1/x"}"#,
            r#"{"data":[{"id":"m-2"}],"has_more":false}"#,
        ] {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let request = read_http_request(&mut reader).await.unwrap();
                if request.target.ends_with("/client/devices/enroll") {
                    reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                        .await
                        .unwrap();
                    continue;
                }
                captured.push(request);
                reader
                    .get_mut()
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                break;
            }
        }
        captured
    });
    let (state, root) = proof_test_state(&url);
    let identity = crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    let models = claude_desktop::models(&state, &identity).await.unwrap();
    assert_eq!(
        models
            .iter()
            .map(|model| model["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["m-1", "m-2"]
    );
    let captured = server.await.unwrap();
    for (request, target) in captured
        .iter()
        .zip(["/v1/models", "/v1/models?after_id=m+1%2Fx"])
    {
        assert_eq!(request.target, target);
        assert_eq!(
            header_value(&request.headers, "authorization"),
            Some("Bearer MOCK_ONLY_GATEWAY")
        );
        // Every page is signed for its own target.
        assert_eq!(
            header_value(&request.headers, crate::gateway_test::SIGNATURE_HEADER),
            Some(super::tests::test_signature("GET", &url, target, "MOCK_ONLY_GATEWAY").as_str())
        );
    }
}

/// Without a Gateway extension nothing is loaded, stored or signed, while
/// the brand's sensitive inbound headers are still never relayed.
#[tokio::test]
async fn no_gateway_extension_stores_and_signs_nothing() {
    static NONE: crate::gateway::NoGatewayExtension = crate::gateway::NoGatewayExtension;
    let (url, server) = capture_gateway_requests(1, 0).await;
    let (mut state, root) = proof_test_state(&url);
    state.gateway = &NONE;
    state.gateway_session = std::sync::OnceLock::new();
    let state_dir = tempfile::tempdir().unwrap();
    state.gateway_state_dir = Some(state_dir.path().to_path_buf());
    let state = Arc::new(state);
    state.start_gateway_session();
    let response = tls_request(
        Arc::clone(&state),
        EntryPoint::Main,
        ANTHROPIC_HOST,
        b"POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nx-ktest-client-proof: v1.MOCK_SPOOFED\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    let (requests, enrollments) = server.await.unwrap();
    assert!(enrollments.is_empty());
    assert_eq!(
        header_value(&requests[0].headers, "x-ktest-client-proof"),
        None
    );
    assert_eq!(fs::read_dir(state_dir.path()).unwrap().count(), 0);
    drop(root);
}

/// Inbound copies of the brand's sensitive headers and of the extension's
/// reserved headers are stripped from the first request on, also while no
/// Gateway session has started (none signs then).
#[tokio::test]
async fn reserved_headers_are_stripped_before_any_session_starts() {
    let (url, server) = capture_gateway_requests(1, 0).await;
    let (mut state, _root) = proof_test_state(&url);
    state.gateway_session = std::sync::OnceLock::new();
    let state = Arc::new(state);
    let response = tls_request(
        Arc::clone(&state),
        EntryPoint::Main,
        ANTHROPIC_HOST,
        b"POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nX-KTEST-Client-Proof: v1.MOCK_SPOOFED\r\nX-Test-Gateway-Signature: MOCK_SPOOFED\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    let (requests, _) = server.await.unwrap();
    for name in [
        "x-ktest-client-proof",
        crate::gateway_test::SIGNATURE_HEADER,
    ] {
        assert_eq!(header_value(&requests[0].headers, name), None, "{name}");
    }
}

/// A test extension that reserves a header outside the brand's sensitive
/// set and records every signing request.
struct TestProof;
static TEST_PROOF: TestProof = TestProof;
/// (transport, gateway, method, target, bearer) of each signing request.
type SignedRequest = (
    crate::gateway::Transport,
    String,
    String,
    String,
    Option<String>,
);
static SIGNED: std::sync::Mutex<Vec<SignedRequest>> = std::sync::Mutex::new(Vec::new());

struct TestProofSession;

impl crate::gateway::GatewayExtension for TestProof {
    fn signature_headers(&self) -> &'static [&'static str] {
        // `user-agent` is on the Claude public fetch allowlist: reserving it
        // proves that exit consults the extension, not only its allowlist.
        &["x-test-proof", "user-agent"]
    }

    fn start(
        &self,
        _start: crate::gateway::GatewayStart,
    ) -> Arc<dyn crate::gateway::GatewaySession> {
        Arc::new(TestProofSession)
    }
}

impl crate::gateway::GatewaySession for TestProofSession {
    fn sign(&self, input: &crate::gateway::SignInput<'_>) -> Vec<(String, String)> {
        SIGNED.lock().unwrap().push((
            input.transport,
            input.gateway.to_string(),
            input.method.to_string(),
            input.target.to_string(),
            input.bearer.map(str::to_string),
        ));
        vec![(
            "x-test-proof".to_string(),
            format!("signed {} {}", input.method, input.target),
        )]
    }
}

fn signed_for(gateway: &str) -> Vec<(crate::gateway::Transport, String, String, Option<String>)> {
    SIGNED
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, url, ..)| url == gateway)
        .map(|(transport, _, method, target, bearer)| {
            (*transport, method.clone(), target.clone(), bearer.clone())
        })
        .collect()
}

/// Reserved inbound headers come from the extension the proxy runs with, not
/// only from the brand: before the session starts nothing is signed and the
/// spoofed header is dropped; afterwards the managed TLS exit signs.
#[tokio::test]
async fn extension_reserved_headers_are_stripped_and_signed_on_managed_tls() {
    let (url, server) = capture_gateway_requests(2, 0).await;
    let (mut state, _root) = proof_test_state(&url);
    state.gateway = &TEST_PROOF;
    state.gateway_session = std::sync::OnceLock::new();
    let state = Arc::new(state);
    let request = b"POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nX-Test-Proof: spoofed\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}";
    // First request: the session has not started.
    let response = tls_request(
        Arc::clone(&state),
        EntryPoint::Main,
        ANTHROPIC_HOST,
        request,
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    state.start_gateway_session();
    let response = tls_request(
        Arc::clone(&state),
        EntryPoint::Main,
        ANTHROPIC_HOST,
        request,
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    let (requests, _) = server.await.unwrap();
    assert_eq!(header_value(&requests[0].headers, "x-test-proof"), None);
    let proofs = requests[1]
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("x-test-proof"))
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>();
    assert_eq!(proofs, ["signed POST /v1/messages"]);
    assert_eq!(
        signed_for(&url),
        [(
            crate::gateway::Transport::Http,
            "POST".to_string(),
            "/v1/messages".to_string(),
            Some("MOCK_ONLY_GATEWAY".to_string())
        )]
    );
}

#[tokio::test]
async fn extension_reserved_headers_are_dropped_by_plain_http_proxy_and_claude_public_fetch() {
    let request = super::tests::relay_plain_http_proxy_request_with(
        vec![
            ("X-Test-Proof".to_string(), "spoofed".to_string()),
            ("X-Custom".to_string(), "kept".to_string()),
        ],
        &TEST_PROOF,
    )
    .await
    .to_ascii_lowercase();
    assert!(request.contains("\r\nx-custom: kept\r\n"), "{request}");
    assert!(!request.contains("x-test-proof"), "{request}");
    assert!(!claude_desktop::public_request_header(
        "X-Test-Proof",
        &TEST_PROOF
    ));
    // Allowlisted, yet reserved by this extension: refused.
    assert!(!claude_desktop::public_request_header(
        "User-Agent",
        &TEST_PROOF
    ));
    assert!(claude_desktop::public_request_header(
        "User-Agent",
        crate::runtime::gateway()
    ));
    assert!(claude_desktop::public_request_header("accept", &TEST_PROOF));
}

#[test]
fn extension_reserved_headers_are_not_copied_into_the_websocket_handshake() {
    let url = Url::parse("wss://gateway.ws-test.example/v1/responses?x=1").unwrap();
    let incoming = vec![
        ("X-Test-Proof".to_string(), "spoofed".to_string()),
        (
            "Sec-WebSocket-Key".to_string(),
            "dGhlIHNhbXBsZSBub25jZQ==".to_string(),
        ),
    ];
    let mut signed = None;
    let request = build_openai_websocket_request(
        &url,
        &incoming,
        "MOCK_ONLY_GATEWAY",
        &TEST_PROOF,
        |method, target| {
            signed = Some((method.to_string(), target.to_string()));
            vec![("x-test-proof", "signed handshake".to_string())]
        },
    )
    .unwrap();
    assert_eq!(
        signed,
        Some(("GET".to_string(), "/v1/responses?x=1".to_string()))
    );
    let values = request
        .headers()
        .get_all("x-test-proof")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(values, ["signed handshake"]);
    // Unsigned (session not ready): the spoofed value is still not copied.
    let request = build_openai_websocket_request(
        &url,
        &incoming,
        "MOCK_ONLY_GATEWAY",
        &TEST_PROOF,
        |_, _| Vec::new(),
    )
    .unwrap();
    assert!(request.headers().get("x-test-proof").is_none());
}

/// The model catalog exit hands the extension the finished request.
#[tokio::test]
async fn model_catalog_exit_passes_the_finished_request_to_the_extension() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let request = read_http_request(&mut reader).await.unwrap();
        let body = r#"{"data":[{"id":"m-1"}],"has_more":false}"#;
        reader
            .get_mut()
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        request
    });
    let (mut state, root) = proof_test_state(&url);
    // A configured key with surrounding spaces is used verbatim.
    state.default_route.api_key = Zeroizing::new(" MOCK_SPACED_KEY ".to_string());
    state.gateway = &TEST_PROOF;
    state.gateway_session = std::sync::OnceLock::new();
    let state = Arc::new(state);
    state.start_gateway_session();
    let identity = crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    claude_desktop::models(&state, &identity).await.unwrap();
    let request = server.await.unwrap();
    assert_eq!(
        header_value(&request.headers, "x-test-proof"),
        Some("signed GET /v1/models")
    );
    assert_eq!(
        signed_for(&url),
        [(
            crate::gateway::Transport::Http,
            "GET".to_string(),
            "/v1/models".to_string(),
            Some(" MOCK_SPACED_KEY ".to_string())
        )]
    );
}

/// Gateway that accepts requests forever and reports each one.
async fn recording_gateway() -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<IncomingRequest>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let Ok(request) = read_http_request(&mut reader).await else {
                continue;
            };
            if request.target.ends_with("/client/devices/enroll") {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await;
                continue;
            }
            let key = header_value(&request.headers, "sec-websocket-key").map(str::to_owned);
            let _ = sender.send(request);
            let Some(key) = key else {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await;
                continue;
            };
            let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
            let _ = reader
                .get_mut()
                .write_all(format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes())
                .await;
            // End the session with a proper closing handshake.
            let mut socket = tokio_tungstenite::WebSocketStream::from_raw_socket(
                reader.into_inner(),
                tungstenite::protocol::Role::Server,
                None,
            )
            .await;
            tokio::spawn(async move {
                let _ = socket.close(None).await;
                while let Some(Ok(_)) = futures_util::StreamExt::next(&mut socket).await {}
            });
        }
    });
    (url, receiver, task)
}

const WS_HEADERS: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";

/// Native Chat relay matrix: Gateway capability × user switch × HTTP/WS ×
/// chatgpt.com native paths and api.openai.com `/chatgpt/` paths. Codex
/// traffic and the local Desktop compatibility layer are never affected;
/// refused relay requests get the explicit JSON answer and never leave.
#[tokio::test]
async fn native_chat_relay_follows_the_gateway_capability_and_the_user_switch() {
    static NONE: crate::gateway::NoGatewayExtension = crate::gateway::NoGatewayExtension;
    for capability in [true, false] {
        for passthrough in [true, false] {
            let (url, mut forwarded, task) = recording_gateway().await;
            let (mut state, _root) = proof_test_state(&url);
            state.gateway_session = std::sync::OnceLock::new();
            state.chatgpt_chat_passthrough = passthrough;
            if !capability {
                state.gateway = &NONE;
            }
            let state = Arc::new(state);
            let relay = capability && passthrough;
            let cases: Vec<(&str, String, Option<&str>)> = vec![
                // (host, request, Gateway target when forwarded)
                (
                    CHATGPT_HOST,
                    "POST /backend-api/f/conversation HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".into(),
                    relay.then_some("/chatgpt/backend-api/f/conversation"),
                ),
                (
                    OPENAI_HOST,
                    "POST /chatgpt/backend-api/f/conversation HTTP/1.1\r\nHost: api.openai.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".into(),
                    // An already prefixed path never depended on the user
                    // switch; it follows the Gateway capability only.
                    capability.then_some("/chatgpt/backend-api/f/conversation"),
                ),
                (
                    CHATGPT_HOST,
                    "POST /backend-api/codex/images/generations HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".into(),
                    capability.then_some("/v1/codex/images/generations"),
                ),
                (
                    OPENAI_HOST,
                    "POST /v1/codex/images/generations HTTP/1.1\r\nHost: api.openai.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".into(),
                    capability.then_some("/v1/codex/images/generations"),
                ),
                (
                    CHATGPT_HOST,
                    "POST /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".into(),
                    Some("/v1/responses"),
                ),
                (
                    OPENAI_HOST,
                    "POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".into(),
                    Some("/v1/responses"),
                ),
                (
                    CHATGPT_HOST,
                    format!("GET /backend-api/celsius/ws/user HTTP/1.1\r\nHost: chatgpt.com\r\n{WS_HEADERS}\r\n"),
                    relay.then_some("/chatgpt/backend-api/celsius/ws/user"),
                ),
                (
                    OPENAI_HOST,
                    format!("GET /chatgpt/backend-api/celsius/ws/user HTTP/1.1\r\nHost: api.openai.com\r\n{WS_HEADERS}\r\n"),
                    capability.then_some("/chatgpt/backend-api/celsius/ws/user"),
                ),
                (
                    OPENAI_HOST,
                    format!("GET /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\n{WS_HEADERS}\r\n"),
                    Some("/v1/responses"),
                ),
            ];
            for (host, request, expected) in &cases {
                let label = format!(
                    "capability={capability} passthrough={passthrough} {host} {}",
                    request.lines().next().unwrap()
                );
                let response = tls_exchange(
                    Arc::clone(&state),
                    EntryPoint::Main,
                    host,
                    request.as_bytes(),
                )
                .await;
                match expected {
                    Some(target) => {
                        let seen = timeout(Duration::from_secs(5), forwarded.recv())
                            .await
                            .unwrap_or_else(|_| panic!("not forwarded: {label}"))
                            .unwrap();
                        assert_eq!(seen.target, *target, "{label}");
                        let status = if request.contains("Upgrade: websocket") {
                            "HTTP/1.1 101"
                        } else {
                            "HTTP/1.1 200"
                        };
                        assert!(
                            response.starts_with(status.as_bytes()),
                            "{label}: {}",
                            String::from_utf8_lossy(&response)
                        );
                    }
                    None => {
                        let text = String::from_utf8_lossy(&response);
                        assert!(text.starts_with("HTTP/1.1 501"), "{label}: {text}");
                        assert!(
                            text.contains("chat_mode_temporarily_disabled"),
                            "{label}: {text}"
                        );
                        assert!(forwarded.try_recv().is_err(), "forwarded anyway: {label}");
                    }
                }
            }
            // The local Desktop compatibility layer answers either way.
            let response = tls_exchange(
                Arc::clone(&state),
                EntryPoint::Main,
                CHATGPT_HOST,
                b"GET /backend-api/me HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(
                response.starts_with(b"HTTP/1.1 200"),
                "{}",
                String::from_utf8_lossy(&response)
            );
            assert!(forwarded.try_recv().is_err());
            task.abort();
        }
    }
}

/// Without a Chat relay the forwarder never extracts the device-proof cookie
/// nor rewrites a Chat initialization response, even when a request reaches
/// it directly.
#[tokio::test]
async fn no_chat_relay_means_no_device_cookie_and_no_preference_rewrite() {
    static NONE: crate::gateway::NoGatewayExtension = crate::gateway::NoGatewayExtension;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let upstream =
        br#"{"default_model_slug":"gpt-6-pro","intended_default_model_slug":"gpt-6-pro"}"#;
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let captured = read_http_request(&mut reader).await.unwrap();
        reader
            .get_mut()
            .write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", upstream.len()).as_bytes())
            .await
            .unwrap();
        reader.get_mut().write_all(upstream).await.unwrap();
        captured
    });
    let (mut state, root) = proof_test_state(&url);
    state.gateway = &NONE;
    state.gateway_session = std::sync::OnceLock::new();
    // The user switch is on: only the missing capability holds both back.
    state.chatgpt_chat_passthrough = true;
    let preferences = root.path().join(".codex-global-state.json");
    fs::write(
        &preferences,
        br#"{"electron-persisted-atom-state":{"chatgpt-last-selected-model-v1":{"slug":"gpt-5-6-thinking"}}}"#,
    )
    .unwrap();
    let request = IncomingRequest {
        method: "POST".into(),
        target: "/chatgpt/backend-api/conversation/init".into(),
        http_version: "HTTP/1.1".into(),
        body: br#"{"conversation_origin":null,"requested_default_model":null}"#.to_vec(),
        headers: vec![(
            "Cookie".into(),
            "session=MOCK_ONLY_AUTH; _devicecheck=MOCK_ONLY_PROOF".into(),
        )],
    };
    let (mut writer, mut output) = tokio::io::duplex(16384);
    forward_to_gateway_with_preferences_path(
        &state,
        &mut writer,
        request,
        true,
        GatewayRoute::OpenAI,
        CredentialPolicy::Replace,
        Some(&preferences),
    )
    .await
    .unwrap();
    drop(writer);
    let mut response = Vec::new();
    output.read_to_end(&mut response).await.unwrap();
    let captured = server.await.unwrap();
    assert_eq!(header_value(&captured.headers, "cookie"), None);
    let text = String::from_utf8_lossy(&response).to_ascii_lowercase();
    assert!(!text.contains("chat-preference-restored"), "{text}");
    // The upstream initialization answer passes through unrewritten.
    assert!(
        String::from_utf8_lossy(&response).contains(std::str::from_utf8(upstream).unwrap()),
        "{text}"
    );
}

/// Without a Chat relay, no spelling of a relay path gets through: dot
/// segments the outgoing URL would resolve, a bare `/chatgpt`, and a
/// `/chatgpt/` path sent to chatgpt.com — over HTTP and WebSocket alike.
#[tokio::test]
async fn no_chat_relay_refuses_every_spelling_of_a_relay_path() {
    static NONE: crate::gateway::NoGatewayExtension = crate::gateway::NoGatewayExtension;
    let (url, mut forwarded, task) = recording_gateway().await;
    let (mut state, _root) = proof_test_state(&url);
    state.gateway = &NONE;
    state.gateway_session = std::sync::OnceLock::new();
    state.chatgpt_chat_passthrough = true;
    let state = Arc::new(state);
    let targets = [
        // Case, trailing slash and alias-host spellings.
        (OPENAI_HOST, "/ChatGPT/backend-api/celsius/ws/user"),
        (OPENAI_HOST, "/v1/codex/images/generations/"),
        (OPENAI_HOST, "//chatgpt/backend-api/models"),
        (OPENAI_HOST, "/chatgpt#x"),
        (CHATGPT_HOST, "/backend-api/devicecheck#x"),
        (CHAT_OPENAI_HOST, "/Backend-API/f/conversation"),
        (CHATGPT_AUX_HOST, "/backend-api/codex/images/generations/"),
        (CHATGPT_HOST, "/backend-api/devicecheck/"),
        (
            OPENAI_HOST,
            "/v1/responses/../../chatgpt/backend-api/models",
        ),
        (
            OPENAI_HOST,
            "/v1/responses/%2e%2e/%2E%2E/chatgpt/backend-api/models",
        ),
        (OPENAI_HOST, "/v1/models/../codex/images/generations"),
        // Escapes a Gateway base path such as https://gateway/prefix.
        (
            OPENAI_HOST,
            "/v1/responses/../../../prefix/chatgpt/backend-api/models",
        ),
        (
            OPENAI_HOST,
            "/v1/responses/../../../prefix/v1/codex/images/generations",
        ),
        (OPENAI_HOST, "/v1/responses/.%2E/x"),
        (OPENAI_HOST, "/v1/responses/./compact"),
        (
            OPENAI_HOST,
            "/v1/responses\\..\\..\\chatgpt/backend-api/models",
        ),
        (OPENAI_HOST, "/chatgpt"),
        (OPENAI_HOST, "/chatgpt?x=1"),
        (CHATGPT_HOST, "/chatgpt/backend-api/f/conversation"),
        (
            CHATGPT_HOST,
            "/backend-api/codex/responses/../../../chatgpt/backend-api/f/conversation",
        ),
        (
            CHATGPT_HOST,
            "/backend-api/codex/models/../codex/images/edits",
        ),
    ];
    for (host, target) in targets {
        for websocket in [false, true] {
            let headers = if websocket {
                WS_HEADERS
            } else {
                "Connection: close\r\n"
            };
            let request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n");
            let response = tls_exchange(
                Arc::clone(&state),
                EntryPoint::Main,
                host,
                request.as_bytes(),
            )
            .await;
            let text = String::from_utf8_lossy(&response);
            let label = format!("{host} {target} websocket={websocket}");
            assert!(text.starts_with("HTTP/1.1 501"), "{label}: {text}");
            assert!(
                text.contains("chat_mode_temporarily_disabled"),
                "{label}: {text}"
            );
            assert!(forwarded.try_recv().is_err(), "forwarded anyway: {label}");
        }
    }
    task.abort();
}

/// The plain HTTP proxy holds the same Chat relay gate: without the
/// capability, absolute-form requests to relay paths on the OpenAI hosts
/// (any method, any alias host, any spelling) get the explicit 501 and
/// never leave; Codex and other traffic is forwarded as before. With the
/// capability nothing changes.
#[tokio::test]
async fn plain_http_proxy_holds_the_chat_relay_gate() {
    static NONE: crate::gateway::NoGatewayExtension = crate::gateway::NoGatewayExtension;
    let relay = [
        ("POST", "http://chatgpt.com/backend-api/f/conversation"),
        ("POST", "http://CHATGPT.COM./Backend-API/f/conversation"),
        ("GET", "http://chat.openai.com/backend-api/devicecheck/"),
        ("GET", "http://ab.chatgpt.com/celsius/ws/user"),
        (
            "POST",
            "http://api.openai.com/chatgpt/backend-api/f/conversation",
        ),
        ("GET", "http://api.openai.com/ChatGPT/backend-api/models"),
        ("GET", "http://api.openai.com/chatgpt"),
        ("POST", "http://api.openai.com/v1/codex/images/generations/"),
        (
            "POST",
            "http://api.openai.com/v1/responses/../../chatgpt/backend-api/models",
        ),
        ("POST", "http://chatgpt.com/backend-api/codex/images/edits"),
        ("HEAD", "http://api.openai.com/chatgpt/backend-api/models"),
        ("GET", "http://chatgpt.com/backend-api/devicecheck#x"),
        ("GET", "http://api.openai.com/chatgpt#x"),
        ("OPTIONS", "http://chatgpt.com/backend-api/f/conversation"),
    ];
    let open = [
        ("POST", "http://api.openai.com/v1/responses"),
        ("GET", "http://api.openai.com/v1/models"),
        ("POST", "http://chatgpt.com/backend-api/codex/responses"),
        ("GET", "http://example.com/chatgpt/backend-api/models"),
    ];
    for capability in [true, false] {
        let (proxy, mut forwarded, task) = recording_gateway().await;
        // Every forwarded request reaches the recorder as the upstream proxy.
        let mut state = state(None, Some(proxy));
        if !capability {
            Arc::get_mut(&mut state).unwrap().gateway = &NONE;
        }
        for (method, url) in relay.iter().chain(open.iter()) {
            let refused = !capability && relay.contains(&(method, url));
            let (mut stream, client) = connection(Arc::clone(&state), EntryPoint::Main).await;
            let length = if *method == "POST" {
                "Content-Length: 2\r\n\r\n{}"
            } else {
                "\r\n"
            };
            stream
                .write_all(format!("{method} {url} HTTP/1.1\r\nHost: x\r\n{length}").as_bytes())
                .await
                .unwrap();
            let mut response = Vec::new();
            timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
                .await
                .unwrap()
                .unwrap();
            let _ = client.await.unwrap();
            let text = String::from_utf8_lossy(&response);
            let label = format!("capability={capability} {method} {url}");
            if refused {
                assert!(text.starts_with("HTTP/1.1 501"), "{label}: {text}");
                assert!(
                    text.contains("chat_mode_temporarily_disabled"),
                    "{label}: {text}"
                );
                assert!(forwarded.try_recv().is_err(), "forwarded anyway: {label}");
            } else {
                assert!(text.starts_with("HTTP/1.1 200"), "{label}: {text}");
                let seen = timeout(Duration::from_secs(5), forwarded.recv())
                    .await
                    .unwrap_or_else(|_| panic!("not forwarded: {label}"))
                    .unwrap();
                assert_eq!(seen.method, *method, "{label}");
            }
        }
        task.abort();
    }
}

/// Without a Chat relay the forwarder never parses the device-proof cookie
/// (a malformed one raises no error) nor looks at the saved preference file;
/// with the relay both happen, which proves the probes observe them.
#[tokio::test]
async fn no_chat_relay_never_parses_the_device_cookie_nor_reads_preferences() {
    static NONE: crate::gateway::NoGatewayExtension = crate::gateway::NoGatewayExtension;
    for capability in [true, false] {
        let (url, mut forwarded, task) = recording_gateway().await;
        let (mut state, root) = proof_test_state(&url);
        state.gateway_session = std::sync::OnceLock::new();
        state.chatgpt_chat_passthrough = true;
        if !capability {
            state.gateway = &NONE;
        }
        let preferences = root.path().join(".codex-global-state.json");
        fs::write(
            &preferences,
            br#"{"electron-persisted-atom-state":{"chatgpt-last-selected-model-v1":{"slug":"gpt-5-6-thinking"}}}"#,
        )
        .unwrap();

        let duplicated = IncomingRequest {
            method: "GET".into(),
            target: "/chatgpt/backend-api/devicecheck".into(),
            http_version: "HTTP/1.1".into(),
            body: Vec::new(),
            headers: vec![(
                "Cookie".into(),
                "_devicecheck=MOCK_ONLY_FIRST; _devicecheck=MOCK_ONLY_SECOND".into(),
            )],
        };
        let result = forward_to_gateway_with_preferences_path(
            &state,
            &mut tokio::io::sink(),
            duplicated,
            true,
            GatewayRoute::OpenAI,
            CredentialPolicy::Replace,
            None,
        )
        .await;
        if capability {
            let error = format!("{:#}", result.unwrap_err());
            assert!(
                error.contains("invalid native Chat device proof"),
                "{error}"
            );
            assert!(forwarded.try_recv().is_err());
        } else {
            result.unwrap();
            let seen = forwarded.recv().await.unwrap();
            assert_eq!(header_value(&seen.headers, "cookie"), None);
        }

        let init = IncomingRequest {
            method: "POST".into(),
            target: "/chatgpt/backend-api/conversation/init".into(),
            http_version: "HTTP/1.1".into(),
            body: br#"{"conversation_origin":null,"requested_default_model":null}"#.to_vec(),
            headers: Vec::new(),
        };
        let before = super::preference_reads();
        forward_to_gateway_with_preferences_path(
            &state,
            &mut tokio::io::sink(),
            init,
            true,
            GatewayRoute::OpenAI,
            CredentialPolicy::Replace,
            Some(&preferences),
        )
        .await
        .unwrap();
        let reads = super::preference_reads() - before;
        assert_eq!(
            reads > 0,
            capability,
            "capability={capability} reads={reads}"
        );
        task.abort();
    }
}

/// Byte goldens of the Claude Desktop listener's own answers, with the test
/// brand's names (a distribution freezes its own bytes). The organization
/// id is a random UUID (`Identity::prepare`): only its format is frozen.
#[tokio::test]
async fn claude_desktop_local_answers_are_byte_identical() {
    let root = tempfile::tempdir().unwrap();
    let response = tls_request(
        state(Some(root.path()), None),
        EntryPoint::ClaudeDesktop,
        "claude.ai",
        b"GET /api/account HTTP/1.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        String::from_utf8(response).unwrap(),
        "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 104\r\nContent-Type: application/json\r\n\r\n{\"error\":\"desktop_identity_missing\",\"message\":\"Run ktest desktop claude to initialize this environment\"}"
    );

    let id = crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    let org = &id.organization;
    assert!(
        org.len() == 36
            && org
                .char_indices()
                .all(|(index, ch)| if matches!(index, 8 | 13 | 18 | 23) {
                    ch == '-'
                } else {
                    ch.is_ascii_hexdigit()
                }),
        "{org}"
    );
    let response = tls_request(
        state(Some(root.path()), None),
        EntryPoint::ClaudeDesktop,
        ANTHROPIC_HOST,
        format!(
            "GET /api/oauth/profile HTTP/1.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            id.access_token
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(
        String::from_utf8(response)
            .unwrap()
            .replace(org.as_str(), "<ORG-UUID>"),
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 312\r\nContent-Type: application/json\r\n\r\n{\"account\":{\"display_name\":\"KTEST Local Code\",\"email_address\":\"\"},\"organization\":{\"active_flags\":[],\"capabilities\":[\"chat\",\"claude_pro\",\"claude_code\"],\"created_at\":\"2026-01-01T00:00:00Z\",\"name\":\"KTEST Local Code\",\"rate_limit_tier\":\"default_claude_ai\",\"settings\":{},\"uuid\":\"<ORG-UUID>\"}}"
    );

    let response = tls_request(
        state(Some(root.path()), None),
        EntryPoint::ClaudeDesktop,
        "claude.ai",
        format!(
            "GET /api/zzz_unknown HTTP/1.1\r\nCookie: sessionKey={}\r\nConnection: close\r\n\r\n",
            id.session
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(
        String::from_utf8(response).unwrap(),
        "HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 120\r\nContent-Type: application/json\r\n\r\n{\"error\":{\"message\":\"This Desktop control endpoint is unavailable through KTEST.\",\"type\":\"desktop_control_unsupported\"}}"
    );

    fs::write(
        root.path().join("desktop/claude/state/identity.json"),
        b"{MOCK_ONLY_BROKEN",
    )
    .unwrap();
    let response = tls_request(
        state(Some(root.path()), None),
        EntryPoint::ClaudeDesktop,
        "claude.ai",
        b"GET /api/account HTTP/1.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        String::from_utf8(response).unwrap(),
        "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 124\r\nContent-Type: application/json\r\n\r\n{\"error\":\"desktop_identity_invalid\",\"message\":\"Repair the isolated Desktop identity file and relaunch ktest desktop claude\"}"
    );
}

/// Distinct sentinels, one per credential header type, so each type's
/// stripping and trace redaction is proven on its own. None contains another.
const SENTINEL_BEARER: &str = "MOCK_ONLY_SENTINEL_BEARER";
const SENTINEL_KEY_LOWER: &str = "MOCK_ONLY_SENTINEL_XKEY_LOWER";
const SENTINEL_KEY_UPPER: &str = "MOCK_ONLY_SENTINEL_XKEY_UPPER";
const SENTINEL_PROXY: &str = "MOCK_ONLY_SENTINEL_PROXY_BASIC";
const SENTINEL_COOKIE: &str = "MOCK_ONLY_SENTINEL_COOKIE";
const SENTINELS: [&str; 5] = [
    SENTINEL_BEARER,
    SENTINEL_KEY_LOWER,
    SENTINEL_KEY_UPPER,
    SENTINEL_PROXY,
    SENTINEL_COOKIE,
];

fn stray_credential_headers() -> String {
    format!(
        "Authorization: Bearer {SENTINEL_BEARER}\r\nx-api-key: {SENTINEL_KEY_LOWER}\r\nX-API-Key: {SENTINEL_KEY_UPPER}\r\nProxy-Authorization: Basic {SENTINEL_PROXY}\r\nCookie: session=\"{SENTINEL_COOKIE}\"\r\n"
    )
}

/// A body that repeats every sentinel bare, apart from its header.
fn sentinel_echo_body() -> String {
    serde_json::to_string(&SENTINELS).unwrap()
}

fn assert_no_sentinel(text: &str, label: &str) {
    for sentinel in SENTINELS {
        assert!(!text.contains(sentinel), "{label}: {sentinel} in {text}");
    }
}

fn assert_no_stray_credential(request: &IncomingRequest, authorization: &[&str], label: &str) {
    let seen: Vec<&str> = request
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(seen, authorization, "{label}");
    for name in ["x-api-key", "proxy-authorization", "cookie"] {
        assert_eq!(
            header_value(&request.headers, name),
            None,
            "{label}: {name}"
        );
    }
    for (_, value) in &request.headers {
        assert_no_sentinel(value, label);
    }
}

/// Codex HTTP and WebSocket substitute the route key: every incoming
/// credential header is dropped first, so the Gateway sees exactly one
/// Authorization, and the OpenAI trace never holds a credential value.
#[tokio::test]
async fn codex_replace_paths_drop_stray_credentials_and_trace_redacts_them() {
    let (url, mut forwarded, task) = recording_gateway().await;
    let (mut state, root) = proof_test_state(&url);
    state.gateway_session = std::sync::OnceLock::new();
    let trace_path = root.path().join("trace.jsonl");
    state.openai_trace = Some(Arc::new(OpenAITrace {
        file: Mutex::new(fs::File::create(&trace_path).unwrap()),
    }));
    let state = Arc::new(state);
    let credentials = stray_credential_headers();
    // The body repeats each sentinel: the trace redacts them by value too.
    let body = sentinel_echo_body();
    // A credential value under 8 characters: that request's text is
    // recorded as metadata only.
    let short_body = "{\"echo\":\"SHORT_7\"}";
    let cases = [
        (
            OPENAI_HOST,
            format!(
                "POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\n{credentials}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            "HTTP/1.1 200",
        ),
        (
            CHATGPT_HOST,
            format!(
                "POST /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\n{credentials}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            "HTTP/1.1 200",
        ),
        (
            OPENAI_HOST,
            format!(
                "GET /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\n{credentials}{WS_HEADERS}\r\n"
            ),
            "HTTP/1.1 101",
        ),
        (
            OPENAI_HOST,
            format!(
                "POST /v1/responses?echo=SHORT_7 HTTP/1.1\r\nHost: api.openai.com\r\nx-api-key: SHORT_7\r\nX-Echo: SHORT_7\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{short_body}",
                short_body.len()
            ),
            "HTTP/1.1 200",
        ),
    ];
    for (host, request, status) in &cases {
        let label = format!("{host} {}", request.lines().next().unwrap());
        let response = tls_exchange(
            Arc::clone(&state),
            EntryPoint::Main,
            host,
            request.as_bytes(),
        )
        .await;
        assert!(
            response.starts_with(status.as_bytes()),
            "{label}: {}",
            String::from_utf8_lossy(&response)
        );
        let seen = timeout(Duration::from_secs(5), forwarded.recv())
            .await
            .unwrap_or_else(|_| panic!("not forwarded: {label}"))
            .unwrap();
        assert_no_stray_credential(&seen, &["Bearer MOCK_ONLY_GATEWAY"], &label);
    }
    task.abort();
    let trace = fs::read_to_string(&trace_path).unwrap();
    assert_no_sentinel(&trace, "trace");
    assert!(!trace.contains("SHORT_7"), "{trace}");
    // One request record per case (WebSocket frames are recorded apart).
    let records: Vec<Value> = trace
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|record| record.get("headers").is_some())
        .collect();
    assert_eq!(records.len(), cases.len(), "{trace}");
    for record in &records[..3] {
        for name in [
            "authorization",
            "x-api-key",
            "proxy-authorization",
            "cookie",
        ] {
            assert_eq!(record["headers"][name], "<redacted>", "{name}: {record}");
        }
    }
    // The body's sentinels were replaced in place, not dropped (the quoted
    // cookie value is replaced with its quotes).
    let echoed = records[0]["body"].as_str().unwrap();
    assert_eq!(echoed.matches("<redacted>").count(), 5, "{echoed}");
    let short = &records[3];
    assert_eq!(short["headers"]["x-api-key"], "<redacted>");
    for field in [&short["path"], &short["body"], &short["headers"]["x-echo"]] {
        assert!(
            field["bytes"].is_u64() && field["sha256"].is_string(),
            "{short}"
        );
    }
}

/// Opens a TLS session to `host` through the proxy's CONNECT tunnel.
async fn tls_open(
    state: Arc<State>,
    entry: EntryPoint,
    host: &str,
) -> (
    tokio_rustls::client::TlsStream<TcpStream>,
    tokio::task::JoinHandle<Result<()>>,
) {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(&state.ca_cert_pem)) {
        roots.add(cert.unwrap()).unwrap();
    }
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let (mut stream, task) = connection(state, entry).await;
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        head(&mut stream).await,
        b"HTTP/1.1 200 Connection Established\r\n\r\n"
    );
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    (connector.connect(name, stream).await.unwrap(), task)
}

/// Relayed WebSocket text frames and close reasons are recorded without the
/// handshake's credential values, in both directions.
#[tokio::test]
async fn websocket_frame_trace_redacts_the_handshake_credentials() {
    use tungstenite::protocol::CloseFrame;
    use tungstenite::protocol::frame::coding::CloseCode;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let gateway = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let request = read_http_request(&mut reader).await.unwrap();
            let Some(key) = header_value(&request.headers, "sec-websocket-key") else {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await;
                continue;
            };
            let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
            reader
                .get_mut()
                .write_all(format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut socket = tokio_tungstenite::WebSocketStream::from_raw_socket(
                reader.into_inner(),
                tungstenite::protocol::Role::Server,
                None,
            )
            .await;
            let mut received = Vec::new();
            while let Some(Ok(message)) = socket.next().await {
                if let Message::Text(text) = &message {
                    let echo = format!("echo {}", text.as_str());
                    socket.send(Message::Text(echo.into())).await.unwrap();
                }
                let close = message.is_close();
                received.push(message);
                if close {
                    break;
                }
            }
            return (request, received);
        }
    });
    let (mut state, root) = proof_test_state(&url);
    state.gateway_session = std::sync::OnceLock::new();
    let trace_path = root.path().join("trace.jsonl");
    state.openai_trace = Some(Arc::new(OpenAITrace {
        file: Mutex::new(fs::File::create(&trace_path).unwrap()),
    }));
    let state = Arc::new(state);
    let (mut tls, task) = tls_open(Arc::clone(&state), EntryPoint::Main, OPENAI_HOST).await;
    let credentials = stray_credential_headers();
    tls.write_all(
        format!(
            "GET /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\n{credentials}{WS_HEADERS}\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        let byte = timeout(Duration::from_secs(5), tls.read_u8())
            .await
            .unwrap()
            .unwrap();
        response.push(byte);
    }
    assert!(
        response.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    let mut client = tokio_tungstenite::WebSocketStream::from_raw_socket(
        tls,
        tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    let text = format!("hello {}", SENTINELS.join(" "));
    client
        .send(Message::Text(text.clone().into()))
        .await
        .unwrap();
    // The relay itself is transparent: only the trace is redacted.
    let echo = timeout(Duration::from_secs(5), client.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echo, Message::Text(format!("echo {text}").into()));
    let reason = format!("bye {SENTINEL_BEARER} {SENTINEL_COOKIE}");
    client
        .send(Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: reason.clone().into(),
        })))
        .await
        .unwrap();
    let (handshake, received) = timeout(Duration::from_secs(5), gateway)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert_no_stray_credential(&handshake, &["Bearer MOCK_ONLY_GATEWAY"], "handshake");
    assert_eq!(received.len(), 2, "{received:?}");
    assert!(matches!(&received[1], Message::Close(Some(frame)) if frame.reason.as_str() == reason));
    let trace = fs::read_to_string(&trace_path).unwrap();
    assert_no_sentinel(&trace, "trace");
    let frames: Vec<(String, String, Value)> = trace
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|record| record["event"] == "frame")
        .map(|record| {
            (
                record["direction"].as_str().unwrap().to_string(),
                record["kind"].as_str().unwrap().to_string(),
                record["body"].clone(),
            )
        })
        .collect();
    let redacted = ["<redacted>"; 5].join(" ");
    assert_eq!(
        frames,
        [
            (
                "to_gateway".to_string(),
                "text".to_string(),
                Value::String(format!("hello {redacted}"))
            ),
            (
                "from_gateway".to_string(),
                "text".to_string(),
                Value::String(format!("echo hello {redacted}"))
            ),
            (
                "to_gateway".to_string(),
                "close".to_string(),
                Value::String("bye <redacted> <redacted>".to_string())
            ),
        ]
    );
}

/// The plain-HTTP proxy never sends a credential header to a managed host
/// over cleartext, a stray `x-api-key` included.
#[tokio::test]
async fn plain_http_to_managed_hosts_drops_every_credential_header() {
    let (proxy, mut forwarded, task) = recording_gateway().await;
    // Every forwarded request reaches the recorder as the upstream proxy.
    let state = state(None, Some(proxy));
    let credentials = stray_credential_headers();
    for url in [
        "http://api.openai.com/v1/responses",
        "http://api.anthropic.com/v1/messages",
        "http://chatgpt.com/backend-api/codex/responses",
    ] {
        let (mut stream, client) = connection(Arc::clone(&state), EntryPoint::Main).await;
        stream
            .write_all(
                format!(
                    "POST {url} HTTP/1.1\r\nHost: x\r\n{credentials}Content-Length: 2\r\n\r\n{{}}"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        let _ = client.await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200"), "{url}: {text}");
        let seen = timeout(Duration::from_secs(5), forwarded.recv())
            .await
            .unwrap_or_else(|_| panic!("not forwarded: {url}"))
            .unwrap();
        assert_no_stray_credential(&seen, &[], url);
    }
    task.abort();
}

/// Preserve paths are unchanged: the plain-HTTP proxy still relays an
/// unmanaged origin's own credentials, `x-api-key` included.
#[tokio::test]
async fn plain_http_to_unmanaged_hosts_still_relays_caller_credentials() {
    let request = super::tests::relay_plain_http_proxy_request_with(
        vec![
            ("Authorization".into(), "Bearer caller-own-token".into()),
            ("x-api-key".into(), "caller-own-key".into()),
            ("Cookie".into(), "session=caller-own".into()),
        ],
        crate::runtime::gateway(),
    )
    .await
    .to_ascii_lowercase();
    assert!(request.contains("\r\nauthorization: bearer caller-own-token\r\n"));
    assert!(request.contains("\r\nx-api-key: caller-own-key\r\n"));
    assert!(request.contains("\r\ncookie: session=caller-own\r\n"));
}

fn redactor(headers: &[(&str, &str)]) -> TraceRedactor {
    let headers: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    TraceRedactor::from_headers(&headers)
}

#[test]
fn trace_redactor_replaces_every_credential_value() {
    let all = redactor(&[
        ("X-Api-Key", "MOCK_ONLY_KEY_VALUE"),
        ("Authorization", "Bearer MOCK_ONLY_BEARER"),
        ("Cookie", "a=MOCK_ONLY_COOKIE; c=\"MOCK_ONLY_QUOTED\""),
        ("Proxy-Authorization", "Basic TU9DS19PTkxZOnBhc3M="),
        ("X-Other", "MOCK_ONLY_NOT_A_SECRET"),
    ]);
    assert!(!all.opaque);
    assert_eq!(
        all.text(
            "MOCK_ONLY_KEY_VALUE MOCK_ONLY_BEARER MOCK_ONLY_COOKIE MOCK_ONLY_QUOTED TU9DS19PTkxZOnBhc3M= MOCK_ONLY_NOT_A_SECRET"
        ),
        "<redacted> <redacted> <redacted> <redacted> <redacted> MOCK_ONLY_NOT_A_SECRET"
    );
    // A method or header name holding a value is replaced whole.
    assert_eq!(all.token("x-MOCK_ONLY_BEARER"), "<redacted>");
    assert_eq!(all.token("content-type"), "content-type");
    // Partly overlapping values are both removed, never half of one.
    let overlapping = redactor(&[
        ("x-api-key", "AAAA_BBBB_CCCC"),
        ("Cookie", "s=CCCC_DDDD_EEEE"),
    ]);
    assert_eq!(
        overlapping.text("x AAAA_BBBB_CCCC_DDDD_EEEE y"),
        "x <redacted> y"
    );
    // Overlapping occurrences of one value: nothing is left over.
    let repeated = redactor(&[("x-api-key", "AAAAAAAA")]);
    assert_eq!(repeated.text("x AAAAAAAAA y"), "x <redacted> y");
    assert_eq!(
        repeated.text("AAAAAAAAAAAAAAAA-AAAAAAAA"),
        "<redacted>-<redacted>"
    );
    // Exactly eight characters is still searched for.
    let eight = redactor(&[("x-api-key", "EIGHT_88")]);
    assert!(!eight.opaque);
    assert_eq!(eight.text("a EIGHT_88 b"), "a <redacted> b");
    // Over the budget: length and digest only, never scanned.
    let large = "x".repeat(TRACE_SCAN_BUDGET + 1);
    for value in [all.text(&large), all.bytes(large.as_bytes())] {
        assert_eq!(value["bytes"], TRACE_SCAN_BUDGET + 1);
        assert!(value["sha256"].is_string());
    }
}

#[test]
fn trace_redactor_records_metadata_only_for_a_short_credential_value() {
    for headers in [
        [("x-api-key", "SEVEN_7")],
        [("Authorization", "Bearer abc")],
        [("Cookie", "a=MOCK_ONLY_LONG_ENOUGH; b=x")],
    ] {
        let short = redactor(&headers);
        assert!(short.opaque, "{headers:?}");
        for value in [
            short.text("a SEVEN_7 abc x b"),
            short.bytes(b"a SEVEN_7 abc x b"),
        ] {
            assert_eq!(value["bytes"], 17, "{headers:?}");
            assert_eq!(
                value["sha256"],
                format!("{:x}", Sha256::digest(b"a SEVEN_7 abc x b")),
                "{headers:?}"
            );
        }
    }
    let short = redactor(&[("x-api-key", "SEVEN_7")]);
    assert_eq!(short.token("POST"), "POST");
    assert_eq!(short.token("x-SEVEN_7"), "<redacted>");
}

/// A route whose key is a local secret (an earlier version could save one)
/// is refused on its own: its HTTP requests and WebSocket handshakes get a
/// 503 with `x-should-retry: false` (honored by Claude Code; Codex does not
/// read it), nothing is sent; the other routes start and
/// forward normally.
#[tokio::test]
async fn a_route_key_that_is_a_local_secret_refuses_only_that_route() {
    let secret = format!("other-local-{}", "A".repeat(43));
    let (url, server) = capture_gateway_requests(1, 0).await;
    let (mut state, _root) = proof_test_state(&url);
    state.codex_route = Some(
        validate_route(
            "Codex",
            RouteConfig {
                base_url: url.clone(),
                api_key: secret.clone(),
            },
        )
        .unwrap(),
    );
    let state = Arc::new(state);
    for request in [
        "POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer MOCK_ONLY_CODEX\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}".to_string(),
        "GET /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer MOCK_ONLY_CODEX\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_string(),
    ] {
        let response =
            tls_request(Arc::clone(&state), EntryPoint::Main, OPENAI_HOST, request.as_bytes())
                .await;
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 503"), "{text}");
        assert!(
            text.to_ascii_lowercase()
                .contains("\r\nx-should-retry: false\r\n"),
            "{text}"
        );
        assert!(text.contains("route_key_is_local_secret"), "{text}");
        assert!(text.contains("init-codex"), "{text}");
        assert!(!text.contains(&secret), "{text}");
    }
    // The Claude route (here the default route) is unaffected.
    let response = tls_request(
        Arc::clone(&state),
        EntryPoint::Main,
        ANTHROPIC_HOST,
        b"POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    let (captured, _) = server.await.unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].target, "/v1/messages");
    assert_eq!(
        header_value(&captured[0].headers, "authorization"),
        Some("Bearer MOCK_ONLY_GATEWAY")
    );
}

/// Without provider profiles the three unchanged Preserve rows reach the
/// Gateway as before: method, target and version, and every header (name
/// case-insensitively, value as parsed) in order, then the body. The same
/// expectations pass on the release before this change.
#[tokio::test]
async fn main_preserve_unchanged_rows_are_pinned_on_the_wire() {
    let cases: [(&str, &str); 3] = [
        ("Authorization: Bearer sk-test-client\r\n", "sk-test-client"),
        ("x-api-key: sk-test-only-key\r\n", "MOCK_ONLY_GATEWAY"),
        ("", "MOCK_ONLY_GATEWAY"),
    ];
    let (url, server) = capture_gateway_requests(cases.len(), 0).await;
    let (state, _root) = proof_test_state(&url);
    let state = Arc::new(state);
    for (credential, _) in cases {
        let raw = format!(
            "POST /v1/messages?beta=true HTTP/1.1\r\nHost: api.anthropic.com\r\nUser-Agent: claude-cli/test\r\nanthropic-version: 2023-06-01\r\nanthropic-beta: oauth-2025-04-20\r\n{credential}Content-Type: application/json\r\nx-claude-code-session-id: s-1\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let response = tls_request(
            Arc::clone(&state),
            EntryPoint::Main,
            ANTHROPIC_HOST,
            raw.as_bytes(),
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
    }
    let (captured, _) = server.await.unwrap();
    let authority = url.strip_prefix("http://").unwrap();
    for (request, (credential, signed)) in captured.iter().zip(cases) {
        let signature =
            super::tests::test_signature("POST", &url, "/v1/messages?beta=true", signed);
        let mut expected: Vec<(String, String)> = vec![
            ("user-agent".into(), "claude-cli/test".into()),
            ("anthropic-version".into(), "2023-06-01".into()),
            ("anthropic-beta".into(), "oauth-2025-04-20".into()),
        ];
        match credential {
            "" => {}
            line => {
                let (name, value) = line.trim_end().split_once(": ").unwrap();
                expected.push((name.to_ascii_lowercase(), value.into()));
            }
        }
        expected.extend([
            ("content-type".into(), "application/json".into()),
            ("x-claude-code-session-id".into(), "s-1".into()),
        ]);
        if !credential.starts_with("Authorization") {
            expected.push(("authorization".into(), "Bearer MOCK_ONLY_GATEWAY".into()));
        }
        expected.extend([
            (
                crate::gateway_test::SIGNATURE_HEADER.to_ascii_lowercase(),
                signature,
            ),
            ("accept".into(), "*/*".into()),
            ("host".into(), authority.to_string()),
            ("content-length".into(), "2".into()),
        ]);
        let actual: Vec<(String, String)> = request
            .headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
            .collect();
        assert_eq!(
            (
                request.method.as_str(),
                request.target.as_str(),
                request.http_version.as_str()
            ),
            ("POST", "/v1/messages?beta=true", "HTTP/1.1")
        );
        assert_eq!(actual, expected, "{credential:?}");
        assert_eq!(request.body, b"{}");
    }
}

/// End-to-end Codex hot-switch without restarting the proxy:
/// 1. Codex HTTP request hits Mock Gateway A with Key A1.
/// 2. `codex-providers.json` switches to Provider B (non-loopback URL + custom
///    per-provider HTTP egress proxy + Key B2); the background poller picks it
///    up and publishes `codex-providers.applied.json`.
/// 3. Next Codex HTTP request on the exact same running `State` routes through
///    the new egress proxy with Key B2.
/// 4. Switching to a second account on Gateway A's same `base_url` (Key A2)
///    immediately delivers Key A2 to Gateway A.
#[tokio::test]
async fn codex_hot_switch_updates_upstream_key_and_egress_without_restart() {
    use crate::codex_providers::{CodexRouteRuntime, SPEC};
    use crate::provider_store::{EgressSetting, Secret};
    use crate::simple_provider_store::{self as simple, SimpleProviderInput, SimpleProviderStore};

    // Mock Gateway A accepts 2 requests (initial Key A1, then multi-account Key A2).
    let (url_a, server_a) = capture_gateway_requests(2, 0).await;
    // Mock HTTP egress proxy for Provider B accepts 1 proxied request for http://gateway-b.test/v1/responses.
    let (egress_proxy_b_url, server_proxy_b) = capture_gateway_requests(1, 0).await;

    let store_dir = tempfile::tempdir().unwrap();
    let mut store = SimpleProviderStore::new_empty();
    let id_a1 = store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("Gateway A Main".to_string()),
                base_url: url_a.clone(),
                api_key: Secret::new("sk-codex-MOCK_A1_1111"),
                egress: EgressSetting::parse("direct").unwrap(),
                source: "manual".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    let digest1 = simple::save(&SPEC, store_dir.path(), &store, None).unwrap();

    let (mut state, _root) = proof_test_state(&url_a);
    let codex_rt = Arc::new(CodexRouteRuntime::for_dir(
        store_dir.path().to_path_buf(),
        None,
    ));
    codex_rt.bound("127.0.0.1:19908");
    let poller = codex_rt.spawn_poller();
    state.codex_runtime = Some(Arc::clone(&codex_rt));
    let state = Arc::new(state);

    // Receipt for revision 1 is already written by bound().
    let receipt1 = simple::read_receipt(&SPEC, store_dir.path())
        .unwrap()
        .unwrap();
    assert_eq!(receipt1.applied_revision, 1);
    assert_eq!(receipt1.applied_active.as_deref(), Some(id_a1.as_str()));
    assert_eq!(receipt1.store_sha256.as_deref(), Some(digest1.as_str()));

    let codex_http_req = b"POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer MOCK_PLACEHOLDER_JWT\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}";

    // Request 1 -> Gateway A with Key A1.
    let resp1 = tls_request(
        Arc::clone(&state),
        EntryPoint::Main,
        OPENAI_HOST,
        codex_http_req,
    )
    .await;
    assert!(
        resp1.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&resp1)
    );

    // Hot-switch on disk to Provider B (non-loopback URL via custom egress proxy + Key B2).
    let id_b = store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("Gateway B Proxy".to_string()),
                base_url: "http://gateway-b.test".to_string(),
                api_key: Secret::new("sk-codex-MOCK_B2_2222"),
                egress: EgressSetting::parse(&egress_proxy_b_url).unwrap(),
                source: "manual".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    let digest2 = simple::save(&SPEC, store_dir.path(), &store, None).unwrap();

    // Wait for background poller to publish receipt for revision 2 (no restart!).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(r)) = simple::read_receipt(&SPEC, store_dir.path())
            && r.applied_revision == 2
            && r.applied_active.as_deref() == Some(id_b.as_str())
            && r.store_sha256.as_deref() == Some(digest2.as_str())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Codex hot-reload receipt for revision 2"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Request 2 on the EXACT SAME running proxy -> routed through egress proxy B with Key B2!
    let resp2 = tls_request(
        Arc::clone(&state),
        EntryPoint::Main,
        OPENAI_HOST,
        codex_http_req,
    )
    .await;
    assert!(
        resp2.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&resp2)
    );

    // Hot-switch to a SECOND account on Gateway A's SAME base_url with Key A2!
    let id_a2 = store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("Gateway A Backup".to_string()),
                base_url: url_a.clone(),
                api_key: Secret::new("sk-codex-MOCK_A2_3333"),
                egress: EgressSetting::parse("direct").unwrap(),
                source: "manual".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    let digest3 = simple::save(&SPEC, store_dir.path(), &store, None).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(r)) = simple::read_receipt(&SPEC, store_dir.path())
            && r.applied_revision == 3
            && r.applied_active.as_deref() == Some(id_a2.as_str())
            && r.store_sha256.as_deref() == Some(digest3.as_str())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Codex hot-reload receipt for revision 3"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Request 3 -> back to Gateway A, now carrying Key A2!
    let resp3 = tls_request(
        Arc::clone(&state),
        EntryPoint::Main,
        OPENAI_HOST,
        codex_http_req,
    )
    .await;
    assert!(
        resp3.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&resp3)
    );

    poller.abort();
    codex_rt.retire();

    let (captured_a, _) = server_a.await.unwrap();
    assert_eq!(captured_a.len(), 2);
    assert_eq!(captured_a[0].target, "/v1/responses");
    assert_eq!(
        header_value(&captured_a[0].headers, "authorization"),
        Some("Bearer sk-codex-MOCK_A1_1111")
    );
    assert_eq!(captured_a[1].target, "/v1/responses");
    assert_eq!(
        header_value(&captured_a[1].headers, "authorization"),
        Some("Bearer sk-codex-MOCK_A2_3333")
    );

    let (captured_b, _) = server_proxy_b.await.unwrap();
    assert_eq!(captured_b.len(), 1);
    assert_eq!(captured_b[0].target, "http://gateway-b.test/v1/responses");
    assert_eq!(
        header_value(&captured_b[0].headers, "authorization"),
        Some("Bearer sk-codex-MOCK_B2_2222")
    );
}

/// Regression test for P1 #1:
/// - Editing an INACTIVE Codex provider must NOT close an open WebSocket relay.
/// - Switching the ACTIVE Codex provider MUST gracefully close the open
///   WebSocket relay so Codex reconnects with the new credentials/egress.
#[tokio::test]
async fn codex_websocket_relay_closes_on_active_switch_but_not_inactive_edit() {
    use crate::codex_providers::{CodexRouteRuntime, SPEC};
    use crate::provider_store::{EgressSetting, Secret};
    use crate::simple_provider_store::{
        self as simple, SimpleProviderInput, SimpleProviderPatch, SimpleProviderStore,
    };

    let store_dir = tempfile::tempdir().unwrap();
    let mut store = SimpleProviderStore::new_empty();
    let _id_a = store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("WS A".to_string()),
                base_url: "https://a.example.test".to_string(),
                api_key: Secret::new("sk-ws-a-1111"),
                egress: EgressSetting::parse("direct").unwrap(),
                source: "manual".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    let id_b = store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("WS B".to_string()),
                base_url: "https://b.example.test".to_string(),
                api_key: Secret::new("sk-ws-b-2222"),
                egress: EgressSetting::parse("direct").unwrap(),
                source: "manual".to_string(),
            },
            false,
            None,
        )
        .unwrap();
    simple::save(&SPEC, store_dir.path(), &store, None).unwrap();

    let codex_rt = Arc::new(CodexRouteRuntime::for_dir(
        store_dir.path().to_path_buf(),
        None,
    ));
    codex_rt.bound("127.0.0.1:19908");
    let route_watch = codex_rt.subscribe_route_changes();

    let (codex_io, proxy_codex_io) = tokio::io::duplex(8192);
    let (proxy_gateway_io, gateway_io) = tokio::io::duplex(8192);
    let mut codex_ws = WebSocketStream::from_raw_socket(codex_io, Role::Client, None).await;
    let proxy_codex_ws = WebSocketStream::from_raw_socket(proxy_codex_io, Role::Server, None).await;
    let proxy_gateway_ws =
        WebSocketStream::from_raw_socket(proxy_gateway_io, Role::Client, None).await;
    let mut gateway_ws = WebSocketStream::from_raw_socket(gateway_io, Role::Server, None).await;

    let relay = tokio::spawn(relay_openai_websocket_until(
        proxy_codex_ws,
        proxy_gateway_ws,
        Some(route_watch),
        |_, _| {},
    ));

    // Edit INACTIVE provider B -> reload -> WS must remain open and keep relaying!
    store
        .edit(
            &SPEC,
            &id_b,
            SimpleProviderPatch {
                name: None,
                base_url: None,
                api_key: Some(Secret::new("sk-ws-b-updated")),
                egress: None,
            },
            None,
        )
        .unwrap();
    simple::save(&SPEC, store_dir.path(), &store, None).unwrap();
    codex_rt.poll_once();

    codex_ws
        .send(Message::Text("ping-still-open".into()))
        .await
        .unwrap();
    let forwarded = timeout(Duration::from_secs(2), gateway_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(forwarded, Message::Text("ping-still-open".into()));

    // Switch ACTIVE provider to B -> reload -> WS MUST receive graceful Close and end!
    store.use_provider(&SPEC, &id_b, None).unwrap();
    simple::save(&SPEC, store_dir.path(), &store, None).unwrap();
    codex_rt.poll_once();

    let client_close = timeout(Duration::from_secs(2), codex_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let gateway_close = timeout(Duration::from_secs(2), gateway_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        matches!(client_close, Message::Close(Some(_))),
        "{client_close:?}"
    );
    assert!(
        matches!(gateway_close, Message::Close(Some(_))),
        "{gateway_close:?}"
    );
    timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    codex_rt.retire();
}

/// Regression test for P1 #2:
/// Even when `codex-providers.applied.lock` is held by another process, the
/// proxy MUST still load `codex-providers.json` and honor its custom egress
/// proxy (never falling back to startup `Fallback` with inherited egress).
#[tokio::test]
async fn codex_proxy_honors_store_egress_when_receipt_lock_is_held() {
    use crate::codex_providers::{CodexRouteRuntime, SPEC};
    use crate::provider_store::{EgressSetting, Secret};
    use crate::simple_provider_store::{self as simple, SimpleProviderInput, SimpleProviderStore};

    let (fallback_url, _fallback_server) = capture_gateway_requests(0, 0).await;
    let (egress_proxy_url, proxy_server) = capture_gateway_requests(1, 0).await;

    let store_dir = tempfile::tempdir().unwrap();
    let mut store = SimpleProviderStore::new_empty();
    store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("Proxied B".to_string()),
                base_url: "http://locked-egress-target.test".to_string(),
                api_key: Secret::new("sk-codex-LOCKED_EGRESS_1"),
                egress: EgressSetting::parse(&egress_proxy_url).unwrap(),
                source: "manual".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    simple::save(&SPEC, store_dir.path(), &store, None).unwrap();

    // Hold `codex-providers.applied.lock` exclusively from an external handle.
    let _external_lock = simple::try_lock_applied(&SPEC, store_dir.path())
        .unwrap()
        .expect("external handle must acquire applied lock");

    let (mut state, _root) = proof_test_state(&fallback_url);
    let codex_rt = Arc::new(CodexRouteRuntime::for_dir(
        store_dir.path().to_path_buf(),
        None,
    ));
    codex_rt.bound("127.0.0.1:19908");
    state.codex_runtime = Some(Arc::clone(&codex_rt));
    let state = Arc::new(state);

    let req = b"POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer PLACEHOLDER\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}";
    let resp = tls_request(Arc::clone(&state), EntryPoint::Main, OPENAI_HOST, req).await;
    assert!(
        resp.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&resp)
    );

    let (captured, _) = proxy_server.await.unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].target,
        "http://locked-egress-target.test/v1/responses"
    );
    assert_eq!(
        header_value(&captured[0].headers, "authorization"),
        Some("Bearer sk-codex-LOCKED_EGRESS_1")
    );
}
