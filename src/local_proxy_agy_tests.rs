//! The agy entry: the closed OAuth handler, the refresh broker and the
//! wire, against a mock Google token endpoint (a local HTTPS server with a
//! test CA; the target is overridable in tests only).
use super::super::tests::test_ca;
use super::*;
use crate::agy_credentials::{Credential, LoginWindow, WriteFault};

const REAL_RT: &str = "1//0gREAL-refresh-SENTINEL_abcdefghijklmnop";
const ROTATED_RT: &str = "1//0gROTATED-refresh-SENTINEL_qrstuvwxyz";
const CODE_RT: &str = "1//0gCODE-refresh-SENTINEL_0123456789";
const CLIENT_SECRET: &str = "GOCSPX-client/secret+SENTINEL";
const CLIENT_ID: &str = "884354919052-test.apps.googleusercontent.com";
const PLACEHOLDER: &str = "aitp-agy-placeholder-SENTINEL-value";
const CODE: &str = "4/0AUTH-code-SENTINEL";
const VERIFIER: &str = "verifier-SENTINEL-0123456789abcdef";
const ACCESS: &str = "ya29.access-SENTINEL-token";
const SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs https://www.googleapis.com/auth/aicode";

/// Never in anything agy receives.
const SECRETS: [&str; 6] = [REAL_RT, ROTATED_RT, CODE_RT, CLIENT_SECRET, CODE, VERIFIER];

/// Never in a log line or an error (the placeholder and the access token
/// too).
fn log_sentinels() -> Vec<&'static str> {
    let mut all = SECRETS.to_vec();
    all.extend([PLACEHOLDER, ACCESS]);
    all
}

fn assert_no_secret(bytes: &[u8], secrets: &[&str], what: &str) {
    assert!(
        !leaks(bytes, secrets),
        "{what} carries a secret: {}",
        String::from_utf8_lossy(bytes)
    );
}

/// No agy log line of this process ever held a sentinel (any spelling).
fn assert_logs_clean() {
    let lines = LOG_CAPTURE.lock().unwrap().join("\n");
    assert_no_secret(lines.as_bytes(), &log_sentinels(), "the agy log");
}

// ------------------------------------------------------------------ mock Google

#[derive(Clone)]
struct MockReply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

fn reply(status: u16, body: &str) -> MockReply {
    MockReply {
        status,
        headers: Vec::new(),
        body: body.to_string(),
    }
}

fn token_body(access: &str, expires_in: u64) -> String {
    json!({
        "access_token": access,
        "expires_in": expires_in,
        "token_type": "Bearer",
        "scope": SCOPES,
        "id_token": "header.payload.signature",
    })
    .to_string()
}

type Respond = Arc<dyn Fn(usize, &IncomingRequest) -> MockReply + Send + Sync>;

struct Mock {
    url: String,
    client: reqwest::Client,
    requests: Arc<Mutex<Vec<IncomingRequest>>>,
    /// Answers wait for a permit (none at first when held).
    hold: Arc<tokio::sync::Semaphore>,
}

impl Mock {
    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn form(&self, index: usize) -> Vec<(String, String)> {
        let request = self.requests.lock().unwrap()[index].clone();
        url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect()
    }

    fn release(&self) {
        self.hold.add_permits(1_000);
    }

    async fn wait_for_requests(&self, count: usize) {
        for _ in 0..200 {
            if self.count() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the mock saw {} requests, expected {count}", self.count());
    }
}

async fn mock(respond: Respond, held: bool) -> Mock {
    super::super::ensure_rustls_crypto_provider();
    let (ca, key) = test_ca();
    let tls = build_leaf_server_config("oauth2.test", &ca, &key)
        .unwrap()
        .config;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let hold = Arc::new(tokio::sync::Semaphore::new(if held { 0 } else { 1_000 }));
    {
        let (requests, hold) = (Arc::clone(&requests), Arc::clone(&hold));
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (tls, requests, hold, respond) = (
                    Arc::clone(&tls),
                    Arc::clone(&requests),
                    Arc::clone(&hold),
                    Arc::clone(&respond),
                );
                tokio::spawn(async move {
                    let Ok(stream) = TlsAcceptor::from(tls).accept(stream).await else {
                        return;
                    };
                    let mut reader = BufReader::new(stream);
                    let Ok(request) = read_http_request(&mut reader).await else {
                        return;
                    };
                    let index = {
                        let mut requests = requests.lock().unwrap();
                        requests.push(request.clone());
                        requests.len() - 1
                    };
                    let answer = respond(index, &request);
                    drop(hold.acquire().await);
                    let mut head = format!(
                        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                        answer.status,
                        answer.body.len()
                    );
                    for (name, value) in &answer.headers {
                        head.push_str(&format!("{name}: {value}\r\n"));
                    }
                    head.push_str("\r\n");
                    let stream = reader.get_mut();
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(answer.body.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
    }
    let client = crate::upstream_tls::test_http_client_builder(&ca)
        .redirect(reqwest::redirect::Policy::none())
        .resolve("oauth2.test", address)
        .build()
        .unwrap();
    Mock {
        url: format!("https://oauth2.test:{}/token", address.port()),
        client,
        requests,
        hold,
    }
}

fn always(answer: MockReply) -> Respond {
    Arc::new(move |_, _| answer.clone())
}

fn ok_token() -> Respond {
    always(reply(200, &token_body(ACCESS, 3599)))
}

// ------------------------------------------------------------------ broker setup

fn broker_with(dir: &std::path::Path, mock: &Mock, total: Duration) -> Arc<Broker> {
    Arc::new(Broker::with_total(
        CredentialStore::new(dir.to_path_buf()),
        Upstream::Fixed {
            url: mock.url.clone(),
            client: mock.client.clone(),
        },
        total,
    ))
}

fn broker(dir: &std::path::Path, mock: &Mock) -> Arc<Broker> {
    broker_with(dir, mock, REFRESH_TOTAL)
}

fn store(dir: &std::path::Path) -> CredentialStore {
    CredentialStore::new(dir.to_path_buf())
}

/// An active credential (generation 1) with `PLACEHOLDER`.
fn write_active(dir: &std::path::Path) {
    store(dir)
        .update(|_| {
            let mut file = CredentialFile::empty();
            file.generation = 1;
            file.state = CredState::Active;
            file.active = Some(Credential {
                refresh_token: REAL_RT.into(),
                placeholder: PLACEHOLDER.into(),
                created_at: "2026-12-17T00:00:00Z".into(),
            });
            Ok((Some(file), ()))
        })
        .unwrap();
}

fn read_file(dir: &std::path::Path) -> CredentialFile {
    store(dir).load().unwrap().unwrap()
}

fn encode(fields: &[(&str, &str)]) -> Vec<u8> {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish()
        .into_bytes()
}

fn raw(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> TokenRequest {
    TokenRequest {
        method: method.into(),
        target: target.into(),
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        body: Zeroizing::new(body.to_vec()),
    }
}

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");

fn form_request(fields: &[(&str, &str)]) -> TokenRequest {
    raw("POST", "/token", &[FORM], &encode(fields))
}

fn refresh_fields<'a>(refresh_token: &'a str, scope: Option<&'a str>) -> Vec<(&'a str, &'a str)> {
    let mut fields = vec![
        ("client_id", CLIENT_ID),
        ("client_secret", CLIENT_SECRET),
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    if let Some(scope) = scope {
        fields.push(("scope", scope));
    }
    fields
}

fn refresh_request(scope: Option<&str>) -> TokenRequest {
    form_request(&refresh_fields(PLACEHOLDER, scope))
}

fn code_request() -> TokenRequest {
    form_request(&[
        ("client_id", CLIENT_ID),
        ("client_secret", CLIENT_SECRET),
        ("code", CODE),
        ("code_verifier", VERIFIER),
        ("grant_type", "authorization_code"),
        ("redirect_uri", "https://antigravity.google/oauth-callback"),
        (
            "scope",
            "openid https://www.googleapis.com/auth/userinfo.email",
        ),
    ])
}

fn body_json(reply: &Reply) -> Map<String, Value> {
    match serde_json::from_slice::<Value>(&reply.body).unwrap() {
        Value::Object(object) => object,
        other => panic!("not an object: {other}"),
    }
}

fn expires_in(reply: &Reply) -> u64 {
    body_json(reply)["expires_in"].as_u64().unwrap()
}

// ------------------------------------------------------------------ the closed handler

#[tokio::test]
async fn the_closed_handler_refuses_every_malformed_request_before_google() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    creds::arm_login(&store(dir.path())).unwrap();
    let mock = mock(ok_token(), false).await;
    let broker = broker(dir.path(), &mock);
    let good = encode(&refresh_fields(PLACEHOLDER, Some(SCOPES)));
    let base = String::from_utf8(good.clone()).unwrap();
    let with = |extra: &str| format!("{base}{extra}").into_bytes();
    let code_without = |skip: &str| {
        let fields = [
            ("client_id", CLIENT_ID),
            ("client_secret", CLIENT_SECRET),
            ("code", CODE),
            ("code_verifier", VERIFIER),
            ("grant_type", "authorization_code"),
            ("redirect_uri", "https://antigravity.google/oauth-callback"),
        ];
        encode(
            &fields
                .into_iter()
                .filter(|(name, _)| *name != skip)
                .collect::<Vec<_>>(),
        )
    };
    let mut empty_verifier = code_without("code_verifier");
    empty_verifier.extend_from_slice(b"&code_verifier=");
    let cases: Vec<(&str, TokenRequest)> = vec![
        ("GET", raw("GET", "/token", &[FORM], &good)),
        ("query", raw("POST", "/token?x=1", &[FORM], &good)),
        ("other path", raw("POST", "/revoke", &[FORM], &good)),
        (
            "absolute target",
            raw(
                "POST",
                "https://oauth2.googleapis.com/token",
                &[FORM],
                &good,
            ),
        ),
        ("no content type", raw("POST", "/token", &[], &good)),
        (
            "json",
            raw(
                "POST",
                "/token",
                &[("Content-Type", "application/json")],
                &good,
            ),
        ),
        (
            "latin1",
            raw(
                "POST",
                "/token",
                &[(
                    "Content-Type",
                    "application/x-www-form-urlencoded; charset=latin1",
                )],
                &good,
            ),
        ),
        (
            "extra parameter",
            raw(
                "POST",
                "/token",
                &[(
                    "Content-Type",
                    "application/x-www-form-urlencoded; charset=utf-8; x=y",
                )],
                &good,
            ),
        ),
        (
            "two content types",
            raw("POST", "/token", &[FORM, FORM], &good),
        ),
        (
            "gzip",
            raw(
                "POST",
                "/token",
                &[FORM, ("Content-Encoding", "gzip")],
                &good,
            ),
        ),
        (
            "expect",
            raw("POST", "/token", &[FORM, ("Expect", "100-continue")], &good),
        ),
        (
            "transfer-encoding",
            raw(
                "POST",
                "/token",
                &[FORM, ("Transfer-Encoding", "chunked")],
                &good,
            ),
        ),
        (
            "duplicate field",
            raw(
                "POST",
                "/token",
                &[FORM],
                &with("&grant_type=refresh_token"),
            ),
        ),
        (
            "duplicate after decoding",
            raw("POST", "/token", &[FORM], &with("&sc%6Fpe=x")),
        ),
        (
            "unknown field",
            raw("POST", "/token", &[FORM], &with("&access_type=offline")),
        ),
        (
            "name variant",
            raw(
                "POST",
                "/token",
                &[FORM],
                &base.replace("grant_type", "Grant_Type").into_bytes(),
            ),
        ),
        (
            "name with space",
            raw(
                "POST",
                "/token",
                &[FORM],
                &base.replace("grant_type=", "grant_type%20=").into_bytes(),
            ),
        ),
        (
            "unknown grant",
            raw(
                "POST",
                "/token",
                &[FORM],
                &base
                    .replace("grant_type=refresh_token", "grant_type=password")
                    .into_bytes(),
            ),
        ),
        (
            "bad percent",
            raw("POST", "/token", &[FORM], &with("&x%zz=1")),
        ),
        (
            "truncated percent",
            raw(
                "POST",
                "/token",
                &[FORM],
                &base.replace("scope=", "scope=%4").into_bytes(),
            ),
        ),
        (
            "raw space",
            raw(
                "POST",
                "/token",
                &[FORM],
                &base.replace("scope=", "scope=a b").into_bytes(),
            ),
        ),
        (
            "raw non-ASCII",
            raw(
                "POST",
                "/token",
                &[FORM],
                &base.replace("scope=", "scope=\u{e9}").into_bytes(),
            ),
        ),
        (
            "decoded non-UTF-8",
            raw(
                "POST",
                "/token",
                &[FORM],
                &base.replace("scope=", "scope=%ff").into_bytes(),
            ),
        ),
        ("empty pair", raw("POST", "/token", &[FORM], &with("&&"))),
        (
            "pair without =",
            raw("POST", "/token", &[FORM], &with("&grant")),
        ),
        (
            "raw = in value",
            raw(
                "POST",
                "/token",
                &[FORM],
                &base.replace("scope=", "scope=a=b").into_bytes(),
            ),
        ),
        ("empty body", raw("POST", "/token", &[FORM], b"")),
        (
            "empty refresh token",
            form_request(&refresh_fields("", Some(SCOPES))),
        ),
        (
            "empty client secret",
            form_request(&[
                ("client_id", CLIENT_ID),
                ("client_secret", ""),
                ("grant_type", "refresh_token"),
                ("refresh_token", PLACEHOLDER),
            ]),
        ),
        (
            "no client id",
            form_request(&[
                ("client_secret", CLIENT_SECRET),
                ("grant_type", "refresh_token"),
                ("refresh_token", PLACEHOLDER),
            ]),
        ),
        (
            "code without redirect_uri",
            raw("POST", "/token", &[FORM], &code_without("redirect_uri")),
        ),
        (
            "code without code",
            raw("POST", "/token", &[FORM], &code_without("code")),
        ),
        (
            "empty code verifier",
            raw("POST", "/token", &[FORM], &empty_verifier),
        ),
        (
            "refresh field in a code grant",
            raw("POST", "/token", &[FORM], &{
                let mut body = code_without("scope");
                body.extend_from_slice(b"&refresh_token=x");
                body
            }),
        ),
        // Not this program's placeholder: refused, never forwarded.
        (
            "foreign refresh token",
            form_request(&refresh_fields(REAL_RT, Some(SCOPES))),
        ),
    ];
    for (name, request) in &cases {
        let answer = broker.handle(request).await;
        assert_eq!(answer.status, 502, "{name}: {}", answer.reason);
        assert!(answer.body.is_empty(), "{name}");
    }
    assert_eq!(mock.count(), 0, "a refused request reached Google");
    // The same request, well formed, does reach it.
    let answer = broker.handle(&raw("POST", "/token", &[FORM], &good)).await;
    assert_eq!(answer.status, 200, "{}", answer.reason);
    assert_eq!(mock.count(), 1);
    assert_logs_clean();
}

#[tokio::test]
async fn a_refresh_sends_only_validated_fields_and_rebuilds_the_answer() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let body = json!({
        "access_token": ACCESS, "expires_in": 3599, "token_type": "Bearer",
        "scope": SCOPES, "id_token": "h.p.s", "refresh_token_expires_in": 5,
        "unexpected": {"nested": CLIENT_ID},
    })
    .to_string();
    let mock = mock(always(reply(200, &body)), false).await;
    let broker = broker(dir.path(), &mock);
    let answer = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!(answer.status, 200, "{}", answer.reason);
    let object = body_json(&answer);
    let mut keys = object.keys().cloned().collect::<Vec<_>>();
    keys.sort();
    assert_eq!(
        keys,
        [
            "access_token",
            "expires_in",
            "id_token",
            "scope",
            "token_type"
        ]
    );
    assert_eq!(object["access_token"], ACCESS);
    let lifetime = expires_in(&answer);
    assert!((3590..=3599).contains(&lifetime), "{lifetime}");
    assert_no_secret(&answer.body, &SECRETS, "the answer");
    // Google got exactly the validated fields, the placeholder replaced.
    assert_eq!(
        mock.form(0),
        [
            ("client_id".to_string(), CLIENT_ID.to_string()),
            ("client_secret".into(), CLIENT_SECRET.into()),
            ("grant_type".into(), "refresh_token".into()),
            ("refresh_token".into(), REAL_RT.into()),
            ("scope".into(), SCOPES.into()),
        ]
    );
    let request = mock.requests.lock().unwrap()[0].clone();
    assert_eq!(
        (request.method.as_str(), request.target.as_str()),
        ("POST", "/token")
    );
    assert!(!String::from_utf8_lossy(&request.body).contains(PLACEHOLDER));
    let names = request
        .headers
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect::<Vec<_>>();
    assert!(!names.contains(&"user-agent".to_string()), "{names:?}");
    assert!(names.contains(&"content-type".to_string()));
    assert_logs_clean();
}

/// The outcome file once `done` holds for it (the writer runs on its own).
async fn outcome_when(
    dir: &std::path::Path,
    done: impl Fn(&creds::LastRefresh) -> bool,
) -> creds::LastRefresh {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(outcome) = creds::read_last_refresh(dir).filter(|outcome| done(outcome)) {
            return outcome;
        }
        assert!(tokio::time::Instant::now() < deadline, "no such outcome");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Each answered token request leaves its outcome for `aitp agy status`:
/// enumerated values and the generation only (no secret), written again
/// only when it changes (or a minute later).
#[tokio::test]
async fn the_last_outcome_is_kept_without_secrets() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(ok_token(), false).await;
    let broker = broker(dir.path(), &mock);
    assert_eq!(creds::read_last_refresh(dir.path()), None);
    let answer = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!(answer.status, 200, "{}", answer.reason);
    let first = outcome_when(dir.path(), |_| true).await;
    assert_eq!(
        (
            first.grant.as_str(),
            first.status,
            first.reason.as_str(),
            first.generation
        ),
        ("refresh_token", 200, "ok", Some(1))
    );
    // The same outcome again: not rewritten.
    std::fs::remove_file(dir.path().join(creds::LAST_REFRESH_FILE)).unwrap();
    broker.handle(&refresh_request(Some(SCOPES))).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(creds::read_last_refresh(dir.path()), None);
    // A field agy never sent before: refused (strictly), and said so; the
    // credential was not read, so no generation.
    let mut fields = refresh_fields(PLACEHOLDER, Some(SCOPES));
    fields.push(("new_field", "1"));
    let answer = broker.handle(&form_request(&fields)).await;
    assert_eq!((answer.status, answer.reason), (502, "unknown_field"));
    let refused = outcome_when(dir.path(), |_| true).await;
    assert_eq!(
        (
            refused.grant.as_str(),
            refused.status,
            refused.reason.as_str(),
            refused.generation
        ),
        ("none", 502, "unknown_field", None)
    );
    let bytes = std::fs::read(dir.path().join(creds::LAST_REFRESH_FILE)).unwrap();
    assert_no_secret(&bytes, &SECRETS, "the outcome file");
    assert!(!String::from_utf8_lossy(&bytes).contains(SCOPES));
    assert_logs_clean();
}

/// The outcome is written off the answer's path: a writer held up does not
/// delay agy's answer, and when it goes on it writes the newest outcome.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // holding up the writer is the point
async fn a_slow_outcome_write_never_delays_the_answer() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(ok_token(), false).await;
    let broker = broker(dir.path(), &mock);
    let hold = Arc::clone(&broker.write_hold);
    let held = hold.lock().unwrap();
    let started = Instant::now();
    let answer = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!(answer.status, 200, "{}", answer.reason);
    let mut fields = refresh_fields(PLACEHOLDER, Some(SCOPES));
    fields.push(("new_field", "1"));
    let answer = broker.handle(&form_request(&fields)).await;
    assert_eq!(answer.reason, "unknown_field");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(creds::read_last_refresh(dir.path()), None);
    drop(held);
    // A, then B: B is what stays.
    outcome_when(dir.path(), |outcome| outcome.reason == "unknown_field").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        creds::read_last_refresh(dir.path()).unwrap().reason,
        "unknown_field"
    );
}

/// The same outcome under a new sign-in is written at once (the generation
/// is part of what counts as "the same"); an outcome of an earlier sign-in
/// arriving late is dropped.
#[tokio::test]
async fn outcomes_follow_the_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(ok_token(), false).await;
    let broker = broker(dir.path(), &mock);
    let ok = |generation| creds::LastRefresh::new("refresh_token", 200, "ok", Some(generation));
    broker.note_outcome(ok(1));
    outcome_when(dir.path(), |outcome| outcome.generation == Some(1)).await;
    store(dir.path())
        .update(|current| {
            let mut next = current.unwrap().clone();
            next.generation = 2;
            Ok((Some(next), ()))
        })
        .unwrap();
    broker.note_outcome(ok(2));
    outcome_when(dir.path(), |outcome| outcome.generation == Some(2)).await;
    broker.note_outcome(creds::LastRefresh::new(
        "refresh_token",
        502,
        "upstream_5xx",
        Some(1),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let last = creds::read_last_refresh(dir.path()).unwrap();
    assert_eq!((last.status, last.generation), (200, Some(2)));
}

#[tokio::test]
async fn answers_are_rebuilt_and_scanned_so_no_secret_reaches_agy() {
    let leaky_access =
        json!({"access_token": format!("x{REAL_RT}x"), "expires_in": 3599}).to_string();
    let encoded_secret: String =
        url::form_urlencoded::byte_serialize(CLIENT_SECRET.as_bytes()).collect();
    let leaky_id = json!({"access_token": ACCESS, "expires_in": 3599, "id_token": format!("a.{encoded_secret}.b")}).to_string();
    let duplicate =
        format!(r#"{{"access_token":"{ACCESS}","expires_in":3599,"access_token":"{REAL_RT}"}}"#);
    let escaped_duplicate =
        format!(r#"{{"access_token":"{ACCESS}","expires_in":3599,"access\u005ftoken":"other"}}"#);
    let cases: Vec<(&str, MockReply)> = vec![
        (
            "refresh token inside the access token",
            reply(200, &leaky_access),
        ),
        (
            "encoded client secret inside the id token",
            reply(200, &leaky_id),
        ),
        ("duplicate key", reply(200, &duplicate)),
        ("escaped duplicate key", reply(200, &escaped_duplicate)),
        ("array", reply(200, "[1]")),
        ("not JSON", reply(200, REAL_RT)),
        (
            "error description echo",
            reply(
                400,
                &json!({"error": "invalid_scope", "error_description": REAL_RT}).to_string(),
            ),
        ),
        (
            "redirect",
            MockReply {
                status: 302,
                headers: vec![("Location", format!("https://example.test/?rt={REAL_RT}"))],
                body: REAL_RT.into(),
            },
        ),
        (
            "set-cookie on an error",
            MockReply {
                status: 500,
                headers: vec![("Set-Cookie", format!("s={CLIENT_SECRET}"))],
                body: format!("<html>{CLIENT_SECRET}</html>"),
            },
        ),
    ];
    for (name, answer) in cases {
        let dir = tempfile::tempdir().unwrap();
        write_active(dir.path());
        let mock = mock(always(answer), false).await;
        let broker = broker(dir.path(), &mock);
        let got = broker.handle(&refresh_request(Some(SCOPES))).await;
        assert!(got.status >= 500, "{name}: {}", got.status);
        assert!(got.body.is_empty(), "{name}");
        assert_eq!(read_file(dir.path()).state, CredState::Active, "{name}");
    }
    assert_logs_clean();
}

#[tokio::test]
async fn upstream_failures_never_become_a_4xx_and_keep_the_credential() {
    let huge = format!(r#"{{"access_token":"{}"}}"#, "a".repeat(MAX_UPSTREAM_BODY));
    let with_retry = |status: u16, value: &str| MockReply {
        status,
        headers: vec![("Retry-After", value.to_string())],
        body: String::new(),
    };
    let cases: Vec<(&str, MockReply, u16, Option<u64>)> = vec![
        (
            "invalid_scope",
            reply(400, r#"{"error":"invalid_scope"}"#),
            502,
            None,
        ),
        (
            "invalid_client",
            reply(400, r#"{"error":"invalid_client"}"#),
            502,
            None,
        ),
        (
            "invalid_request",
            reply(400, r#"{"error":"invalid_request"}"#),
            502,
            None,
        ),
        ("400 garbage", reply(400, "<html>"), 502, None),
        ("401", reply(401, ""), 502, None),
        ("403", reply(403, ""), 502, None),
        ("407", reply(407, ""), 502, None),
        ("429", reply(429, ""), 503, Some(RETRY_AFTER_DEFAULT)),
        (
            "429 long",
            with_retry(429, "9999"),
            503,
            Some(RETRY_AFTER_MAX),
        ),
        ("429 short", with_retry(429, "5"), 503, Some(5)),
        (
            "429 date",
            with_retry(429, "Wed, 21 Oct 2026 07:28:00 GMT"),
            503,
            Some(RETRY_AFTER_DEFAULT),
        ),
        ("500", reply(500, ""), 502, None),
        ("502", reply(502, ""), 502, None),
        (
            "502 invalid_grant",
            reply(502, r#"{"error":"invalid_grant"}"#),
            502,
            None,
        ),
        (
            "503 server_error",
            reply(503, r#"{"error":"server_error"}"#),
            503,
            None,
        ),
        ("504", reply(504, ""), 504, None),
        ("200 malformed", reply(200, "{"), 502, None),
        (
            "200 no expires_in",
            reply(200, &json!({"access_token": ACCESS}).to_string()),
            502,
            None,
        ),
        (
            "200 expires_in 0",
            reply(200, &token_body(ACCESS, 0)),
            502,
            None,
        ),
        (
            "200 expires_in string",
            reply(
                200,
                &json!({"access_token": ACCESS, "expires_in": "3599"}).to_string(),
            ),
            502,
            None,
        ),
        (
            "200 no access token",
            reply(200, r#"{"expires_in":3599}"#),
            502,
            None,
        ),
        ("200 too large", reply(200, &huge), 502, None),
    ];
    for (name, answer, status, retry_after) in cases {
        let dir = tempfile::tempdir().unwrap();
        write_active(dir.path());
        let before = std::fs::read(store(dir.path()).path()).unwrap();
        let mock = mock(always(answer), false).await;
        let broker = broker(dir.path(), &mock);
        let got = broker.handle(&refresh_request(Some(SCOPES))).await;
        assert_eq!(
            (got.status, got.retry_after),
            (status, retry_after),
            "{name}: {}",
            got.reason
        );
        assert!(got.body.is_empty(), "{name}");
        assert_eq!(
            std::fs::read(store(dir.path()).path()).unwrap(),
            before,
            "{name}"
        );
    }
    // A closed port and a hanging Google.
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let unreachable = Arc::new(Broker::with_total(
        store(dir.path()),
        Upstream::Fixed {
            url: format!("http://127.0.0.1:{port}/token"),
            client: reqwest::Client::new(),
        },
        REFRESH_TOTAL,
    ));
    let got = unreachable.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!((got.status, got.reason), (502, "upstream_network"));
    let hanging = mock(ok_token(), true).await;
    let broker = broker_with(dir.path(), &hanging, Duration::from_millis(300));
    let got = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!((got.status, got.reason), (504, "timeout"));
    assert_eq!(read_file(dir.path()).state, CredState::Active);
    assert_logs_clean();
}

#[tokio::test]
async fn only_a_real_invalid_grant_for_the_current_credential_becomes_a_400() {
    let refused = reply(
        400,
        &json!({"error": "invalid_grant", "error_description": "Token has been expired or revoked."})
            .to_string(),
    );
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let first = mock(always(refused.clone()), false).await;
    let first_broker = broker(dir.path(), &first);
    let got = first_broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!(got.status, 400);
    assert_eq!(&got.body[..], br#"{"error":"invalid_grant"}"#);
    assert_eq!(read_file(dir.path()).state, CredState::ReauthRequired);
    // From now on refused locally, nothing more is sent.
    let got = first_broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!((got.status, got.reason), (502, "reauth_required"));
    assert_eq!(first.count(), 1);

    // The mark cannot be written: 503, the credential stays active.
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(always(refused), false).await;
    let broker = broker(dir.path(), &mock);
    *broker.store.fault.lock().unwrap() = Some(WriteFault::BeforeRename);
    let got = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!((got.status, got.reason), (503, "storage_write_failed"));
    *broker.store.fault.lock().unwrap() = None;
    assert_eq!(read_file(dir.path()).state, CredState::Active);
    assert_logs_clean();
}

// ------------------------------------------------------------------ login

#[tokio::test]
async fn an_authorization_code_is_exchanged_only_inside_an_armed_window() {
    let code_answer = json!({
        "access_token": ACCESS, "expires_in": 3599, "token_type": "Bearer",
        "refresh_token": CODE_RT, "id_token": "h.p.s", "scope": "openid",
    })
    .to_string();
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(
        Arc::new(move |_, request: &IncomingRequest| {
            let form: Vec<(String, String)> = url::form_urlencoded::parse(&request.body)
                .into_owned()
                .collect();
            let grant = form
                .iter()
                .find(|(name, _)| name == "grant_type")
                .map(|(_, value)| value.clone());
            if grant.as_deref() == Some("authorization_code") {
                reply(200, &code_answer)
            } else {
                reply(200, &token_body(ACCESS, 3599))
            }
        }),
        false,
    )
    .await;
    let broker = broker(dir.path(), &mock);
    // No window: refused before Google.
    let got = broker.handle(&code_request()).await;
    assert_eq!((got.status, got.reason), (502, "no_login_window"));
    assert_eq!(mock.count(), 0);

    // The pending write fails: no placeholder, nothing pending.
    let login = creds::arm_login(&store(dir.path())).unwrap();
    *broker.store.fault.lock().unwrap() = Some(WriteFault::BeforeRename);
    let got = broker.handle(&code_request()).await;
    assert_eq!((got.status, got.reason), (503, "storage_write_failed"));
    assert!(got.body.is_empty());
    assert!(read_file(dir.path()).pending.is_none());

    // The rename happened but the sync failed: read back, so it counts.
    *broker.store.fault.lock().unwrap() = Some(WriteFault::AfterRename);
    let got = broker.handle(&code_request()).await;
    *broker.store.fault.lock().unwrap() = None;
    assert_eq!(got.status, 200, "{}", got.reason);
    let object = body_json(&got);
    let placeholder = object["refresh_token"].as_str().unwrap().to_string();
    let file = read_file(dir.path());
    let pending = file.pending.clone().unwrap();
    assert_eq!(pending.placeholder, placeholder);
    assert_eq!(pending.refresh_token, CODE_RT);
    assert_eq!(pending.login_id, login);
    assert_eq!(file.active.as_ref().unwrap().refresh_token, REAL_RT);
    assert_no_secret(&got.body, &SECRETS, "the code answer");
    assert_eq!(
        mock.form(1),
        [
            ("client_id".to_string(), CLIENT_ID.to_string()),
            ("client_secret".into(), CLIENT_SECRET.into()),
            ("code".into(), CODE.into()),
            ("code_verifier".into(), VERIFIER.into()),
            ("grant_type".into(), "authorization_code".into()),
            (
                "redirect_uri".into(),
                "https://antigravity.google/oauth-callback".into()
            ),
            (
                "scope".into(),
                "openid https://www.googleapis.com/auth/userinfo.email".into()
            ),
        ]
    );

    // agy then refreshes with the new placeholder (scope escalation during
    // the login): the pending credential is used.
    let got = broker
        .handle(&form_request(&refresh_fields(&placeholder, Some(SCOPES))))
        .await;
    assert_eq!(got.status, 200, "{}", got.reason);
    assert_eq!(mock.form(2)[3], ("refresh_token".into(), CODE_RT.into()));
    // The old active placeholder still works until the promotion.
    let got = broker.handle(&refresh_request(Some("openid"))).await;
    assert_eq!(got.status, 200);
    assert_eq!(mock.form(3)[3], ("refresh_token".into(), REAL_RT.into()));

    // Promotion: the new placeholder is the active one, the old one is not.
    creds::promote(&store(dir.path()), &login, &placeholder, true).unwrap();
    let got = broker.handle(&refresh_request(Some("openid"))).await;
    assert_eq!((got.status, got.reason), (502, "not_placeholder"));

    // An expired window accepts no code.
    creds::arm_login(&store(dir.path())).unwrap();
    store(dir.path())
        .update(|current| {
            let mut next = current.unwrap().clone();
            next.pending_login = Some(LoginWindow {
                login_id: "expired".into(),
                expires_at: creds::now_unix() - 1,
            });
            Ok((Some(next), ()))
        })
        .unwrap();
    let calls = mock.count();
    let got = broker.handle(&code_request()).await;
    assert_eq!((got.status, got.reason), (502, "no_login_window"));
    assert_eq!(mock.count(), calls);
    assert_logs_clean();
}

#[tokio::test]
async fn a_refused_code_or_pending_credential_fails_only_this_login() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let invalid = reply(400, r#"{"error":"invalid_grant"}"#);
    let mock = mock(always(invalid), false).await;
    let broker = broker(dir.path(), &mock);
    creds::arm_login(&store(dir.path())).unwrap();
    let got = broker.handle(&code_request()).await;
    assert_eq!((got.status, got.reason), (502, "code_rejected"));
    let file = read_file(dir.path());
    assert_eq!(file.state, CredState::Active);
    assert!(file.pending.is_none());
    // A pending credential Google refuses: a failed login only, agy gets
    // no 4xx and the active credential is not marked.
    let login = file.pending_login.unwrap().login_id;
    let (placeholder, _) = creds::record_pending(&store(dir.path()), &login, CODE_RT).unwrap();
    let got = broker
        .handle(&form_request(&refresh_fields(
            &placeholder.unwrap(),
            Some(SCOPES),
        )))
        .await;
    assert_eq!((got.status, got.reason), (502, "pending_refused"));
    assert!(got.body.is_empty());
    let file = read_file(dir.path());
    assert_eq!(file.state, CredState::Active);
    assert_eq!(file.active.unwrap().refresh_token, REAL_RT);
    assert_logs_clean();
}

// ------------------------------------------------------------------ the broker

#[tokio::test]
async fn a_new_generation_discards_the_refresh_in_flight() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let rotated = json!({"access_token": ACCESS, "expires_in": 3599, "refresh_token": ROTATED_RT})
        .to_string();
    let mock = mock(always(reply(200, &rotated)), true).await;
    let broker = broker(dir.path(), &mock);
    let task = {
        let broker = Arc::clone(&broker);
        tokio::spawn(async move { broker.handle(&refresh_request(Some(SCOPES))).await })
    };
    mock.wait_for_requests(1).await;
    // A logout meanwhile.
    creds::forget(&store(dir.path())).unwrap();
    mock.release();
    let got = task.await.unwrap();
    assert_eq!((got.status, got.reason), (502, "stale_generation"));
    assert!(lock(&broker.cache).is_none());
    assert!(lock(&broker.rotated).is_empty());
    let bytes = std::fs::read(store(dir.path()).path()).unwrap();
    assert!(!leaks(&bytes, &[ROTATED_RT, REAL_RT]));
    // The old placeholder is not this program's any more.
    let got = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!((got.status, got.reason), (502, "not_placeholder"));
    assert_eq!(mock.count(), 1);
    assert_logs_clean();
}

#[tokio::test]
async fn twenty_concurrent_refreshes_make_one_upstream_call() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(ok_token(), true).await;
    let broker = broker(dir.path(), &mock);
    let tasks = (0..20)
        .map(|_| {
            let broker = Arc::clone(&broker);
            tokio::spawn(async move { broker.handle(&refresh_request(Some(SCOPES))).await })
        })
        .collect::<Vec<_>>();
    mock.wait_for_requests(1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    mock.release();
    for task in tasks {
        let got = task.await.unwrap();
        assert_eq!(got.status, 200, "{}", got.reason);
        assert_eq!(body_json(&got)["access_token"], ACCESS);
    }
    assert_eq!(mock.count(), 1);
    assert!(lock(&broker.flights).is_empty());
    assert_logs_clean();
}

#[tokio::test]
async fn twenty_concurrent_failures_share_one_result() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(always(reply(500, "")), true).await;
    let broker = broker(dir.path(), &mock);
    let tasks = (0..20)
        .map(|_| {
            let broker = Arc::clone(&broker);
            tokio::spawn(async move { broker.handle(&refresh_request(Some(SCOPES))).await })
        })
        .collect::<Vec<_>>();
    mock.wait_for_requests(1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    mock.release();
    for task in tasks {
        let got = task.await.unwrap();
        assert_eq!((got.status, got.reason), (502, "upstream_5xx"));
    }
    assert_eq!(mock.count(), 1);
    assert_logs_clean();
}

#[tokio::test]
async fn a_stuck_or_vanished_leader_wakes_every_waiter() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(ok_token(), true).await;
    let broker = broker_with(dir.path(), &mock, Duration::from_millis(400));
    let started = Instant::now();
    let tasks = (0..20)
        .map(|_| {
            let broker = Arc::clone(&broker);
            tokio::spawn(async move { broker.handle(&refresh_request(Some(SCOPES))).await })
        })
        .collect::<Vec<_>>();
    for task in tasks {
        let got = task.await.unwrap();
        assert_eq!((got.status, got.reason), (504, "timeout"));
    }
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(mock.count(), 1);
    for _ in 0..100 {
        if lock(&broker.flights).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(lock(&broker.flights).is_empty(), "the stuck flight stayed");

    // A leader that went away without an answer (cancelled, panicked).
    let key = FlightKey {
        generation: 1,
        slot: Slot::Active,
        client_id: CLIENT_ID.into(),
        scope: None,
    };
    let (sender, receiver) = watch::channel(None);
    lock(&broker.flights).insert(key.clone(), receiver);
    let waiter = {
        let broker = Arc::clone(&broker);
        let form = RefreshForm {
            refresh_token: Zeroizing::new(PLACEHOLDER.into()),
            client_id: CLIENT_ID.into(),
            client_secret: Zeroizing::new(CLIENT_SECRET.into()),
            scope: None,
        };
        tokio::spawn(async move {
            broker
                .join_flight(
                    key,
                    form,
                    tokio::time::Instant::now() + Duration::from_secs(5),
                )
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(sender);
    let outcome = timeout(Duration::from_secs(2), waiter)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        outcome.as_ref(),
        Outcome::Status {
            status: 502,
            reason: "leader_gone",
            ..
        }
    ));
    assert_logs_clean();
}

#[tokio::test]
async fn the_cache_is_reused_only_for_the_same_key_with_time_left() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(ok_token(), false).await;
    let broker = broker(dir.path(), &mock);
    let first = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!(first.status, 200);
    assert_eq!(mock.count(), 1);
    // Same scope set in another order with a duplicate: reused, with the
    // lifetime really left.
    let shuffled = format!(
        "{} {SCOPES}",
        SCOPES.split(' ').rev().collect::<Vec<_>>().join(" ")
    );
    let again = broker.handle(&refresh_request(Some(&shuffled))).await;
    assert_eq!(again.status, 200);
    assert_eq!(mock.count(), 1);
    assert!(expires_in(&again) <= expires_in(&first));
    // A missing scope and an empty one are different keys.
    broker.handle(&refresh_request(None)).await;
    assert_eq!(mock.count(), 2);
    broker.handle(&refresh_request(Some(""))).await;
    assert_eq!(mock.count(), 3);
    broker.handle(&refresh_request(Some(""))).await;
    assert_eq!(mock.count(), 3);
    // Another client id.
    let mut fields = refresh_fields(PLACEHOLDER, Some(""));
    fields[0] = (
        "client_id",
        "1071006060591-other.apps.googleusercontent.com",
    );
    broker.handle(&form_request(&fields)).await;
    assert_eq!(mock.count(), 4);
    // 300 s or less left: refreshed; more: reused, the real remainder.
    let set_left = |left: Duration| {
        let mut cache = lock(&broker.cache);
        let current = cache.as_ref().unwrap();
        *cache = Some(Arc::new(Cached {
            key: current.key.clone(),
            access_token: current.access_token.clone(),
            token_type: current.token_type.clone(),
            scope: current.scope.clone(),
            id_token: current.id_token.clone(),
            expires_at: Instant::now() + left,
        }));
    };
    let fields = refresh_fields(PLACEHOLDER, Some(SCOPES));
    broker.handle(&form_request(&fields)).await;
    assert_eq!(mock.count(), 5);
    set_left(Duration::from_secs(302));
    let reused = broker.handle(&form_request(&fields)).await;
    assert_eq!(mock.count(), 5);
    // Reused only when agy hears more than 300 s (it refreshes at 300).
    assert!(
        (301..=302).contains(&expires_in(&reused)),
        "{}",
        expires_in(&reused)
    );
    set_left(Duration::from_millis(300_500));
    broker.handle(&form_request(&fields)).await;
    assert_eq!(mock.count(), 6);
    // Another generation (same placeholder): not reused.
    store(dir.path())
        .update(|current| {
            let mut next = current.unwrap().clone();
            next.generation += 1;
            Ok((Some(next), ()))
        })
        .unwrap();
    broker.handle(&form_request(&fields)).await;
    assert_eq!(mock.count(), 7);
    set_left(Duration::from_secs(299));
    broker.handle(&form_request(&fields)).await;
    assert_eq!(mock.count(), 8);
    assert_logs_clean();
}

#[tokio::test]
async fn a_rotated_refresh_token_is_stored_never_returned_and_survives_a_failed_write() {
    let first = mock_rotating().await;
    // Written at once.
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let first_broker = broker(dir.path(), &first);
    let got = first_broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!(got.status, 200);
    assert!(!body_json(&got).contains_key("refresh_token"));
    assert_no_secret(&got.body, &SECRETS, "the answer");
    assert_eq!(
        read_file(dir.path()).active.unwrap().refresh_token,
        ROTATED_RT
    );
    first_broker.handle(&refresh_request(Some("openid"))).await;
    assert_eq!(
        first.form(1)[3],
        ("refresh_token".into(), ROTATED_RT.into())
    );

    // The write fails: 503, kept in memory, nothing cached; while the disk
    // keeps failing nothing more goes to Google; then written before the
    // next refresh, which sends the rotated token.
    let second = mock_rotating().await;
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let broker = broker(dir.path(), &second);
    *broker.store.fault.lock().unwrap() = Some(WriteFault::BeforeRename);
    let got = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!((got.status, got.reason), (503, "storage_write_failed"));
    assert!(got.body.is_empty());
    assert_eq!(read_file(dir.path()).active.unwrap().refresh_token, REAL_RT);
    assert_eq!(lock(&broker.rotated).len(), 1);
    assert!(lock(&broker.cache).is_none());
    let got = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!((got.status, got.reason), (503, "storage_write_failed"));
    assert_eq!(second.count(), 1);
    *broker.store.fault.lock().unwrap() = None;
    let got = broker.handle(&refresh_request(Some("openid"))).await;
    assert_eq!(got.status, 200, "{}", got.reason);
    assert_eq!(
        second.form(1)[3],
        ("refresh_token".into(), ROTATED_RT.into())
    );
    assert_eq!(
        read_file(dir.path()).active.unwrap().refresh_token,
        ROTATED_RT
    );
    assert!(lock(&broker.rotated).is_empty());

    // An empty "rotated" token is a bad answer, never stored.
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let empty =
        json!({"access_token": ACCESS, "expires_in": 3599, "refresh_token": ""}).to_string();
    let third = mock(always(reply(200, &empty)), false).await;
    let broker = self::broker(dir.path(), &third);
    let got = broker.handle(&refresh_request(Some(SCOPES))).await;
    assert_eq!((got.status, got.reason), (502, "bad_refresh_token"));
    assert_eq!(read_file(dir.path()).active.unwrap().refresh_token, REAL_RT);
    assert!(lock(&broker.rotated).is_empty());
    assert_logs_clean();
}

/// A mock whose first answer rotates the refresh token.
async fn mock_rotating() -> Mock {
    let rotated = json!({"access_token": ACCESS, "expires_in": 3599, "refresh_token": ROTATED_RT})
        .to_string();
    mock(
        Arc::new(move |index, _: &IncomingRequest| {
            if index == 0 {
                reply(200, &rotated)
            } else {
                reply(200, &token_body(ACCESS, 3599))
            }
        }),
        false,
    )
    .await
}

/// Encodings of `secret` built here, independent of the scanner: every
/// byte escaped in mixed hex case, only some bytes escaped, and twice.
fn hostile_encodings(secret: &str) -> Vec<String> {
    let mut mixed = String::new();
    let mut partial = String::new();
    for (index, byte) in secret.bytes().enumerate() {
        let hex = format!("{byte:02x}");
        mixed.push('%');
        if index % 2 == 0 {
            mixed.push_str(&hex.to_uppercase());
        } else {
            mixed.push_str(&hex);
        }
        if index % 3 == 0 {
            partial.push_str(&format!("%{byte:02X}"));
        } else {
            partial.push(byte as char);
        }
    }
    let twice = partial.replace('%', "%25");
    vec![mixed, partial, twice]
}

#[tokio::test]
async fn secrets_echoed_in_any_encoding_or_the_rotated_token_never_reach_agy_nor_the_cache() {
    let mut cases: Vec<(String, String)> = Vec::new();
    for secret in [REAL_RT, CLIENT_SECRET] {
        for (index, encoded) in hostile_encodings(secret).into_iter().enumerate() {
            for field in ["access_token", "id_token", "scope", "token_type"] {
                let mut body = json!({"access_token": ACCESS, "expires_in": 3599});
                body[field] = Value::String(format!("x{encoded}x"));
                cases.push((
                    format!("{field} {index} {}", &secret[..6]),
                    body.to_string(),
                ));
            }
        }
    }
    // Google rotates and echoes the new token in an allowed field.
    cases.push((
        "rotated token as the access token".into(),
        json!({"access_token": ROTATED_RT, "expires_in": 3599, "refresh_token": ROTATED_RT})
            .to_string(),
    ));
    // Google rotates and echoes the old one.
    cases.push((
        "old token in the id token while rotating".into(),
        json!({"access_token": ACCESS, "expires_in": 3599, "refresh_token": ROTATED_RT, "id_token": REAL_RT})
            .to_string(),
    ));
    for (name, body) in cases {
        let dir = tempfile::tempdir().unwrap();
        write_active(dir.path());
        let mock = mock(always(reply(200, &body)), false).await;
        let broker = broker(dir.path(), &mock);
        let got = broker.handle(&refresh_request(Some(SCOPES))).await;
        assert_eq!(
            (got.status, got.reason),
            (502, "secret_in_response"),
            "{name}"
        );
        assert!(got.body.is_empty(), "{name}");
        assert!(lock(&broker.cache).is_none(), "{name}: cached");
        // A second request does not get it from anywhere either.
        let again = broker.handle(&refresh_request(Some(SCOPES))).await;
        assert!(again.body.is_empty(), "{name}: second answer");
    }
    // The rotated token itself is still stored (Google may have retired the
    // old one).
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let body = json!({"access_token": ROTATED_RT, "expires_in": 3599, "refresh_token": ROTATED_RT})
        .to_string();
    let mock = mock(always(reply(200, &body)), false).await;
    broker(dir.path(), &mock)
        .handle(&refresh_request(Some(SCOPES)))
        .await;
    assert_eq!(
        read_file(dir.path()).active.unwrap().refresh_token,
        ROTATED_RT
    );
    // The code exchange: an echoed code verifier is refused before anything
    // is recorded.
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let echo = json!({"access_token": ACCESS, "expires_in": 3599, "refresh_token": CODE_RT, "scope": hostile_encodings(VERIFIER)[0]}).to_string();
    let mock = self::mock(always(reply(200, &echo)), false).await;
    let broker = broker(dir.path(), &mock);
    creds::arm_login(&store(dir.path())).unwrap();
    let got = broker.handle(&code_request()).await;
    assert_eq!((got.status, got.reason), (502, "secret_in_response"));
    assert!(read_file(dir.path()).pending.is_none());
    assert_logs_clean();
}

#[tokio::test]
async fn a_credential_changed_by_another_writer_meanwhile_discards_the_result() {
    // Another proxy generation stored a rotated token while this refresh
    // waited for Google: this result (and its rotation) is dropped.
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let rotated =
        json!({"access_token": ACCESS, "expires_in": 3599, "refresh_token": "1//0gTHIRD-refresh"})
            .to_string();
    let mock = mock(always(reply(200, &rotated)), true).await;
    let broker = broker(dir.path(), &mock);
    let task = {
        let broker = Arc::clone(&broker);
        tokio::spawn(async move { broker.handle(&refresh_request(Some(SCOPES))).await })
    };
    mock.wait_for_requests(1).await;
    let (moved, _) = creds::store_rotated(
        &store(dir.path()),
        1,
        &Slot::Active,
        PLACEHOLDER,
        REAL_RT,
        ROTATED_RT,
    )
    .unwrap();
    assert!(moved);
    mock.release();
    let got = task.await.unwrap();
    assert_eq!((got.status, got.reason), (502, "stale_generation"));
    assert!(lock(&broker.cache).is_none());
    assert_eq!(
        read_file(dir.path()).active.unwrap().refresh_token,
        ROTATED_RT
    );
    // A refusal of a token that is not the stored one marks nothing.
    let (marked, _) =
        creds::mark_reauth_required(&store(dir.path()), 1, PLACEHOLDER, REAL_RT).unwrap();
    assert!(!marked);
    assert_eq!(read_file(dir.path()).state, CredState::Active);
    assert_logs_clean();
}

#[tokio::test]
async fn an_oversized_or_second_refresh_token_from_a_login_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let huge = "r".repeat(creds::MAX_REFRESH_TOKEN_BYTES + 1);
    let body =
        json!({"access_token": ACCESS, "expires_in": 3599, "refresh_token": huge}).to_string();
    let mock = mock(always(reply(200, &body)), false).await;
    let broker = broker(dir.path(), &mock);
    creds::arm_login(&store(dir.path())).unwrap();
    let got = broker.handle(&code_request()).await;
    assert_eq!((got.status, got.reason), (502, "bad_refresh_token"));
    assert!(read_file(dir.path()).pending.is_none());

    // One code per window.
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let body =
        json!({"access_token": ACCESS, "expires_in": 3599, "refresh_token": CODE_RT}).to_string();
    let mock = self::mock(always(reply(200, &body)), false).await;
    let broker = self::broker(dir.path(), &mock);
    creds::arm_login(&store(dir.path())).unwrap();
    let got = broker.handle(&code_request()).await;
    assert_eq!(got.status, 200, "{}", got.reason);
    let placeholder = body_json(&got)["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    let got = broker.handle(&code_request()).await;
    assert_eq!((got.status, got.reason), (502, "no_login_window"));
    assert_eq!(
        read_file(dir.path()).pending.unwrap().placeholder,
        placeholder
    );
    assert_logs_clean();
}

/// The last check before anything is sent (it also guards cache hits):
/// any secret in any field, in any encoding, gives an empty 502.
#[test]
fn the_final_answer_check_refuses_a_cached_secret_in_any_encoding() {
    let key = FlightKey {
        generation: 1,
        slot: Slot::Active,
        client_id: CLIENT_ID.into(),
        scope: None,
    };
    let cached = |access: &str, id_token: Option<&str>| Cached {
        key: key.clone(),
        access_token: Zeroizing::new(access.to_string()),
        token_type: None,
        scope: None,
        id_token: id_token.map(|value| Zeroizing::new(value.to_string())),
        expires_at: Instant::now() + Duration::from_secs(3000),
    };
    let clean = Broker::token_reply(&cached(ACCESS, Some("h.p.s")), &SECRETS);
    assert_eq!(clean.status, 200);
    let mut leaky = vec![cached(REAL_RT, None), cached(ACCESS, Some(CLIENT_SECRET))];
    for secret in [REAL_RT, CLIENT_SECRET] {
        for encoded in hostile_encodings(secret) {
            leaky.push(cached(ACCESS, Some(&format!("a.{encoded}.b"))));
        }
    }
    for (index, cached) in leaky.iter().enumerate() {
        let got = Broker::token_reply(cached, &SECRETS);
        assert_eq!(
            (got.status, got.reason),
            (502, "secret_in_response"),
            "{index}"
        );
        assert!(got.body.is_empty(), "{index}");
    }
}

/// A credential that changes while Google's answer is handled (a logout or
/// promotion) voids it: agy and every waiter get a 502, nothing is cached.
#[tokio::test]
async fn a_credential_changed_before_the_answer_is_published_voids_it() {
    let bump = |dir: std::path::PathBuf| {
        move || {
            store(&dir)
                .update(|current| {
                    let mut next = current.unwrap().clone();
                    next.generation += 1;
                    Ok((Some(next), ()))
                })
                .unwrap();
        }
    };
    // The change lands just before Google answers 200 (a hook in the mock)…
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let change = std::sync::Mutex::new(Some(bump(dir.path().to_path_buf())));
    let answer = reply(200, &token_body(ACCESS, 3599));
    let early = self::mock(
        Arc::new(move |_, _: &IncomingRequest| {
            if let Some(change) = change.lock().unwrap().take() {
                change();
            }
            answer.clone()
        }),
        true,
    )
    .await;
    let broker = self::broker(dir.path(), &early);
    // …and, separately, after every earlier check, just before publishing.
    let late_dir = tempfile::tempdir().unwrap();
    write_active(late_dir.path());
    let late = self::mock(ok_token(), true).await;
    let late_broker = self::broker(late_dir.path(), &late);
    *lock(&late_broker.before_publish) = Some(Box::new(bump(late_dir.path().to_path_buf())));
    for (broker, mock) in [(&broker, &early), (&late_broker, &late)] {
        let tasks = (0..5)
            .map(|_| {
                let broker = Arc::clone(broker);
                tokio::spawn(async move { broker.handle(&refresh_request(Some(SCOPES))).await })
            })
            .collect::<Vec<_>>();
        mock.wait_for_requests(1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        mock.release();
        for task in tasks {
            let got = task.await.unwrap();
            assert_eq!((got.status, got.reason), (502, "stale_generation"));
            assert!(got.body.is_empty());
        }
        assert_eq!(mock.count(), 1);
        assert!(lock(&broker.cache).is_none());
    }
    assert_logs_clean();
}

#[test]
fn a_failed_bind_or_write_removes_the_published_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(creds::ENDPOINT_FILE);
    let stale = || {
        std::fs::write(&path, b"{}").unwrap();
    };
    let write = |path: &std::path::Path, bytes: &[u8]| crate::private_file::write(path, bytes);
    let remove = |path: &std::path::Path| creds::remove_if_present(path);
    // Bound and written: published.
    let address: SocketAddr = "127.0.0.1:4555".parse().unwrap();
    assert!(publish_endpoint(
        dir.path(),
        Some(address),
        "127.0.0.1:1",
        write,
        remove
    ));
    assert_eq!(creds::read_endpoint(dir.path()).unwrap().listen, address);
    // The bind failed: the old address goes.
    assert!(!publish_endpoint(
        dir.path(),
        None,
        "127.0.0.1:1",
        write,
        remove
    ));
    assert!(!path.exists());
    // Nothing there and nothing to publish: no error.
    assert!(!publish_endpoint(
        dir.path(),
        None,
        "127.0.0.1:1",
        write,
        remove
    ));
    // The write failed: the old address goes too.
    stale();
    let failing = |_: &std::path::Path, _: &[u8]| -> Result<()> { bail!("injected") };
    assert!(!publish_endpoint(
        dir.path(),
        Some(address),
        "127.0.0.1:1",
        failing,
        remove
    ));
    assert!(!path.exists());
}

/// A blind tunnel never reaches this machine: literal local targets are
/// refused before any connection (agy reaches local addresses directly).
#[tokio::test]
async fn literal_local_targets_are_refused_on_the_agy_entry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = agy_state(None, None);
    let hosts = [
        "localhost".to_string(),
        "LOCALHOST.".to_string(),
        "x.localhost".to_string(),
        "127.0.0.1".to_string(),
        "127.1.2.3".to_string(),
        "[::1]".to_string(),
        "[0:0:0:0:0:0:0:1]".to_string(),
        "0.0.0.0".to_string(),
        "[::]".to_string(),
        "[::ffff:127.0.0.1]".to_string(),
        "[::ffff:7f00:1]".to_string(),
        "[::ffff:0.0.0.0]".to_string(),
        "127.1".to_string(),
        "2130706433".to_string(),
        "0x7f.0.0.1".to_string(),
        "0177.0.0.1".to_string(),
        "[::1%lo]".to_string(),
    ];
    for host in &hosts {
        let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        let answer = connect_answer(Arc::clone(&state), EntryPoint::Agy, &request).await;
        assert!(answer.starts_with("HTTP/1.1 403"), "{host}: {answer}");
        let canonical = canonical_host(host);
        assert_eq!(agy_route(&canonical, port), AgyRoute::Deny, "{host}");
    }
    // Nothing was dialled.
    assert!(
        timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err()
    );
    // Private and public addresses and other names still tunnel.
    for host in [
        "10.0.0.1",
        "192.168.1.8",
        "8.8.8.8",
        "[2001:db8::1]",
        "1e100.net",
        "example.com",
    ] {
        assert_eq!(
            agy_route(&canonical_host(host), 443),
            AgyRoute::Tunnel,
            "{host}"
        );
    }
}

/// The readiness probe of `aitp agy` passes on this entry and only with
/// this program's CA.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_readiness_probe_needs_this_entry_and_this_ca() {
    let (ca_cert_pem, ca_key_pem) = test_ca();
    let state = {
        let mut state = State::for_process(Config {
            listen: "127.0.0.1:0".into(),
            base_url: "http://127.0.0.1:1".into(),
            api_key: "MOCK_GATEWAY".into(),
            claude: None,
            codex: None,
            ca_cert_pem: ca_cert_pem.clone(),
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: false,
            desktop_browser_use: false,
            gateway_state_dir: None,
            desktop_config_root: None,
            upstream_proxy: None,
        })
        .unwrap();
        state.agy = None;
        Arc::new(state)
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serving = Arc::clone(&state);
    let server = tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let state = Arc::clone(&serving);
            tokio::spawn(handle_client_on(state, stream, peer, EntryPoint::Agy));
        }
    });
    let ca = ca_cert_pem.clone();
    tokio::task::spawn_blocking(move || crate::agy_cli::probe(address, &ca))
        .await
        .unwrap()
        .unwrap();
    let (other_ca, _) = test_ca();
    assert!(
        tokio::task::spawn_blocking(move || crate::agy_cli::probe(address, &other_ca))
            .await
            .unwrap()
            .is_err()
    );
    server.abort();
}

// ------------------------------------------------------------------ the wire

fn agy_state(broker: Option<Arc<Broker>>, upstream: Option<String>) -> Arc<State> {
    let (ca_cert_pem, ca_key_pem) = test_ca();
    let mut state = State::for_process(Config {
        listen: "127.0.0.1:0".into(),
        base_url: "http://127.0.0.1:1".into(),
        api_key: "MOCK_GATEWAY".into(),
        claude: None,
        codex: None,
        ca_cert_pem,
        ca_key_pem,
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: upstream,
    })
    .unwrap();
    state.agy = broker.map(|broker| {
        Arc::new(AgyRuntime::Broker {
            broker,
            generation: 0,
        })
    });
    Arc::new(state)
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

async fn read_all<R: AsyncRead + Unpin>(stream: &mut R) -> Vec<u8> {
    let mut bytes = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut bytes))
        .await
        .expect("the connection stayed open");
    bytes
}

async fn connect_answer(state: Arc<State>, entry: EntryPoint, request: &str) -> String {
    let (mut stream, task) = connection(state, entry).await;
    stream.write_all(request.as_bytes()).await.unwrap();
    let bytes = read_all(&mut stream).await;
    let result = task.await.unwrap();
    if let Err(error) = &result {
        assert_no_secret(
            format!("{error:#}").as_bytes(),
            &log_sentinels(),
            "an error",
        );
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// An upstream HTTP proxy that accepts one CONNECT, records its target and
/// echoes the tunnel's first bytes back with a prefix.
async fn upstream_proxy() -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let request = read_http_request(&mut reader).await.unwrap();
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let mut opaque = [0u8; 6];
        if reader.read_exact(&mut opaque).await.is_ok() {
            let _ = reader.get_mut().write_all(b"ECHO:").await;
            let _ = reader.get_mut().write_all(&opaque).await;
        }
        format!("{} {}", request.method, request.target)
    });
    (format!("http://{address}"), task)
}

#[tokio::test]
async fn telemetry_is_refused_only_on_the_agy_entry() {
    let answer = connect_answer(
        agy_state(None, None),
        EntryPoint::Agy,
        "CONNECT play.googleapis.com:443 HTTP/1.1\r\nHost: play.googleapis.com:443\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    // The main entry keeps tunneling it (the shared list is unchanged).
    let (proxy, seen) = upstream_proxy().await;
    let (mut stream, task) = connection(agy_state(None, Some(proxy)), EntryPoint::Main).await;
    stream
        .write_all(
            b"CONNECT play.googleapis.com:443 HTTP/1.1\r\nHost: play.googleapis.com:443\r\n\r\n",
        )
        .await
        .unwrap();
    let mut head = vec![0u8; 39];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    drop(stream);
    assert_eq!(seen.await.unwrap(), "CONNECT play.googleapis.com:443");
    let _ = task.await;
    assert_logs_clean();
}

#[tokio::test]
async fn other_hosts_get_a_blind_tunnel_on_the_agy_entry() {
    for host in [
        "daily-cloudcode-pa.googleapis.com",
        OPENAI_HOST,
        ANTHROPIC_HOST,
    ] {
        let (proxy, seen) = upstream_proxy().await;
        let (mut stream, task) = connection(agy_state(None, Some(proxy)), EntryPoint::Agy).await;
        stream
            .write_all(
                format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut head = vec![0u8; 39];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(
            &head, b"HTTP/1.1 200 Connection Established\r\n\r\n",
            "{host}"
        );
        stream.write_all(b"OPAQUE").await.unwrap();
        let mut echo = [0u8; 11];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ECHO:OPAQUE", "{host}");
        drop(stream);
        assert_eq!(seen.await.unwrap(), format!("CONNECT {host}:443"));
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn the_agy_entry_refuses_plain_http_other_ports_and_the_control_host() {
    for request in [
        "CONNECT oauth2.googleapis.com:80 HTTP/1.1\r\nHost: x\r\n\r\n".to_string(),
        format!(
            "CONNECT {}:443 HTTP/1.1\r\nHost: x\r\n\r\n",
            CERTIFICATE_CONTROL_HOST.get()
        ),
        "GET http://oauth2.googleapis.com/token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\n\r\n"
            .to_string(),
        "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
            .to_string(),
    ] {
        let answer = connect_answer(agy_state(None, None), EntryPoint::Agy, &request).await;
        assert!(answer.starts_with("HTTP/1.1 403 "), "{request}: {answer}");
    }
    // Before the protocol: a bad request only closes the connection (never
    // the shared reader's 400/408/413).
    for request in [
        "GARBAGE\r\n\r\n",
        "CONNECT oauth2.googleapis.com:443 HTTP/1.0\r\n\r\n",
        "CONNECT oauth2.googleapis.com:443 HTTP/1.1\nHost: x\n\n",
        "CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello",
        "CONNECT oauth2.googleapis.com HTTP/1.1\r\n\r\n",
        "connect oauth2.googleapis.com:443 HTTP/1.1\r\n\r\n",
    ] {
        let answer = connect_answer(agy_state(None, None), EntryPoint::Agy, request).await;
        assert_eq!(answer, "", "{request:?}");
    }
}

fn client_tls(state: &State) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(&state.ca_cert_pem)) {
        roots.add(cert.unwrap()).unwrap();
    }
    tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// A TLS session to the agy entry's OAuth host.
async fn oauth_session(
    state: Arc<State>,
) -> (
    tokio_rustls::client::TlsStream<TcpStream>,
    tokio::task::JoinHandle<Result<()>>,
) {
    let connector = client_tls(&state);
    let (mut stream, task) = connection(state, EntryPoint::Agy).await;
    stream
        .write_all(b"CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = vec![0u8; 39];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let name = rustls::pki_types::ServerName::try_from(OAUTH_HOST).unwrap();
    (connector.connect(name, stream).await.unwrap(), task)
}

/// One answer on a kept-alive session: head and body.
async fn read_answer<R: AsyncRead + Unpin>(stream: &mut R) -> (String, Vec<u8>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(
            timeout(Duration::from_secs(5), stream.read_u8())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let head = String::from_utf8(head).unwrap();
    let length = head
        .split("\r\n")
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    (head, body)
}

fn http_token(body: &[u8], extra_headers: &str) -> Vec<u8> {
    let mut request = format!(
        "POST /token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept-Encoding: gzip\r\n{extra_headers}\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

#[tokio::test]
async fn the_oauth_host_answers_over_tls_with_rebuilt_headers() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(
        always(MockReply {
            status: 200,
            headers: vec![
                ("Set-Cookie", "NID=1".into()),
                ("X-Goog-Secret", CLIENT_SECRET.into()),
            ],
            body: token_body(ACCESS, 3599),
        }),
        false,
    )
    .await;
    let state = agy_state(Some(broker(dir.path(), &mock)), None);
    let (mut tls, task) = oauth_session(state).await;
    let body = encode(&refresh_fields(PLACEHOLDER, Some(SCOPES)));
    for _ in 0..2 {
        tls.write_all(&http_token(&body, "")).await.unwrap();
        let (head, answer) = read_answer(&mut tls).await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        let lower = head.to_ascii_lowercase();
        assert!(lower.contains("\r\ncache-control: no-store\r\n"), "{head}");
        assert!(lower.contains("\r\ncontent-type: application/json; charset=utf-8\r\n"));
        assert!(lower.contains("\r\nconnection: keep-alive\r\n"));
        for refused in ["set-cookie", "content-encoding", "location", "x-goog"] {
            assert!(!lower.contains(refused), "{head}");
        }
        assert_no_secret(head.as_bytes(), &SECRETS, "the head");
        assert_no_secret(&answer, &SECRETS, "the body");
        let object: Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!(object["access_token"], ACCESS);
    }
    assert_eq!(mock.count(), 1, "the second answer came from the cache");
    drop(tls);
    task.await.unwrap().unwrap();
    assert_logs_clean();
}

#[tokio::test]
async fn malformed_wire_requests_get_an_empty_502_and_never_reach_google() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(ok_token(), false).await;
    let broker = broker(dir.path(), &mock);
    let body = encode(&refresh_fields(PLACEHOLDER, Some(SCOPES)));
    let text = String::from_utf8(body.clone()).unwrap();
    let length = body.len();
    let head = |lines: &str| {
        format!(
            "POST /token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\nContent-Type: application/x-www-form-urlencoded\r\n{lines}\r\n"
        )
    };
    let big = "a".repeat(MAX_FORM_BYTES + 1);
    let cases: Vec<(&str, String)> = vec![
        (
            "TE and CL",
            head(&format!(
                "Content-Length: {length}\r\nTransfer-Encoding: chunked\r\n"
            )) + &text,
        ),
        (
            "chunked",
            head("Transfer-Encoding: chunked\r\n") + &format!("{length:x}\r\n{text}\r\n0\r\n\r\n"),
        ),
        (
            "duplicate CL",
            head(&format!(
                "Content-Length: {length}\r\nContent-Length: {length}\r\n"
            )) + &text,
        ),
        (
            "signed CL",
            head(&format!("Content-Length: +{length}\r\n")) + &text,
        ),
        (
            "bare LF",
            format!(
                "POST /token HTTP/1.1\nHost: oauth2.googleapis.com\nContent-Length: {length}\n\n{text}"
            ),
        ),
        (
            "obs-fold",
            head(&format!(
                "Content-Length: {length}\r\nX-A: 1\r\n  folded\r\n"
            )) + &text,
        ),
        (
            "HTTP/1.0",
            format!(
                "POST /token HTTP/1.0\r\nHost: oauth2.googleapis.com\r\nContent-Length: {length}\r\n\r\n{text}"
            ),
        ),
        (
            "too large",
            head(&format!("Content-Length: {}\r\n", big.len())) + &big,
        ),
        (
            "gzip body",
            head(&format!(
                "Content-Length: {length}\r\nContent-Encoding: gzip\r\n"
            )) + &text,
        ),
        (
            "other host",
            format!(
                "POST /token HTTP/1.1\r\nHost: www.googleapis.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n\r\n{text}"
            ),
        ),
        (
            "no host",
            format!(
                "POST /token HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n\r\n{text}"
            ),
        ),
        (
            "two hosts",
            head(&format!(
                "Host: oauth2.googleapis.com\r\nContent-Length: {length}\r\n"
            )) + &text,
        ),
    ];
    for (name, request) in cases {
        let state = agy_state(Some(Arc::clone(&broker)), None);
        let (mut tls, task) = oauth_session(state).await;
        tls.write_all(request.as_bytes()).await.unwrap();
        let answer = String::from_utf8_lossy(&read_all(&mut tls).await).into_owned();
        assert!(answer.starts_with("HTTP/1.1 502 "), "{name}: {answer}");
        assert!(
            answer.ends_with("Content-Length: 0\r\nConnection: close\r\n\r\n"),
            "{name}: {answer}"
        );
        task.await.unwrap().unwrap();
    }
    assert_eq!(mock.count(), 0);
    assert_logs_clean();
}

#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::test]
async fn an_sni_other_than_the_connect_authority_is_closed_without_an_answer() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(ok_token(), false).await;
    let state = agy_state(Some(broker(dir.path(), &mock)), None);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth(),
    ));
    for name in ["www.googleapis.com", "127.0.0.1"] {
        let (mut stream, task) = connection(Arc::clone(&state), EntryPoint::Agy).await;
        stream
            .write_all(b"CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut head = vec![0u8; 39];
        stream.read_exact(&mut head).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from(name).unwrap();
        let answer = match connector.connect(server_name, stream).await {
            Ok(mut tls) => {
                let body = encode(&refresh_fields(PLACEHOLDER, Some(SCOPES)));
                let _ = tls.write_all(&http_token(&body, "")).await;
                read_all(&mut tls).await
            }
            Err(_) => Vec::new(),
        };
        assert!(
            answer.is_empty(),
            "{name}: {}",
            String::from_utf8_lossy(&answer)
        );
        task.await.unwrap().unwrap();
    }
    assert_eq!(mock.count(), 0);
}

/// The CONNECT's own Host must name the OAuth authority once, and the
/// authority must be spelled plainly: otherwise closed before TLS.
#[tokio::test]
async fn a_connect_host_other_than_its_authority_is_closed_before_tls() {
    let dir = tempfile::tempdir().unwrap();
    write_active(dir.path());
    let mock = mock(ok_token(), false).await;
    let state = agy_state(Some(broker(dir.path(), &mock)), None);
    for request in [
        "CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: other.example:443\r\n\r\n",
        "CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\n\r\n",
        "CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:443\r\nHost: oauth2.googleapis.com:443\r\n\r\n",
        "CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:444\r\n\r\n",
        "CONNECT oauth2.googleapis.com.:443 HTTP/1.1\r\nHost: oauth2.googleapis.com.:443\r\n\r\n",
        "CONNECT [oauth2.googleapis.com]:443 HTTP/1.1\r\nHost: [oauth2.googleapis.com]:443\r\n\r\n",
    ] {
        let (mut stream, task) = connection(Arc::clone(&state), EntryPoint::Agy).await;
        stream.write_all(request.as_bytes()).await.unwrap();
        let answer = read_all(&mut stream).await;
        assert!(
            answer.is_empty(),
            "{request:?}: {}",
            String::from_utf8_lossy(&answer)
        );
        task.await.unwrap().unwrap();
    }
    assert_eq!(mock.count(), 0);
}

// ------------------------------------------------------------------ listener

#[tokio::test]
async fn the_listener_reuses_its_port_unless_reserved() {
    let dir = tempfile::tempdir().unwrap();
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let previous = probe.local_addr().unwrap();
    drop(probe);
    crate::private_file::write(
        &dir.path().join(creds::ENDPOINT_FILE),
        &creds::endpoint_bytes(previous, "127.0.0.1:1").unwrap(),
    )
    .unwrap();
    let listener = bind_listener(dir.path(), &[]).await.unwrap();
    assert_eq!(listener.local_addr().unwrap(), previous);
    drop(listener);
    let listener = bind_listener(dir.path(), &[previous.port()]).await.unwrap();
    assert_ne!(listener.local_addr().unwrap().port(), previous.port());
    assert!(listener.local_addr().unwrap().ip().is_loopback());
}

#[test]
fn the_agy_entry_needs_aitp_the_default_environment_and_the_switch() {
    let dir = tempfile::tempdir().unwrap();
    creds::enable_listener(dir.path()).unwrap();
    // Unit tests run as a distribution without `Cli::Multi` (SAIAI): off,
    // whatever the switch says.
    assert_ne!(crate::policy().cli, crate::product_policy::Cli::Multi);
    assert!(enabled_dir(&EnvContext::process()).is_none());
    assert_eq!(agy_route("play.googleapis.com", 443), AgyRoute::Telemetry);
    assert_eq!(agy_route("play.googleapis.com", 80), AgyRoute::Telemetry);
    assert_eq!(agy_route(OAUTH_HOST, 443), AgyRoute::OAuth);
    assert_eq!(agy_route(OAUTH_HOST, 8443), AgyRoute::Deny);
    assert_eq!(agy_route("www.googleapis.com", 443), AgyRoute::Tunnel);
    assert_eq!(agy_route("", 443), AgyRoute::Deny);
}

#[tokio::test]
async fn an_upstream_proxy_set_to_the_agy_listener_is_refused() {
    let agy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = agy.local_addr().unwrap();
    let (ca_cert_pem, ca_key_pem) = test_ca();
    let state = State::build(
        Config {
            listen: "127.0.0.1:0".into(),
            base_url: "http://127.0.0.1:1".into(),
            api_key: "MOCK_GATEWAY".into(),
            claude: None,
            codex: None,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: false,
            desktop_browser_use: false,
            gateway_state_dir: None,
            desktop_config_root: None,
            upstream_proxy: Some(format!("http://{address}")),
        },
        EnvContext::process(),
        None,
        &[address],
    )
    .unwrap();
    let description = state.http.upstream().snapshot().description().to_string();
    assert!(description.contains("proxy itself"), "{description}");
}
