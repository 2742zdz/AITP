//! A minimal HTTP/1.1 server side for the page: one request per
//! connection (`Connection: close`), a bounded head and body, and the
//! request contract checked on the raw head before anything else runs
//! (Host byte-exact, Origin on POST, one JSON content type, the session
//! header). Every response carries the same security headers and never a
//! CORS header.

use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const MAX_HEAD: usize = 16 * 1024;
pub(crate) const MAX_BODY: usize = 64 * 1024;
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const SESSION_HEADER: &str = "x-aitp-session";

pub(crate) const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// A request head as received (header names kept as sent).
#[derive(Debug)]
pub(crate) struct Head {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: Vec<(String, String)>,
}

impl Head {
    /// Every value of `name` (case-insensitive), surrounding whitespace
    /// removed.
    pub(crate) fn values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    /// The one value of `name`; `Err` when it is repeated.
    pub(crate) fn single(&self, name: &str) -> Result<Option<&str>, ()> {
        match self.values(name).as_slice() {
            [] => Ok(None),
            [value] => Ok(Some(value)),
            _ => Err(()),
        }
    }
}

/// Parses a request head (without the final empty line). `None` for
/// anything that is not a plain HTTP/1.x request head.
pub(crate) fn parse_head(bytes: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split("\r\n");
    let request = lines.next()?;
    let mut parts = request.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || target.is_empty()
    {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // No obsolete line folding, no space before the colon.
        if line.starts_with([' ', '\t']) {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if value.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return None;
        }
        headers.push((name.to_string(), value.to_string()));
    }
    Some(Head {
        method: method.to_string(),
        target: target.to_string(),
        headers,
    })
}

/// The path of an accepted request; the status otherwise. `X-Forwarded-*`
/// plays no part.
pub(crate) fn check_host(head: &Head, port: u16) -> Result<String, u16> {
    let authority = format!("127.0.0.1:{port}");
    match head.single("host") {
        Ok(Some(host)) if host == authority => {}
        _ => return Err(421),
    }
    let path_and_query = if head.target.starts_with('/') {
        head.target.as_str()
    } else if let Some(rest) = head.target.strip_prefix("http://") {
        // Absolute form: its authority must be the same.
        let (target_authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        if target_authority != authority {
            return Err(421);
        }
        path
    } else if head.target.contains("://") {
        return Err(421);
    } else {
        return Err(400);
    };
    let path = path_and_query.split(['?', '#']).next().unwrap_or("/");
    Ok(path.to_string())
}

/// POST: the page's own origin, one `application/json` content type and a
/// bounded `Content-Length`. Returns the body length.
pub(crate) fn check_post(head: &Head, port: u16) -> Result<usize, u16> {
    let origin = format!("http://127.0.0.1:{port}");
    match head.single("origin") {
        Ok(Some(value)) if value == origin => {}
        _ => return Err(403),
    }
    match head.single("content-type") {
        Ok(Some(value)) if is_json_media_type(value) => {}
        _ => return Err(415),
    }
    if !head.values("transfer-encoding").is_empty() {
        return Err(400);
    }
    let length = match head.single("content-length") {
        Ok(Some(value)) if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
            value.parse::<usize>().map_err(|_| 413_u16)?
        }
        Ok(None) => return Err(411),
        _ => return Err(400),
    };
    if length > MAX_BODY {
        return Err(413);
    }
    Ok(length)
}

/// A GET carries no body: no `Transfer-Encoding`, no `Content-Length`
/// other than 0.
pub(crate) fn check_get(head: &Head) -> Result<(), u16> {
    if !head.values("transfer-encoding").is_empty() {
        return Err(400);
    }
    match head.single("content-length") {
        Ok(None) | Ok(Some("0")) => Ok(()),
        _ => Err(400),
    }
}

fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// `application/json` with optional parameters, by the media-type grammar
/// (RFC 9110 §8.3.1): `type "/" subtype *( OWS ";" OWS [ token "="
/// ( token / quoted-string ) ] )`. Anything else is refused.
pub(crate) fn is_json_media_type(value: &str) -> bool {
    let (media, mut rest) = match value.find(';') {
        Some(index) => (&value[..index], &value[index..]),
        None => (value, ""),
    };
    let Some((kind, subtype)) = media.trim_end_matches([' ', '\t']).split_once('/') else {
        return false;
    };
    if !is_token(kind)
        || !is_token(subtype)
        || !kind.eq_ignore_ascii_case("application")
        || !subtype.eq_ignore_ascii_case("json")
    {
        return false;
    }
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return true;
        }
        let Some(after) = rest.strip_prefix(';') else {
            return false;
        };
        rest = after.trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with(';') {
            continue;
        }
        let Some((name, after)) = rest.split_once('=') else {
            return false;
        };
        if !is_token(name) {
            return false;
        }
        if let Some(quoted) = after.strip_prefix('"') {
            // quoted-string: qdtext or a backslash pair, up to the quote.
            let mut chars = quoted.char_indices();
            let mut end = None;
            while let Some((index, ch)) = chars.next() {
                match ch {
                    '"' => {
                        end = Some(index);
                        break;
                    }
                    '\\' => {
                        if chars.next().is_none() {
                            return false;
                        }
                    }
                    ch if ch == '\t' || (' '..='~').contains(&ch) || ch as u32 >= 0x80 => {}
                    _ => return false,
                }
            }
            let Some(end) = end else {
                return false;
            };
            rest = &quoted[end + 1..];
        } else {
            let length = after
                .find([';', ' ', '\t'])
                .unwrap_or(after.len());
            if !is_token(&after[..length]) {
                return false;
            }
            rest = &after[length..];
        }
    }
}

/// The session header: `Err` when repeated.
pub(crate) fn session_header(head: &Head) -> Result<Option<&str>, ()> {
    head.single(SESSION_HEADER)
}

pub(crate) enum ReadHead {
    Head(Head, Vec<u8>),
    /// Status to answer (malformed, too large).
    Reject(u16),
    /// Closed or timed out: nothing to answer.
    Gone,
}

/// Reads the head (bounded, with a deadline); the bytes after it start
/// the body.
pub(crate) async fn read_head<R: AsyncRead + Unpin>(stream: &mut R) -> ReadHead {
    let mut buffer = Vec::with_capacity(1024);
    let deadline = tokio::time::Instant::now() + READ_TIMEOUT;
    loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            if end > MAX_HEAD {
                return ReadHead::Reject(431);
            }
            let rest = buffer[end + 4..].to_vec();
            return match parse_head(&buffer[..end]) {
                Some(head) => ReadHead::Head(head, rest),
                None => ReadHead::Reject(400),
            };
        }
        if buffer.len() > MAX_HEAD {
            return ReadHead::Reject(431);
        }
        let mut chunk = [0_u8; 2048];
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return ReadHead::Gone,
            Ok(Ok(read)) => buffer.extend_from_slice(&chunk[..read]),
        }
    }
}

/// Reads exactly `length` body bytes (`started` already read).
pub(crate) async fn read_body<R: AsyncRead + Unpin>(
    stream: &mut R,
    mut started: Vec<u8>,
    length: usize,
) -> Option<Vec<u8>> {
    if started.len() > length {
        return None;
    }
    let deadline = tokio::time::Instant::now() + READ_TIMEOUT;
    while started.len() < length {
        let mut chunk = vec![0_u8; (length - started.len()).min(8192)];
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(read)) => started.extend_from_slice(&chunk[..read]),
        }
    }
    Some(started)
}

pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) content_type: &'static str,
    pub(crate) body: Vec<u8>,
}

impl Response {
    pub(crate) fn status(status: u16) -> Self {
        Self::json(
            status,
            &serde_json::json!({"ok": false, "error": error_code(status)}),
        )
    }

    pub(crate) fn json(status: u16, value: &serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: serde_json::to_vec(value).unwrap_or_default(),
        }
    }
}

fn error_code(status: u16) -> &'static str {
    match status {
        400 => "bad_request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        409 => "conflict",
        411 => "length_required",
        413 => "too_large",
        415 => "unsupported_media_type",
        421 => "misdirected",
        429 => "too_many_requests",
        431 => "header_too_large",
        _ => "error",
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// The full response: status line, the security headers on every
/// response, and the body.
pub(crate) fn encode(response: &Response) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nContent-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\nCache-Control: no-store\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nConnection: close\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    if response.status == 405 {
        head.push_str("Allow: GET, POST\r\n");
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&response.body);
    bytes
}

pub(crate) async fn write<W: AsyncWrite + Unpin>(stream: &mut W, response: &Response) {
    let bytes = encode(response);
    let _ = tokio::time::timeout(READ_TIMEOUT, async {
        let _ = stream.write_all(&bytes).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORT: u16 = 41234;

    fn head(text: &str) -> Head {
        parse_head(text.as_bytes()).expect(text)
    }

    fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> Head {
        let mut text = format!("{method} {target} HTTP/1.1\r\n");
        for (name, value) in headers {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        head(text.trim_end_matches("\r\n"))
    }

    #[test]
    fn host_must_be_byte_exact() {
        let ok = request("GET", "/api/snapshot", &[("Host", "127.0.0.1:41234")]);
        assert_eq!(check_host(&ok, PORT), Ok("/api/snapshot".to_string()));
        let lower = request("GET", "/?x=1", &[("hOsT", "127.0.0.1:41234")]);
        assert_eq!(check_host(&lower, PORT), Ok("/".to_string()));
        for host in [
            "localhost:41234",
            "127.0.0.1.:41234",
            "[::1]:41234",
            "127.0.0.1",
            "127.0.0.1:41235",
            "127.0.0.1:041234",
            "rebind.example:41234",
            "127.0.0.1:41234.",
            "127.0.0.2:41234",
        ] {
            let request = request("GET", "/", &[("Host", host)]);
            assert_eq!(check_host(&request, PORT), Err(421), "{host}");
        }
        assert_eq!(check_host(&request("GET", "/", &[]), PORT), Err(421));
        let duplicate = request(
            "GET",
            "/",
            &[("Host", "127.0.0.1:41234"), ("Host", "127.0.0.1:41234")],
        );
        assert_eq!(check_host(&duplicate, PORT), Err(421));
        // X-Forwarded-* is ignored either way.
        let forwarded = request(
            "GET",
            "/",
            &[
                ("Host", "evil.example"),
                ("X-Forwarded-Host", "127.0.0.1:41234"),
            ],
        );
        assert_eq!(check_host(&forwarded, PORT), Err(421));
        let absolute = request(
            "GET",
            "http://127.0.0.1:41234/app.js",
            &[("Host", "127.0.0.1:41234")],
        );
        assert_eq!(check_host(&absolute, PORT), Ok("/app.js".to_string()));
        let disagree = request(
            "GET",
            "http://evil.example/app.js",
            &[("Host", "127.0.0.1:41234")],
        );
        assert_eq!(check_host(&disagree, PORT), Err(421));
        let https = request(
            "GET",
            "https://127.0.0.1:41234/",
            &[("Host", "127.0.0.1:41234")],
        );
        assert_eq!(check_host(&https, PORT), Err(421));
    }

    #[test]
    fn post_needs_origin_json_and_a_bounded_length() {
        let base = |extra: &[(&str, &str)]| {
            let mut headers = vec![("Host", "127.0.0.1:41234")];
            headers.extend_from_slice(extra);
            request("POST", "/api/session", &headers)
        };
        let good = [
            ("Origin", "http://127.0.0.1:41234"),
            ("Content-Type", "application/json; charset=utf-8"),
            ("Content-Length", "10"),
        ];
        assert_eq!(check_post(&base(&good), PORT), Ok(10));
        for origin in [
            None,
            Some("null"),
            Some("http://localhost:41234"),
            Some("http://127.0.0.1:41235"),
            Some("https://127.0.0.1:41234"),
            Some("http://evil.example"),
        ] {
            let mut headers = vec![good[1], good[2]];
            if let Some(origin) = origin {
                headers.push(("Origin", origin));
            }
            assert_eq!(check_post(&base(&headers), PORT), Err(403), "{origin:?}");
        }
        let two_origins = base(&[good[0], good[0], good[1], good[2]]);
        assert_eq!(check_post(&two_origins, PORT), Err(403));
        for content_type in [
            None,
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            Some("multipart/form-data; boundary=x"),
            Some("application/json, text/plain"),
            Some("application/jsonx"),
        ] {
            let mut headers = vec![good[0], good[2]];
            if let Some(value) = content_type {
                headers.push(("Content-Type", value));
            }
            assert_eq!(
                check_post(&base(&headers), PORT),
                Err(415),
                "{content_type:?}"
            );
        }
        for (value, ok) in [
            ("application/json", true),
            ("Application/JSON", true),
            ("application/json;charset=utf-8", true),
            ("application/json ; charset=\"utf-8\"", true),
            ("application/json; a=\"x,y;z\"", true),
            ("application/json; a=\"q\\\"q\"", true),
            ("application/json; charset", false),
            ("application/json; =x", false),
            ("application/json; a=\"unterminated", false),
            ("application/json x", false),
            ("application/json, text/plain", false),
            ("application/json; a=b c", false),
            ("application /json", false),
        ] {
            assert_eq!(is_json_media_type(value), ok, "{value}");
        }
        let two_types = base(&[
            good[0],
            good[1],
            ("Content-Type", "application/json"),
            good[2],
        ]);
        assert_eq!(check_post(&two_types, PORT), Err(415));
        let too_long = base(&[good[0], good[1], ("Content-Length", "65537")]);
        assert_eq!(check_post(&too_long, PORT), Err(413));
        let huge = base(&[
            good[0],
            good[1],
            ("Content-Length", "99999999999999999999999"),
        ]);
        assert_eq!(check_post(&huge, PORT), Err(413));
        let chunked = base(&[good[0], good[1], ("Transfer-Encoding", "chunked")]);
        assert_eq!(check_post(&chunked, PORT), Err(400));
        let missing = base(&[good[0], good[1]]);
        assert_eq!(check_post(&missing, PORT), Err(411));
        let negative = base(&[good[0], good[1], ("Content-Length", "-1")]);
        assert_eq!(check_post(&negative, PORT), Err(400));
    }

    #[test]
    fn a_get_carries_no_body() {
        let get = |headers: &[(&str, &str)]| {
            let mut all = vec![("Host", "127.0.0.1:41234")];
            all.extend_from_slice(headers);
            check_get(&request("GET", "/api/snapshot", &all))
        };
        assert_eq!(get(&[]), Ok(()));
        assert_eq!(get(&[("Content-Length", "0")]), Ok(()));
        assert_eq!(get(&[("Content-Length", "5")]), Err(400));
        assert_eq!(get(&[("Transfer-Encoding", "chunked")]), Err(400));
        assert_eq!(
            get(&[("Content-Length", "0"), ("Content-Length", "0")]),
            Err(400)
        );
    }

    #[test]
    fn malformed_heads_and_duplicate_sessions_are_refused() {
        assert!(parse_head(b"GET / HTTP/2\r\nHost: x").is_none());
        assert!(parse_head(b"GET  / HTTP/1.1").is_none());
        assert!(parse_head(b"get / HTTP/1.1").is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\n folded: x").is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\nbad name: x").is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\nx: a\x01b").is_none());
        let two = request(
            "GET",
            "/api/snapshot",
            &[("X-AITP-Session", "a"), ("x-aitp-session", "a")],
        );
        assert!(session_header(&two).is_err());
    }

    #[test]
    fn every_response_carries_the_security_headers_and_no_cors() {
        let text = String::from_utf8(encode(&Response::status(404))).unwrap();
        for header in [
            "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n",
            "X-Content-Type-Options: nosniff\r\n",
            "Referrer-Policy: same-origin\r\n",
            "Cache-Control: no-store\r\n",
            "Cross-Origin-Resource-Policy: same-origin\r\n",
            "X-Frame-Options: DENY\r\n",
        ] {
            assert!(text.contains(header), "{header}");
        }
        assert!(!text.to_ascii_lowercase().contains("access-control"));
    }
}
