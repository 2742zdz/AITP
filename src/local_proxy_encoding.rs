//! Request bodies Claude Code compresses (`CLAUDE_CODE_GZIP_REQUEST_BODIES`):
//! the content coding of a request and a bounded decode of its body.
//!
//! Only the two branches that read a Claude body decode it: the Claude
//! Desktop check (a decoded copy; the original bytes are forwarded) and
//! provider profiles (the provider receives plain JSON). The Gateway route
//! forwards the bytes and `Content-Encoding` as they are, and the generic
//! HTTP reader never decodes.
//!
//! A body is either plain (no `Content-Encoding`, or only `identity`) or
//! gzip (exactly one `gzip` coding over all header lines); anything else,
//! including two codings, is refused before anything is read. A gzip body
//! is decoded as a whole (every member, the CRC and length of each, nothing
//! after the last), at most [`MAX_DECODED_BODY_BYTES`] of output, off the
//! async threads and at most [`DECODE_CONCURRENCY`] at a time.

use super::*;
use std::io::Read;

/// The largest decoded body: the largest plain body the proxy reads.
/// Tests use 8 MiB, so the over-limit cases do not inflate 256 MiB in a
/// debug build (too slow on the Windows runner).
pub(super) const MAX_DECODED_BODY_BYTES: usize = if cfg!(test) {
    8 * 1024 * 1024
} else {
    MAX_REQUEST_BODY_BYTES
};
/// Gzip decodes running at once (each may hold up to the limit).
const DECODE_CONCURRENCY: usize = 2;
static DECODE_SLOTS: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(DECODE_CONCURRENCY)));

/// Request headers that describe the encoded bytes (or digest them): none of
/// them is true of a decoded body. `Content-Length` never leaves the proxy
/// as the client sent it (the HTTP client sets the final body's length).
const ENCODED_BODY_HEADERS: [&str; 6] = [
    "content-encoding",
    "content-length",
    "content-md5",
    "digest",
    "content-digest",
    "repr-digest",
];
/// Request headers that digest the body as the client sent it: wrong for
/// any other body (a renamed model, a decoded body).
const DIGEST_HEADERS: [&str; 4] = ["content-md5", "digest", "content-digest", "repr-digest"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Coding {
    Identity,
    Gzip,
}

/// Why a body could not be decoded; each answers the client at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DecodeRefusal {
    /// A coding other than gzip, or more than one coding.
    Unsupported,
    /// Not a complete, valid gzip stream.
    Corrupt,
    /// The decoded body is larger than [`MAX_DECODED_BODY_BYTES`].
    TooLarge,
    /// A coded body whose `Content-Encoding` the request names in
    /// `Connection`: a hop-by-hop header is dropped before forwarding, so
    /// the compressed bytes would go on without their coding.
    HopByHopCoding,
}

impl DecodeRefusal {
    pub(super) fn status(self) -> StatusCode {
        match self {
            Self::Unsupported => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Corrupt | Self::HopByHopCoding => StatusCode::BAD_REQUEST,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }

    /// A stable code for logs.
    pub(super) fn kind(self) -> &'static str {
        match self {
            Self::Unsupported => "content_encoding_unsupported",
            Self::Corrupt => "content_encoding_corrupt",
            Self::TooLarge => "content_encoding_too_large",
            Self::HopByHopCoding => "content_encoding_hop_by_hop",
        }
    }

    /// The Anthropic error body Claude Code shows.
    pub(super) fn body(self) -> Vec<u8> {
        let (error_type, message) = match self {
            Self::Unsupported => (
                "invalid_request_error",
                format!(
                    "{} accepts only a gzip or identity Content-Encoding (one coding); the request was not sent",
                    BRAND.binary_name
                ),
            ),
            Self::Corrupt => (
                "invalid_request_error",
                format!(
                    "{}: the gzip request body is not valid; the request was not sent",
                    BRAND.binary_name
                ),
            ),
            Self::TooLarge => (
                "request_too_large",
                format!(
                    "{}: the decoded request body is larger than {} MiB; the request was not sent",
                    BRAND.binary_name,
                    MAX_DECODED_BODY_BYTES / (1024 * 1024)
                ),
            ),
            Self::HopByHopCoding => (
                "invalid_request_error",
                format!(
                    "{}: the request names Content-Encoding in Connection, so its coding would be dropped; the request was not sent",
                    BRAND.binary_name
                ),
            ),
        };
        serde_json::to_vec(&json!({
            "type": "error",
            "error": {"type": error_type, "message": message},
        }))
        .unwrap_or_default()
    }
}

/// The coding of a request body over every `Content-Encoding` line.
/// `identity` is no coding (as the mapping check has always read it), empty
/// list elements are ignored; one `gzip` is gzip; anything else is refused.
pub(super) fn request_coding(headers: &[(String, String)]) -> Result<Coding, DecodeRefusal> {
    let mut coding = Coding::Identity;
    for token in headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, value)| value.split(','))
        .map(|token| token.trim_matches([' ', '\t']))
        .filter(|token| !token.is_empty() && !token.eq_ignore_ascii_case("identity"))
    {
        if coding != Coding::Identity || !token.eq_ignore_ascii_case("gzip") {
            return Err(DecodeRefusal::Unsupported);
        }
        coding = Coding::Gzip;
    }
    Ok(coding)
}

/// Whether a request forwarded with its own bytes would lose its coding:
/// `Connection` names `Content-Encoding` (any case, in a list) and the body
/// is not plain. Plain requests (`identity` only) are unaffected.
pub(super) fn coding_is_hop_by_hop(headers: &[(String, String)]) -> bool {
    connection_nominated_headers(headers).contains("content-encoding")
        && request_coding(headers) != Ok(Coding::Identity)
}

/// The decoded body of a gzip request; `None` when the body is plain.
/// `body` is only read (a copy is decoded), so the caller may still forward
/// the original bytes.
pub(super) async fn decoded_body(
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Option<Vec<u8>>, DecodeRefusal> {
    match request_coding(headers)? {
        Coding::Identity => Ok(None),
        Coding::Gzip => {
            // The slot moves into the decode, so a request dropped meanwhile
            // still holds it until the decode ends. (The semaphore is never
            // closed; a failure is refused all the same, never skipped.)
            let slot = Arc::clone(&DECODE_SLOTS)
                .acquire_owned()
                .await
                .map_err(|_| DecodeRefusal::Corrupt)?;
            let input = body.to_vec();
            tokio::task::spawn_blocking(move || {
                let decoded = gunzip(&input, MAX_DECODED_BODY_BYTES);
                drop(slot);
                decoded
            })
            .await
            .map_err(|_| DecodeRefusal::Corrupt)?
            .map(Some)
        }
    }
}

/// `body` as one gzip member, made off the async threads under the same
/// limit as decoding; `None` if that failed (the caller then sends it
/// plain).
pub(super) async fn gzip_body(body: bytes::Bytes) -> Option<Vec<u8>> {
    let slot = Arc::clone(&DECODE_SLOTS).acquire_owned().await.ok()?;
    tokio::task::spawn_blocking(move || {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(
            Vec::with_capacity(body.len() / 4),
            flate2::Compression::default(),
        );
        let packed = encoder.write_all(&body).and_then(|()| encoder.finish());
        drop(slot);
        packed.ok()
    })
    .await
    .ok()
    .flatten()
}

/// The headers without those that describe the encoded bytes (for a
/// decoded body).
pub(super) fn without_encoded_body_headers(
    headers: Vec<(String, String)>,
) -> Vec<(String, String)> {
    headers
        .into_iter()
        .filter(|(name, _)| {
            !ENCODED_BODY_HEADERS
                .iter()
                .any(|encoded| name.eq_ignore_ascii_case(encoded))
        })
        .collect()
}

/// The headers without those that digest the body as it was received (for
/// a body that was changed).
pub(super) fn without_digest_headers(headers: Vec<(String, String)>) -> Vec<(String, String)> {
    headers
        .into_iter()
        .filter(|(name, _)| {
            !DIGEST_HEADERS
                .iter()
                .any(|digest| name.eq_ignore_ascii_case(digest))
        })
        .collect()
}

/// The whole gzip stream (every member) with at most `limit` bytes of
/// output. Truncation, a CRC or length mismatch and anything after the last
/// member are [`DecodeRefusal::Corrupt`].
pub(super) fn gunzip(body: &[u8], limit: usize) -> Result<Vec<u8>, DecodeRefusal> {
    if body.is_empty() {
        return Err(DecodeRefusal::Corrupt);
    }
    let mut decoded = Vec::new();
    flate2::read::MultiGzDecoder::new(body)
        .take(limit as u64 + 1)
        .read_to_end(&mut decoded)
        .map_err(|_| DecodeRefusal::Corrupt)?;
    if decoded.len() > limit {
        return Err(DecodeRefusal::TooLarge);
    }
    Ok(decoded)
}

/// `data` as one gzip member (tests).
#[cfg(test)]
pub(super) fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> Vec<(String, String)> {
        values
            .iter()
            .map(|value| ("Content-Encoding".to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn a_coding_named_in_connection_is_hop_by_hop_unless_plain() {
        let request = |connection: &str, coding: &str| {
            vec![
                ("Connection".to_string(), connection.to_string()),
                ("Content-Encoding".to_string(), coding.to_string()),
            ]
        };
        for connection in [
            "content-encoding",
            "Content-Encoding",
            "keep-alive, CONTENT-ENCODING",
            " close ,content-encoding ",
        ] {
            assert!(
                coding_is_hop_by_hop(&request(connection, "gzip")),
                "{connection}"
            );
            // Refused either way: a coding that is not gzip is no better.
            assert!(
                coding_is_hop_by_hop(&request(connection, "br")),
                "{connection}"
            );
            assert!(
                !coding_is_hop_by_hop(&request(connection, "identity")),
                "{connection}"
            );
        }
        assert!(!coding_is_hop_by_hop(&request("keep-alive", "gzip")));
        assert!(!coding_is_hop_by_hop(&request("content-encodings", "gzip")));
        assert!(!coding_is_hop_by_hop(&headers(&["gzip"])));
    }

    #[test]
    fn digest_headers_are_dropped_and_nothing_else() {
        let kept = without_digest_headers(
            [
                ("Content-MD5", "a"),
                ("digest", "b"),
                ("Content-Digest", "c"),
                ("REPR-DIGEST", "d"),
                ("Content-Type", "application/json"),
                ("Content-Encoding", "gzip"),
                ("Want-Digest", "sha-256"),
            ]
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .to_vec(),
        );
        let names: Vec<&str> = kept.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["Content-Type", "Content-Encoding", "Want-Digest"]);
    }

    #[test]
    fn request_coding_accepts_one_gzip_or_only_identity() {
        for plain in [
            &[][..],
            &["identity"],
            &["Identity,, identity"],
            &["identity", " IDENTITY "],
            &[""],
        ] {
            assert_eq!(
                request_coding(&headers(plain)),
                Ok(Coding::Identity),
                "{plain:?}"
            );
        }
        for gzip in [
            &["gzip"][..],
            &["GZip"],
            &["identity, gzip"],
            &["gzip", "identity"],
        ] {
            assert_eq!(request_coding(&headers(gzip)), Ok(Coding::Gzip), "{gzip:?}");
        }
        for refused in [
            &["br"][..],
            &["zstd"],
            &["deflate"],
            &["x-gzip"],
            &["gzip, gzip"],
            &["gzip", "gzip"],
            &["gzip, br"],
            &["identity", "identity, br"],
            &["gzip;q=1"],
        ] {
            assert_eq!(
                request_coding(&headers(refused)),
                Err(DecodeRefusal::Unsupported),
                "{refused:?}"
            );
        }
        // Other headers are not codings.
        let other = vec![("Accept-Encoding".to_string(), "br".to_string())];
        assert_eq!(request_coding(&other), Ok(Coding::Identity));
    }

    #[test]
    fn gunzip_reads_every_member_and_checks_the_whole_stream() {
        let body = br#"{"model":"claude-opus-5-5","messages":[]}"#;
        let one = gzip(body);
        assert_eq!(gunzip(&one, 1024).unwrap(), body);
        // Two members are one body.
        let two = [gzip(b"{\"a\":"), gzip(b"1}")].concat();
        assert_eq!(gunzip(&two, 1024).unwrap(), b"{\"a\":1}");
        // Truncated anywhere (header, deflate data, trailer).
        for cut in [1, 5, one.len() / 2, one.len() - 4, one.len() - 1] {
            assert_eq!(
                gunzip(&one[..cut], 1024),
                Err(DecodeRefusal::Corrupt),
                "cut {cut}"
            );
        }
        // A CRC mismatch.
        let mut crc = one.clone();
        let at = crc.len() - 8;
        crc[at] ^= 0xff;
        assert_eq!(gunzip(&crc, 1024), Err(DecodeRefusal::Corrupt));
        // A length mismatch.
        let mut length = one.clone();
        let at = length.len() - 1;
        length[at] ^= 0x01;
        assert_eq!(gunzip(&length, 1024), Err(DecodeRefusal::Corrupt));
        // Anything after the last member.
        for trailing in [&b"x"[..], b"\0", b"\0\0\0\0", b"{}"] {
            let garbage = [one.as_slice(), trailing].concat();
            assert_eq!(
                gunzip(&garbage, 1024),
                Err(DecodeRefusal::Corrupt),
                "{trailing:?}"
            );
        }
        // Not gzip at all, and an empty body.
        assert_eq!(gunzip(body, 1024), Err(DecodeRefusal::Corrupt));
        assert_eq!(gunzip(b"", 1024), Err(DecodeRefusal::Corrupt));
    }

    #[test]
    fn gunzip_output_is_bounded() {
        let body = vec![b'a'; 4096];
        let packed = gzip(&body);
        assert_eq!(gunzip(&packed, 4096).unwrap(), body);
        assert_eq!(gunzip(&packed, 4095), Err(DecodeRefusal::TooLarge));
        // A small body that expands far past the limit stops at the limit.
        let bomb = gzip(&vec![0u8; 8 * 1024 * 1024]);
        assert!(bomb.len() < 64 * 1024);
        assert_eq!(gunzip(&bomb, 1024 * 1024), Err(DecodeRefusal::TooLarge));
    }

    #[tokio::test]
    async fn gzip_body_round_trips() {
        let body = br#"{"model":"glm-5","messages":[]}"#.repeat(100);
        let packed = gzip_body(bytes::Bytes::from(body.clone())).await.unwrap();
        assert!(packed.len() < body.len());
        assert_eq!(gunzip(&packed, body.len()).unwrap(), body);
    }

    #[tokio::test]
    async fn decoded_body_is_none_for_plain_and_a_copy_for_gzip() {
        let body = br#"{"model":"m"}"#;
        assert_eq!(decoded_body(&headers(&[]), body).await, Ok(None));
        assert_eq!(decoded_body(&headers(&["identity"]), body).await, Ok(None));
        let packed = gzip(body);
        assert_eq!(
            decoded_body(&headers(&["gzip"]), &packed).await,
            Ok(Some(body.to_vec()))
        );
        assert_eq!(
            decoded_body(&headers(&["gzip"]), body).await,
            Err(DecodeRefusal::Corrupt)
        );
        assert_eq!(
            decoded_body(&headers(&["gzip", "gzip"]), &packed).await,
            Err(DecodeRefusal::Unsupported)
        );
    }

    #[test]
    fn refusals_are_anthropic_errors() {
        for (refusal, status, error_type) in [
            (DecodeRefusal::Unsupported, 415, "invalid_request_error"),
            (DecodeRefusal::Corrupt, 400, "invalid_request_error"),
            (DecodeRefusal::TooLarge, 413, "request_too_large"),
        ] {
            assert_eq!(refusal.status().as_u16(), status);
            let body: Value = serde_json::from_slice(&refusal.body()).unwrap();
            assert_eq!(body["type"], "error");
            assert_eq!(body["error"]["type"], error_type);
            assert!(
                body["error"]["message"]
                    .as_str()
                    .is_some_and(|m| !m.is_empty())
            );
        }
    }

    #[test]
    fn decoded_headers_drop_only_the_encoded_body_headers() {
        let headers = [
            ("Content-Encoding", "gzip"),
            ("content-length", "12"),
            ("Content-MD5", "x"),
            ("Digest", "sha-256=x"),
            ("Content-Digest", "sha-256=:x:"),
            ("Repr-Digest", "sha-256=:x:"),
            ("Content-Type", "application/json"),
            ("anthropic-version", "2023-06-01"),
            ("Accept-Encoding", "gzip"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()));
        let kept = without_encoded_body_headers(headers.to_vec());
        assert_eq!(
            kept.iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["Content-Type", "anthropic-version", "Accept-Encoding"]
        );
    }
}
