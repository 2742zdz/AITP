//! The page's credentials: the one-time launch code (80 random bits,
//! base32 in four groups, ten minutes) and the session secret it is
//! exchanged for (256 bits, kept in the page's memory only), compared in
//! constant time; failures go through a global token bucket.

use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// How long the launch code can be exchanged.
pub(crate) const LAUNCH_TTL: Duration = Duration::from_secs(10 * 60);

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// 80 bits as 16 base32 characters.
fn base32_80(bytes: &[u8; 10]) -> String {
    let mut value: u128 = 0;
    for byte in bytes {
        value = (value << 8) | u128::from(*byte);
    }
    (0..16)
        .rev()
        .map(|index| BASE32[((value >> (index * 5)) & 31) as usize] as char)
        .collect()
}

/// The code as typed or as carried in the fragment, normalized: case and
/// separators (`-`, spaces) do not matter, and `0`/`1`/`8` read as
/// `O`/`I`/`B`. `None` unless exactly 16 base32 characters remain.
pub(crate) fn normalize_code(input: &str) -> Option<Zeroizing<String>> {
    if input.len() > 64 {
        return None;
    }
    let mut code = Zeroizing::new(String::with_capacity(16));
    for ch in input.chars() {
        match ch {
            '-' | ' ' | '\t' => {}
            '0' => code.push('O'),
            '1' => code.push('I'),
            '8' => code.push('B'),
            ch if ch.is_ascii_alphabetic() => code.push(ch.to_ascii_uppercase()),
            '2'..='7' => code.push(ch),
            _ => return None,
        }
    }
    (code.len() == 16).then_some(code)
}

/// The launch code: `XXXX-XXXX-XXXX-XXXX` as shown, the plain 16
/// characters as compared.
pub(crate) struct LaunchCode {
    plain: Zeroizing<String>,
    issued: Instant,
}

impl LaunchCode {
    pub(crate) fn new() -> Self {
        let mut bytes: [u8; 10] = rand::random();
        let plain = Zeroizing::new(base32_80(&bytes));
        bytes.fill(0);
        Self {
            plain,
            issued: Instant::now(),
        }
    }

    /// `XXXX-XXXX-XXXX-XXXX`.
    pub(crate) fn display(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(19));
        for (index, ch) in self.plain.chars().enumerate() {
            if index > 0 && index % 4 == 0 {
                text.push('-');
            }
            text.push(ch);
        }
        text
    }

    pub(crate) fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.issued) >= LAUNCH_TTL
    }

    /// Constant time over the normalized 16 characters.
    pub(crate) fn matches(&self, candidate: &str) -> bool {
        normalize_code(candidate)
            .is_some_and(|candidate| bool::from(candidate.as_bytes().ct_eq(self.plain.as_bytes())))
    }
}

/// The session: two independent 256-bit values handed to the page once,
/// in the exchange response. The page sends `header` (base64url, no
/// padding) in `X-AITP-Session` on every request; `seal` never leaves the
/// page again: it is the key material credentials are encrypted under, so
/// a listener that sees later requests (the session header, ciphertext,
/// nonce and additional data) still cannot open them.
pub(crate) struct Session {
    header: Zeroizing<String>,
    seal: Zeroizing<[u8; 32]>,
    seal_text: Zeroizing<String>,
}

impl Session {
    pub(crate) fn new() -> Self {
        use base64::Engine;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let header = Zeroizing::new(rand::random::<[u8; 32]>());
        let seal = Zeroizing::new(rand::random::<[u8; 32]>());
        Self {
            header: Zeroizing::new(encode(header.as_slice())),
            seal_text: Zeroizing::new(encode(seal.as_slice())),
            seal,
        }
    }

    /// The credential key material (never accepted as authentication).
    pub(crate) fn seal(&self) -> &[u8; 32] {
        &self.seal
    }

    pub(crate) fn seal_text(&self) -> &str {
        &self.seal_text
    }

    pub(crate) fn header_value(&self) -> &str {
        &self.header
    }

    /// Constant time (the lengths are public).
    pub(crate) fn matches(&self, candidate: &str) -> bool {
        candidate.len() == self.header.len()
            && bool::from(candidate.as_bytes().ct_eq(self.header.as_bytes()))
    }
}

/// What the one launch code and the one session are now.
pub(crate) enum AuthState {
    /// The code can still be exchanged.
    Waiting(LaunchCode),
    /// Exchanged: the only session of this process.
    Active(Session),
    /// The code expired unused.
    Expired,
}

pub(crate) enum Exchange {
    /// The session header value and the seal key, base64url.
    Ok(Zeroizing<String>, Zeroizing<String>),
    /// Wrong or malformed code (the code stays valid).
    Refused,
    /// Already exchanged or expired: nothing can log in any more.
    Gone,
}

impl AuthState {
    /// One-time and atomic (the caller holds the lock around this call).
    pub(crate) fn exchange(&mut self, candidate: &str, now: Instant) -> Exchange {
        match self {
            Self::Waiting(code) if code.expired(now) => {
                *self = Self::Expired;
                Exchange::Gone
            }
            Self::Waiting(code) if code.matches(candidate) => {
                let session = Session::new();
                let header = Zeroizing::new(session.header_value().to_string());
                let seal = Zeroizing::new(session.seal_text().to_string());
                *self = Self::Active(session);
                Exchange::Ok(header, seal)
            }
            Self::Waiting(_) => Exchange::Refused,
            Self::Active(_) | Self::Expired => Exchange::Gone,
        }
    }

    pub(crate) fn session(&self) -> Option<&Session> {
        match self {
            Self::Active(session) => Some(session),
            _ => None,
        }
    }
}

/// The exchange's proof: HMAC-SHA256 under the page's proof key over
/// `code \n session \n seal`, base64url. The key is in the page this
/// process served once; a process that takes the port later cannot make
/// it, so the page refuses a session from it.
pub(crate) fn proof(key: &[u8; 32], code: &str, session: &str, seal: &str) -> String {
    use base64::Engine;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&key, format!("{code}\n{session}\n{seal}").as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref())
}

/// A global token bucket for failed exchanges and session checks.
pub(crate) struct Bucket {
    tokens: f64,
    capacity: f64,
    per_second: f64,
    at: Instant,
}

impl Bucket {
    pub(crate) fn new(capacity: f64, per_second: f64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            per_second,
            at: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.capacity);
        self.at = now;
    }

    /// Whether a check may run now (a token is left).
    pub(crate) fn allows(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= 1.0
    }

    /// A failed check takes a token.
    pub(crate) fn fail(&mut self, now: Instant) {
        self.refill(now);
        self.tokens = (self.tokens - 1.0).max(0.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_80_bits_in_four_groups_and_accepts_typing_variants() {
        let code = LaunchCode::new();
        let shown = code.display();
        assert_eq!(shown.len(), 19);
        assert_eq!(shown.matches('-').count(), 3);
        assert!(code.matches(&shown));
        assert!(code.matches(&shown.to_lowercase()));
        assert!(code.matches(&shown.replace('-', " ")));
        assert!(code.matches(&shown.replace('-', "")));
        assert!(!code.matches(&shown[..18]));
        assert!(!code.matches(&format!("{}A", shown.as_str())));
        assert_eq!(base32_80(&[0xff; 10]), "7777777777777777");
        assert_eq!(base32_80(&[0; 10]), "AAAAAAAAAAAAAAAA");
        assert_eq!(
            normalize_code("o0i1-b8aa-aaaa-aaaa").unwrap().as_str(),
            "OOIIBBAAAAAAAAAA"
        );
        assert!(normalize_code("AAAA-AAAA-AAAA-AAA!").is_none());
    }

    #[test]
    fn exchange_is_one_time_and_expires() {
        let code = LaunchCode::new();
        let shown = code.display().to_string();
        let mut state = AuthState::Waiting(code);
        let now = Instant::now();
        assert!(matches!(state.exchange("AAAA", now), Exchange::Refused));
        let Exchange::Ok(header, seal) = state.exchange(&shown, now) else {
            panic!("the code is accepted once");
        };
        assert!(state.session().unwrap().matches(&header));
        assert_ne!(header, seal, "the seal key is not the session header");
        assert!(!state.session().unwrap().matches(&seal));
        assert!(!state.session().unwrap().matches("x"));
        assert!(matches!(state.exchange(&shown, now), Exchange::Gone));

        let code = LaunchCode::new();
        let shown = code.display().to_string();
        let mut state = AuthState::Waiting(code);
        let later = Instant::now() + LAUNCH_TTL;
        assert!(matches!(state.exchange(&shown, later), Exchange::Gone));
        assert!(matches!(state, AuthState::Expired));
    }

    #[test]
    fn concurrent_exchanges_succeed_once() {
        let code = LaunchCode::new();
        let shown = code.display().to_string();
        let state = std::sync::Arc::new(std::sync::Mutex::new(AuthState::Waiting(code)));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let state = std::sync::Arc::clone(&state);
                let shown = shown.clone();
                std::thread::spawn(move || {
                    matches!(
                        state.lock().unwrap().exchange(&shown, Instant::now()),
                        Exchange::Ok(..)
                    )
                })
            })
            .collect();
        let won = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(won, 1);
    }

    /// The page verifies this with WebCrypto (HMAC SHA-256, raw key).
    #[test]
    fn proof_is_hmac_over_code_session_and_seal() {
        let key = [3_u8; 32];
        let a = proof(&key, "AAAA-BBBB-CCCC-DDDD", "s", "k");
        assert_eq!(a.len(), 43);
        assert_ne!(a, proof(&key, "AAAA-BBBB-CCCC-DDDE", "s", "k"));
        assert_ne!(a, proof(&key, "AAAA-BBBB-CCCC-DDDD", "s", "l"));
        assert_ne!(a, proof(&[4_u8; 32], "AAAA-BBBB-CCCC-DDDD", "s", "k"));
        // A WebCrypto vector (Node 24 crypto.subtle.sign("HMAC", …)).
        assert_eq!(proof(&key, "code", "session", "seal"), WEBCRYPTO_PROOF);
    }

    const WEBCRYPTO_PROOF: &str = "_pWzYAZnHDvinotJyGV7ivSx7BLAVYT_S0ioLS9Rfzo";

    #[test]
    fn bucket_throttles_failures_and_refills() {
        let mut bucket = Bucket::new(3.0, 5.0);
        let now = Instant::now();
        for _ in 0..3 {
            assert!(bucket.allows(now));
            bucket.fail(now);
        }
        assert!(!bucket.allows(now));
        assert!(bucket.allows(now + Duration::from_millis(250)));
    }
}
