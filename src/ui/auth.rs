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
/// `normalizeCode` in `assets/app.js` must normalize the same way (the
/// HMAC proof is keyed by the normalized code).
#[cfg(test)]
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
    #[cfg(test)]
    pub(crate) fn matches(&self, candidate: &str) -> bool {
        normalize_code(candidate)
            .is_some_and(|candidate| bool::from(candidate.as_bytes().ct_eq(self.plain.as_bytes())))
    }

    /// The page proves it knows the code without sending it: HMAC-SHA256
    /// keyed by the normalized code over a message bound to this process's
    /// one-time challenge (verified in constant time).
    pub(crate) fn proven_by(&self, message: &str, proof: &[u8]) -> bool {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, self.plain.as_bytes());
        ring::hmac::verify(&key, message.as_bytes(), proof).is_ok()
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
    /// Tests: an exchange with the code itself.
    #[cfg(test)]
    pub(crate) fn exchange(&mut self, candidate: &str, now: Instant) -> Exchange {
        self.exchange_with(|code| code.matches(candidate), now)
    }

    /// One-time and atomic (the caller holds the lock around this call);
    /// `proven` decides whether the request knows the code.
    pub(crate) fn exchange_with(
        &mut self,
        proven: impl Fn(&LaunchCode) -> bool,
        now: Instant,
    ) -> Exchange {
        match self {
            Self::Waiting(code) if code.expired(now) => {
                *self = Self::Expired;
                Exchange::Gone
            }
            Self::Waiting(code) if proven(code) => {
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

/// This process's ECDSA P-256 key. Every page served carries the public
/// key; the page checks a signature over its own random nonce before it
/// sends a code (so a program that took the port after this process
/// exited never receives one), and over the exchange's result before it
/// accepts a session.
pub(crate) struct ServerKey {
    signing: p256::ecdsa::SigningKey,
    public_text: String,
}

/// The message the challenge signs: the page's nonce and this process's
/// one-time challenge.
pub(crate) fn hello_message(nonce: &str, challenge: &str) -> String {
    format!("aitp-ui-hello\n{nonce}\n{challenge}")
}

/// The message the page's code proof covers (HMAC keyed by the code).
pub(crate) fn code_message(challenge: &str, nonce: &str) -> String {
    format!("aitp-ui-code\n{challenge}\n{nonce}")
}

/// The message the exchange signs.
pub(crate) fn exchange_message(nonce: &str, challenge: &str, session: &str, seal: &str) -> String {
    format!("aitp-ui-exchange\n{nonce}\n{challenge}\n{session}\n{seal}")
}

/// One-time challenges issued by the hello (bounded, short-lived).
pub(crate) struct Challenges {
    issued: std::collections::VecDeque<(String, Instant)>,
}

/// How long an issued challenge can be used.
pub(crate) const CHALLENGE_TTL: Duration = Duration::from_secs(120);
const MAX_CHALLENGES: usize = 32;

impl Challenges {
    pub(crate) fn new() -> Self {
        Self {
            issued: std::collections::VecDeque::new(),
        }
    }

    /// A fresh challenge (32 random bytes, base64url).
    pub(crate) fn issue(&mut self, now: Instant) -> String {
        use base64::Engine;
        let challenge =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        self.issued
            .retain(|(_, at)| now.duration_since(*at) < CHALLENGE_TTL);
        if self.issued.len() >= MAX_CHALLENGES {
            self.issued.pop_front();
        }
        self.issued.push_back((challenge.clone(), now));
        challenge
    }

    /// Consumes `challenge` once; `false` when unknown or expired.
    pub(crate) fn take(&mut self, challenge: &str, now: Instant) -> bool {
        let found = self.issued.iter().position(|(issued, at)| {
            now.duration_since(*at) < CHALLENGE_TTL
                && bool::from(issued.as_bytes().ct_eq(challenge.as_bytes()))
        });
        match found {
            Some(index) => {
                self.issued.remove(index);
                true
            }
            None => false,
        }
    }
}

/// A page nonce: 32 bytes, base64url without padding (43 characters).
pub(crate) fn valid_nonce(nonce: &str) -> bool {
    use base64::Engine;
    nonce.len() == 43
        && base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(nonce)
            .is_ok_and(|bytes| bytes.len() == 32)
}

impl ServerKey {
    pub(crate) fn new() -> Self {
        use base64::Engine;
        let signing = loop {
            let seed = Zeroizing::new(rand::random::<[u8; 32]>());
            // A seed outside the scalar range is drawn again.
            if let Ok(key) = p256::ecdsa::SigningKey::from_slice(seed.as_slice()) {
                break key;
            }
        };
        let point = signing.verifying_key().to_encoded_point(false);
        let public_text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point.as_bytes());
        Self {
            signing,
            public_text,
        }
    }

    /// The uncompressed SEC1 public key (WebCrypto "raw"), base64url.
    pub(crate) fn public_text(&self) -> &str {
        &self.public_text
    }

    /// An ECDSA P-256 / SHA-256 signature in IEEE P1363 form (r || s, 64
    /// bytes, as WebCrypto verifies), base64url.
    pub(crate) fn sign(&self, message: &str) -> String {
        use base64::Engine;
        use p256::ecdsa::signature::Signer;
        let signature: p256::ecdsa::Signature = self.signing.sign(message.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
    }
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

    /// Takes a token when one is left (`false`: throttled).
    pub(crate) fn take(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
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

    /// Signatures verify against the published key in P1363 form; another
    /// key's signature does not.
    #[test]
    fn signatures_verify_with_the_published_key_only() {
        use base64::Engine;
        use p256::ecdsa::signature::Verifier;
        let decode = |text: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(text)
                .unwrap()
        };
        let key = ServerKey::new();
        let public = decode(key.public_text());
        assert_eq!(public.len(), 65);
        assert_eq!(public[0], 4, "uncompressed");
        let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&public).unwrap();
        let message = hello_message("n", "c");
        let signature = decode(&key.sign(&message));
        assert_eq!(signature.len(), 64, "r || s");
        let signature = p256::ecdsa::Signature::from_slice(&signature).unwrap();
        assert!(verifying.verify(message.as_bytes(), &signature).is_ok());
        assert!(
            verifying
                .verify(hello_message("m", "c").as_bytes(), &signature)
                .is_err()
        );
        let other = decode(&ServerKey::new().sign(&message));
        let other = p256::ecdsa::Signature::from_slice(&other).unwrap();
        assert!(verifying.verify(message.as_bytes(), &other).is_err());
        assert_ne!(hello_message("x", ""), exchange_message("x", "", "", ""));
        assert_ne!(code_message("x", "y"), hello_message("y", "x"));
        assert!(valid_nonce(&"A".repeat(43)));
        assert!(!valid_nonce(&"A".repeat(42)));
        assert!(!valid_nonce(&"+".repeat(43)));
    }

    /// The page's code proof (WebCrypto HMAC keyed by the normalized code)
    /// opens only for this code and this challenge; a challenge works once.
    #[test]
    fn the_code_is_proven_without_being_sent_and_challenges_are_one_time() {
        let code = LaunchCode::new();
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, code.plain.as_bytes());
        let message = code_message("c", "n");
        let proof = ring::hmac::sign(&key, message.as_bytes());
        assert!(code.proven_by(&message, proof.as_ref()));
        assert!(!code.proven_by(&code_message("d", "n"), proof.as_ref()));
        assert!(!LaunchCode::new().proven_by(&message, proof.as_ref()));
        let now = Instant::now();
        let mut challenges = Challenges::new();
        let challenge = challenges.issue(now);
        assert!(challenges.take(&challenge, now));
        assert!(!challenges.take(&challenge, now), "used once");
        let late = challenges.issue(now);
        assert!(!challenges.take(&late, now + CHALLENGE_TTL));
        for _ in 0..40 {
            challenges.issue(now);
        }
        assert!(challenges.issued.len() <= MAX_CHALLENGES);
    }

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
