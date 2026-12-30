//! Credentials sent by the page are encrypted in the browser (WebCrypto
//! AES-256-GCM): key = HKDF-SHA256(the session's seal key, salt = empty,
//! info = "aitp-ui-cred-v1"), a random 96-bit nonce, and the additional
//! data `<method>\n<path>\n<baseline>`. The seal key is delivered once
//! (in the exchange response) and is never sent again, so a listener that
//! squats the port after this process exits sees the session header and
//! ciphertext, but nothing that opens it.

use crate::provider_store::Secret;
use base64::Engine;
use ring::{aead, hkdf};
use serde::Deserialize;
use zeroize::Zeroizing;

pub(crate) const INFO: &[u8] = b"aitp-ui-cred-v1";

/// `{"nonce": base64url, "ct": base64url}` (ciphertext with its tag).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sealed {
    nonce: String,
    ct: String,
}

/// The additional data a credential is bound to.
pub(crate) fn aad(method: &str, path: &str, baseline: &str) -> String {
    format!("{method}\n{path}\n{baseline}")
}

/// The additional data a field-scoped credential is bound to (`api_key` vs
/// `proxy` on Codex/Antigravity routes), preventing cross-field ciphertext
/// substitution within the same request.
pub(crate) fn aad_field(method: &str, path: &str, baseline: &str, field: &str) -> String {
    format!("{method}\n{path}\n{baseline}\n{field}")
}

fn key(session: &[u8; 32]) -> aead::LessSafeKey {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(session);
    let okm = prk
        .expand(&[INFO], &aead::AES_256_GCM)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    aead::LessSafeKey::new(aead::UnboundKey::from(okm))
}

fn decode(value: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value.trim_end_matches('='))
        .ok()
}

/// The plaintext credential; `None` for anything that does not open (a
/// wrong session, path or baseline, a changed byte, a bad encoding).
pub(crate) fn open(session: &[u8; 32], aad: &str, sealed: &Sealed) -> Option<Secret> {
    let nonce = decode(&sealed.nonce)?;
    let nonce = aead::Nonce::try_assume_unique_for_key(&nonce).ok()?;
    let mut buffer = Zeroizing::new(decode(&sealed.ct)?);
    if buffer.len() > 16 * 1024 {
        return None;
    }
    let plain = key(session)
        .open_in_place(nonce, aead::Aad::from(aad.as_bytes()), &mut buffer)
        .ok()?;
    let text = std::str::from_utf8(plain).ok()?;
    Some(Secret::new(text))
}

/// Tests: what the page does.
#[cfg(test)]
pub(crate) fn seal(session: &[u8; 32], aad: &str, plain: &str) -> serde_json::Value {
    let nonce: [u8; 12] = rand::random();
    let mut buffer = plain.as_bytes().to_vec();
    key(session)
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad.as_bytes()),
            &mut buffer,
        )
        .unwrap();
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    serde_json::json!({"nonce": encode(&nonce), "ct": encode(&buffer)})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(value: serde_json::Value) -> Sealed {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn opens_only_with_the_same_session_path_and_baseline() {
        let session = [7_u8; 32];
        let bound = aad("POST", "/api/providers", "absent");
        let value = seal(&session, &bound, "sk-test-0123456789");
        let secret = open(&session, &bound, &sealed(value.clone())).unwrap();
        assert_eq!(secret.expose(), "sk-test-0123456789");
        assert!(open(&[8_u8; 32], &bound, &sealed(value.clone())).is_none());
        let other = aad("POST", "/api/providers/p_000000000001/edit", "absent");
        assert!(open(&session, &other, &sealed(value.clone())).is_none());
        let mut changed = value.clone();
        let ct = changed["ct"].as_str().unwrap().to_string();
        let flipped = if ct.ends_with('A') { "B" } else { "A" };
        changed["ct"] = format!("{}{flipped}", &ct[..ct.len() - 1]).into();
        assert!(open(&session, &bound, &sealed(changed)).is_none());
    }

    /// A vector produced by WebCrypto (Node 24 `crypto.subtle`, the same
    /// calls as the page): HKDF-SHA256 with an empty salt and the info
    /// string, AES-GCM with the additional data.
    #[test]
    fn opens_a_webcrypto_vector() {
        let session: [u8; 32] = core::array::from_fn(|index| index as u8);
        let bound = aad("POST", "/api/providers", "absent");
        let value = serde_json::json!({
            "nonce": WEBCRYPTO_NONCE,
            "ct": WEBCRYPTO_CT,
        });
        let secret = open(&session, &bound, &sealed(value)).unwrap();
        assert_eq!(secret.expose(), "sk-webcrypto-vector-0001");
    }

    const WEBCRYPTO_NONCE: &str = "AAECAwQFBgcICQoL";
    const WEBCRYPTO_CT: &str = "UIcVIE4v6puIEotrQM_BGdfrgBZwCu9HKMb1FfsjgsHKzeizXdC5CA";
}
