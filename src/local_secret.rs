//! The shape of a local secret.
//!
//! A local secret is `<binary name>-local-<43 base64url>`: the
//! [`binary_name`](crate::brand::Brand::binary_name) of the brand that
//! issued it, then 32 random bytes as URL-safe base64 without padding.
//! Every distribution of this kernel issues its secret the same way, so a
//! value of exactly this shape belongs to *some* installed local proxy
//! program, and its name part says which one. The kernel needs no list of
//! other brands: a valid name (the characters `brand::validate` allows for
//! `binary_name`) that is not the running brand's is another program's.
//!
//! Only the exact shape counts, never the `<name>-local-` prefix alone:
//! older clients wrote Codex placeholders `<name>-local-proxy-placeholder-…`
//! and Claude Desktop sessions use `<name>-local-<64 hex>`, which share the
//! prefix but are not local secrets.

use crate::brand::BRAND;
use base64::Engine as _;

const INFIX: &str = "-local-";
/// Characters of the random part (32 bytes, base64url, no padding).
const RANDOM_CHARS: usize = 43;
/// The Codex placeholder family older clients wrote, for every brand.
const LEGACY_PLACEHOLDER_INFIX: &str = "-local-proxy-placeholder-";

/// A new local secret of the running brand.
pub(crate) fn issue() -> String {
    let bytes: [u8; 32] = rand::random();
    format!(
        "{}{INFIX}{}",
        BRAND.binary_name,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// The brand name of a value with the exact local-secret shape (no
/// surrounding whitespace), else `None`.
pub(crate) fn issuer(value: &str) -> Option<&str> {
    let split = value.len().checked_sub(RANDOM_CHARS)?;
    if !value.is_char_boundary(split) {
        return None;
    }
    let (head, random) = value.split_at(split);
    let name = head.strip_suffix(INFIX)?;
    (!name.is_empty()
        && name.bytes().all(crate::brand::is_binary_name_byte)
        && random
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && !value.contains(LEGACY_PLACEHOLDER_INFIX))
    .then_some(name)
}

/// The value has the running brand's exact local-secret shape (any secret
/// of this program: the current one, an earlier one, or another
/// environment's).
pub(crate) fn is_own(value: &str) -> bool {
    issuer(value) == Some(BRAND.binary_name)
}

/// The name of the other program whose local secret this value is.
pub(crate) fn foreign_issuer(value: &str) -> Option<&str> {
    issuer(value).filter(|name| *name != BRAND.binary_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(fill: char) -> String {
        fill.to_string().repeat(RANDOM_CHARS)
    }

    #[test]
    fn only_the_exact_shape_is_a_local_secret() {
        let own = issue();
        assert_eq!(issuer(&own), Some(BRAND.binary_name));
        assert!(is_own(&own));
        assert_eq!(foreign_issuer(&own), None);
        // Any other valid brand name is another program's secret.
        for name in ["aitp", "other", "a", "two-part", "x9"] {
            let value = format!("{name}-local-{}", random('A'));
            assert_eq!(issuer(&value), Some(name), "{value}");
            assert!(!is_own(&value));
            assert_eq!(foreign_issuer(&value), Some(name));
        }
        let mixed = format!("other-local-{}", "aZ09-_".repeat(7) + "q");
        assert_eq!(foreign_issuer(&mixed), Some("other"));
        // The prefix alone, other lengths, characters or names: not a secret.
        let near_misses = [
            format!("{}-local-abc", BRAND.binary_name),
            "other-local-abc".to_string(),
            format!("other-local-{}", "A".repeat(RANDOM_CHARS - 1)),
            format!("other-local-{}", "A".repeat(RANDOM_CHARS + 1)),
            format!("other-local-{}=", "A".repeat(RANDOM_CHARS - 1)),
            format!("other-local-{}+", "A".repeat(RANDOM_CHARS - 1)),
            format!("-local-{}", random('A')),
            format!("Other-local-{}", random('A')),
            format!("oth.er-local-{}", random('A')),
            format!("other_local-{}", random('A')),
            format!(" other-local-{}", random('A')),
            format!("other-local-{} ", "A".repeat(RANDOM_CHARS - 1)),
            format!("Bearer other-local-{}", random('A')),
            random('A'),
            String::new(),
            "sk-ant-api03-MOCK_ONLY".to_string(),
            format!("other-local-{}é", "A".repeat(RANDOM_CHARS - 2)),
        ];
        for value in near_misses {
            assert_eq!(issuer(&value), None, "{value:?}");
        }
    }

    #[test]
    fn placeholders_sharing_the_prefix_are_not_secrets() {
        // Older Codex placeholders of this and other brands, including one
        // whose tail happens to have the secret's length and characters.
        let legacy = BRAND.placeholders.legacy_codex_token_prefix;
        assert_eq!(
            legacy,
            format!("{}{LEGACY_PLACEHOLDER_INFIX}", BRAND.binary_name),
            "the legacy placeholder family follows the brand name"
        );
        let tail = RANDOM_CHARS - "proxy-placeholder-".len();
        for value in [
            format!("{legacy}old"),
            format!("{legacy}{}", "A".repeat(tail)),
            format!("other-local-proxy-placeholder-{}", "A".repeat(tail)),
            format!("other-local-proxy-placeholder-{}", random('A')),
        ] {
            assert_eq!(issuer(&value), None, "{value}");
        }
        // Claude Desktop session values: `<name>-local-<64 hex>`.
        let session = format!(
            "{}{}{}",
            BRAND.placeholders.claude_desktop_session_prefix,
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        assert_eq!(issuer(&session), None);
        // Desktop and Codex placeholder tokens.
        assert_eq!(issuer(BRAND.placeholders.codex_token), None);
        let desktop = format!(
            "{}{}",
            BRAND.placeholders.claude_desktop_token_prefix,
            random('A')
        );
        assert_eq!(issuer(&desktop), None);
    }
}
