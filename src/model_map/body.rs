//! Reading a request body's top-level `model`, and replacing only that
//! string token (spec §4.1, §4.2).
//!
//! The body is checked as a whole before anything is located: size, UTF-8,
//! nesting depth (counted here, since serde_json skips ignored values without
//! its own depth limit), then one strict pass of serde_json over the same
//! buffer. Keys are compared after decoding, so `"model"` is `model`; a
//! second top-level `model` fails. The `model` value is borrowed as a
//! `RawValue`, whose position in the buffer gives the token's byte range.
//! A rewrite is prefix + new token + suffix: every other byte is the
//! client's.

use super::reject::{InvalidModel, Rejection};
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::cell::Cell;
use std::fmt;
use std::ops::Range;

/// The largest body a mapping profile reads.
pub(crate) const MAX_PARSE_BYTES: usize = 64 * 1024 * 1024;
/// The deepest nesting a mapping profile reads; the top-level object is
/// level 1.
pub(crate) const MAX_DEPTH: usize = 128;

/// Whether every `Content-Encoding` value (all header lines, each a comma
/// list) is `identity`. No header at all is identity; empty list elements
/// are ignored, as HTTP allows.
pub(crate) fn is_identity_encoding<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> bool {
    values.into_iter().all(|value| {
        let Ok(value) = std::str::from_utf8(value) else {
            return false;
        };
        value
            .split(',')
            .map(|token| token.trim_matches([' ', '\t']))
            .filter(|token| !token.is_empty())
            .all(|token| token.eq_ignore_ascii_case("identity"))
    })
}

/// The top-level `model` member of a checked body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModelToken {
    /// The byte range of the value token in the body (quotes included for a
    /// string; no surrounding whitespace).
    pub(crate) range: Range<usize>,
    /// The decoded string, or why the value is not a usable string.
    pub(crate) value: Result<String, InvalidModel>,
}

/// Checks a whole body and finds its top-level `model`. `Ok(None)`: a valid
/// object without one.
pub(crate) fn read_model(body: &[u8]) -> Result<Option<ModelToken>, Rejection> {
    if body.len() > MAX_PARSE_BYTES {
        return Err(Rejection::BodyTooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| Rejection::InvalidUtf8)?;
    if nesting_exceeds(text.as_bytes(), MAX_DEPTH) {
        return Err(Rejection::TooDeep);
    }
    if !text
        .trim_start_matches([' ', '\t', '\n', '\r'])
        .starts_with('{')
    {
        // Valid JSON that is not an object, or not JSON at all.
        return Err(if serde_json::from_str::<IgnoredAny>(text).is_ok() {
            Rejection::NotObject
        } else {
            Rejection::NotJson
        });
    }
    let duplicate = Cell::new(false);
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let raw = TopLevel {
        duplicate: &duplicate,
    }
    .deserialize(&mut deserializer)
    .and_then(|raw| deserializer.end().map(|()| raw));
    let raw = match raw {
        Ok(raw) => raw,
        Err(_) if duplicate.get() => return Err(Rejection::DuplicateModel),
        Err(_) => return Err(Rejection::NotJson),
    };
    let Some(raw) = raw else {
        return Ok(None);
    };
    // The whole body is valid; now locate the borrowed token in it.
    let token = raw.get();
    let start = (token.as_ptr() as usize)
        .checked_sub(text.as_ptr() as usize)
        .filter(|start| {
            start
                .checked_add(token.len())
                .is_some_and(|end| end <= text.len())
        })
        .expect("a borrowed RawValue lies inside the body it was read from");
    let range = start..start + token.len();
    debug_assert_eq!(&text[range.clone()], token);
    let value = if token.starts_with('"') {
        serde_json::from_str::<String>(token).map_err(|_| InvalidModel::BadEscape)
    } else {
        Err(InvalidModel::NotString)
    };
    Ok(Some(ModelToken { range, value }))
}

/// The body with only `range` replaced by `new_model` as a JSON string.
pub(crate) fn replace_model(body: &[u8], range: Range<usize>, new_model: &str) -> Vec<u8> {
    let token = serde_json::to_string(new_model).expect("a string always serializes");
    let mut out = Vec::with_capacity(body.len() - range.len() + token.len());
    out.extend_from_slice(&body[..range.start]);
    out.extend_from_slice(token.as_bytes());
    out.extend_from_slice(&body[range.end..]);
    out
}

/// Whether `[`/`{` nest deeper than `limit` anywhere, strings skipped.
/// Malformed input gives some answer; the parse after this rejects it.
fn nesting_exceeds(body: &[u8], limit: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > limit {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// The top-level object: borrows the one `model` value, skips the rest.
struct TopLevel<'c> {
    duplicate: &'c Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for TopLevel<'_> {
    type Value = Option<&'de RawValue>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for TopLevel<'_> {
    type Value = Option<&'de RawValue>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut model = None;
        while let Some(is_model) = map.next_key_seed(KeyIsModel)? {
            if is_model {
                if model.is_some() {
                    self.duplicate.set(true);
                    return Err(de::Error::custom("duplicate top-level model"));
                }
                model = Some(map.next_value::<&'de RawValue>()?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(model)
    }
}

/// A key, decoded, compared with `model`.
struct KeyIsModel;

impl<'de> DeserializeSeed<'de> for KeyIsModel {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for KeyIsModel {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object key")
    }

    fn visit_str<E: de::Error>(self, key: &str) -> Result<bool, E> {
        Ok(key == "model")
    }
}
