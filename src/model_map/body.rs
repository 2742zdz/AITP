//! Reading a request body's top-level `model`, and replacing only that
//! string token (spec §4.1, §4.2).
//!
//! The body is checked as a whole before anything is located: size, UTF-8,
//! nesting depth (counted here, since serde_json skips ignored values without
//! its own depth limit), then one strict pass of serde_json over the same
//! buffer. Keys are compared after decoding, so `"\u006dodel"` is `model`; a
//! second top-level `model` fails. Only once the whole body is known valid is
//! the top-level `model` value located in that same buffer, by walking the
//! top-level members ([`locate_model`]). A rewrite is prefix + new token +
//! suffix: every other byte is the client's.
//!
//! serde_json's `raw_value` feature would give the position directly, but
//! enabling it changes how every `serde_json::Value` in the program decodes
//! (an object whose first key is serde_json's private raw-value token is
//! reinterpreted), and the program reads and rewrites user settings files
//! through `Value`. So the token is located here instead.

use super::MAX_MODEL_BYTES;
use super::reject::{InvalidModel, Rejection};
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use std::cell::Cell;
use std::fmt;
use std::ops::Range;

/// The largest body a mapping profile reads.
pub(crate) const MAX_PARSE_BYTES: usize = 64 * 1024 * 1024;
/// The deepest nesting a mapping profile reads; the top-level object is
/// level 1.
pub(crate) const MAX_DEPTH: usize = 128;
/// The longest JSON string token whose decoded value can still be a usable
/// name: every decoded byte written as a six-byte `\uXXXX`, plus quotes.
const MAX_MODEL_TOKEN_BYTES: usize = 6 * MAX_MODEL_BYTES + 2;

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

/// The top-level `model` member of a checked body, tied to that body.
/// `Debug` shows lengths only: the body and the requested name are the
/// client's data.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ModelToken<'a> {
    /// The body [`read_model`] checked.
    body: &'a [u8],
    /// The byte range of the value token in the body (quotes included for a
    /// string; no surrounding whitespace).
    pub(crate) range: Range<usize>,
    /// The decoded string, or why the value is not a usable string.
    pub(crate) value: Result<String, InvalidModel>,
}

impl fmt::Debug for ModelToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelToken")
            .field("body_len", &self.body.len())
            .field("range", &self.range)
            .field("value_len", &self.value.as_ref().map(String::len))
            .finish()
    }
}

impl ModelToken<'_> {
    /// The checked body with only this token replaced by `new_model` as a
    /// JSON string.
    pub(crate) fn replaced(&self, new_model: &str) -> Vec<u8> {
        replace_range(self.body, self.range.clone(), new_model)
    }
}

/// Checks a whole body and finds its top-level `model`. `Ok(None)`: a valid
/// object without one.
pub(crate) fn read_model(body: &[u8]) -> Result<Option<ModelToken<'_>>, Rejection> {
    if body.len() > MAX_PARSE_BYTES {
        return Err(Rejection::BodyTooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| Rejection::InvalidUtf8)?;
    if nesting_exceeds(body, MAX_DEPTH) {
        return Err(Rejection::TooDeep);
    }
    if !text.trim_start_matches(JSON_WHITESPACE).starts_with('{') {
        // Valid JSON that is not an object, or not JSON at all.
        return Err(if serde_json::from_str::<IgnoredAny>(text).is_ok() {
            Rejection::NotObject
        } else {
            Rejection::NotJson
        });
    }
    let duplicate = Cell::new(false);
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let has_model = TopLevel {
        duplicate: &duplicate,
    }
    .deserialize(&mut deserializer)
    .and_then(|has_model| deserializer.end().map(|()| has_model));
    let has_model = match has_model {
        Ok(has_model) => has_model,
        Err(_) if duplicate.get() => return Err(Rejection::DuplicateModel),
        Err(_) => return Err(Rejection::NotJson),
    };
    if !has_model {
        return Ok(None);
    }
    // The whole body is valid JSON with exactly one top-level `model`.
    let Some(range) = locate_model(body) else {
        debug_assert!(false, "a validated body's top-level model was not found");
        return Err(Rejection::NotJson);
    };
    let token = &text[range.clone()];
    let value = if !token.starts_with('"') {
        Err(InvalidModel::NotString)
    } else if token.len() > MAX_MODEL_TOKEN_BYTES {
        // Too long whatever its escapes decode to; not worth decoding.
        Err(InvalidModel::TooLong)
    } else {
        serde_json::from_str::<String>(token).map_err(|_| InvalidModel::BadEscape)
    };
    Ok(Some(ModelToken { body, range, value }))
}

const JSON_WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];

fn skip_whitespace(body: &[u8], mut at: usize) -> usize {
    while at < body.len() && matches!(body[at], b' ' | b'\t' | b'\n' | b'\r') {
        at += 1;
    }
    at
}

/// The index just past the string token starting at `at` (a `"`).
fn skip_string(body: &[u8], mut at: usize) -> usize {
    at += 1;
    while at < body.len() {
        match body[at] {
            b'\\' => at += 2,
            b'"' => return at + 1,
            _ => at += 1,
        }
    }
    body.len()
}

/// The index just past the value token starting at `at`.
fn skip_value(body: &[u8], at: usize) -> usize {
    match body.get(at) {
        Some(b'"') => skip_string(body, at),
        Some(b'{' | b'[') => {
            let mut depth = 0usize;
            let mut i = at;
            while i < body.len() {
                match body[i] {
                    b'"' => {
                        i = skip_string(body, i);
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return i + 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            i
        }
        // A number or a literal: up to the next delimiter.
        _ => {
            let mut i = at;
            while i < body.len()
                && !matches!(body[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
            {
                i += 1;
            }
            i
        }
    }
}

/// The byte range of the top-level `model` value in a body serde_json has
/// already accepted as an object with exactly one such member. Keys are
/// compared after decoding.
fn locate_model(body: &[u8]) -> Option<Range<usize>> {
    let mut at = skip_whitespace(body, 0);
    if body.get(at) != Some(&b'{') {
        return None;
    }
    at += 1;
    loop {
        at = skip_whitespace(body, at);
        match body.get(at)? {
            b'}' => return None,
            b',' => {
                at += 1;
                continue;
            }
            b'"' => {}
            _ => return None,
        }
        let key = at..skip_string(body, at);
        at = skip_whitespace(body, key.end);
        if body.get(at) != Some(&b':') {
            return None;
        }
        at = skip_whitespace(body, at + 1);
        let value = at..skip_value(body, at);
        if key_is_model(&body[key]) {
            return Some(value);
        }
        at = value.end;
    }
}

/// The longest key token that can decode to `model`: every character
/// written as a six-byte `\uXXXX`, plus quotes.
const MAX_MODEL_KEY_TOKEN_BYTES: usize = 6 * "model".len() + 2;

fn key_is_model(token: &[u8]) -> bool {
    token == b"\"model\""
        || (token.len() <= MAX_MODEL_KEY_TOKEN_BYTES
            && token.contains(&b'\\')
            && serde_json::from_slice::<String>(token).is_ok_and(|key| key == "model"))
}

/// `body` with only `range` replaced by `new_model` as a JSON string.
fn replace_range(body: &[u8], range: Range<usize>, new_model: &str) -> Vec<u8> {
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

/// The top-level object: whether it has a `model` member; every value is
/// checked and skipped.
struct TopLevel<'c> {
    duplicate: &'c Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for TopLevel<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for TopLevel<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut has_model = false;
        while let Some(is_model) = map.next_key_seed(KeyIsModel)? {
            if is_model {
                if has_model {
                    self.duplicate.set(true);
                    return Err(de::Error::custom("duplicate top-level model"));
                }
                has_model = true;
            }
            map.next_value::<IgnoredAny>()?;
        }
        Ok(has_model)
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
