//! Randomized tests of the rewrite. Bodies are generated as text, so the
//! generator knows where it put the top-level `model` token and builds the
//! expected output from its own prefix and suffix, independently of the
//! locator under test. A fixed seed keeps every run reproducible.

use super::plan::{Operation, plan};
use super::reject::Rejection;
use super::{MappingProfile, TierTarget};
use bytes::Bytes;
use serde::de::IgnoredAny;
use serde_json::Value;

/// splitmix64: small, deterministic, good enough to spread cases.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

fn ws(rng: &mut Rng) -> &'static str {
    rng.pick(&["", "", " ", "\n", "\t", "\r\n", "  \t "])
}

/// A JSON string literal for `text`, with randomly chosen escapes.
fn string_token(rng: &mut Rng, text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        let plain_ok = ch != '"' && ch != '\\' && !ch.is_control();
        if plain_ok && !rng.one_in(4) {
            out.push(ch);
            continue;
        }
        match ch {
            '"' if rng.one_in(2) => out.push_str("\\\""),
            '\\' if rng.one_in(2) => out.push_str("\\\\"),
            '/' if rng.one_in(2) => out.push_str("\\/"),
            '\n' if rng.one_in(2) => out.push_str("\\n"),
            _ => {
                let mut units = [0u16; 2];
                for unit in ch.encode_utf16(&mut units) {
                    if rng.one_in(2) {
                        out.push_str(&format!("\\u{unit:04x}"));
                    } else {
                        out.push_str(&format!("\\u{unit:04X}"));
                    }
                }
            }
        }
    }
    out.push('"');
    out
}

const TEXTS: [&str; 10] = [
    "",
    "hi",
    "model",
    "claude-opus-5-5",
    "模型 \"model\": x",
    "tab\there\nline",
    "emoji 😀 é",
    "back\\slash/sl",
    "{\"model\":\"claude-opus-5-5\"}",
    "[1m]",
];

const NUMBERS: [&str; 8] = [
    "0",
    "-0",
    "1e2",
    "-1.5E+3",
    "0.000",
    "123456789012345678901234567890",
    "2.5e-308",
    "7",
];

/// A random JSON value; objects may contain nested `model` keys.
fn value(rng: &mut Rng, depth: usize) -> String {
    let choice = if depth >= 5 {
        rng.below(4)
    } else {
        rng.below(7)
    };
    match choice {
        0 => rng.pick(&NUMBERS).to_string(),
        1 => rng.pick(&["true", "false", "null"]).to_string(),
        2 | 3 => {
            let text = *rng.pick(&TEXTS);
            string_token(rng, text)
        }
        4 => {
            let n = rng.below(4);
            let items: Vec<String> = (0..n)
                .map(|_| format!("{}{}{}", ws(rng), value(rng, depth + 1), ws(rng)))
                .collect();
            format!("[{}{}]", items.join(","), ws(rng))
        }
        _ => {
            let n = rng.below(4);
            let members: Vec<String> = (0..n)
                .map(|i| {
                    let key = if rng.one_in(2) {
                        "model".to_string()
                    } else {
                        format!("k{i}")
                    };
                    format!(
                        "{}{}{}:{}{}{}",
                        ws(rng),
                        string_token(rng, &key),
                        ws(rng),
                        ws(rng),
                        value(rng, depth + 1),
                        ws(rng)
                    )
                })
                .collect();
            format!("{{{}{}}}", members.join(","), ws(rng))
        }
    }
}

/// Top-level keys that look like `model` but are not.
const DECOYS: [&str; 7] = [
    "Model",
    "model ",
    "models",
    "mode",
    "MODEL",
    "模型",
    "model\u{0}",
];

struct Generated {
    prefix: String,
    suffix: String,
    /// The requested name's token as written.
    token: String,
}

impl Generated {
    fn body(&self) -> String {
        format!("{}{}{}", self.prefix, self.token, self.suffix)
    }
}

/// A top-level object with one `model` member somewhere among others.
fn generate(rng: &mut Rng, requested: &str) -> Generated {
    let others = rng.below(6);
    let model_at = rng.below(others + 1);
    let mut prefix = format!("{}{{", ws(rng));
    let mut suffix = String::new();
    let mut seen_model = false;
    for i in 0..=others {
        let separator = if i > 0 { "," } else { "" };
        let lead = ws(rng);
        if i == model_at {
            prefix.push_str(separator);
            prefix.push_str(lead);
            prefix.push_str(&string_token(rng, "model"));
            prefix.push_str(ws(rng));
            prefix.push(':');
            prefix.push_str(ws(rng));
            suffix.push_str(ws(rng));
            seen_model = true;
            continue;
        }
        let key = if rng.one_in(3) {
            rng.pick(&DECOYS).to_string()
        } else {
            format!("key{i}")
        };
        let member = format!(
            "{}{}:{}{}{}",
            string_token(rng, &key),
            ws(rng),
            ws(rng),
            value(rng, 1),
            ws(rng)
        );
        let target = if seen_model { &mut suffix } else { &mut prefix };
        target.push_str(separator);
        target.push_str(lead);
        target.push_str(&member);
    }
    suffix.push('}');
    suffix.push_str(ws(rng));
    Generated {
        prefix,
        suffix,
        token: string_token(rng, requested),
    }
}

/// opus→glm-5, haiku→glm-4.5-air, fable→glm-5-plus, the rest as it is.
fn profile() -> MappingProfile {
    MappingProfile {
        passthrough: true,
        default: TierTarget::new("p_a", None),
        opus: Some(TierTarget::new("p_a", Some("glm-5"))),
        sonnet: None,
        haiku: Some(TierTarget::new("p_a", Some("glm-4.5-air"))),
        fable: Some(TierTarget::new("p_b", Some("glm-5-plus"))),
    }
}

/// Requested name → the name expected on the wire (`None`: unchanged).
const CASES: [(&str, Option<&str>); 10] = [
    ("claude-opus-5-5", Some("glm-5")),
    ("Claude-Opus-5-5", Some("glm-5")),
    ("claude-sonnet-5-5", None),
    ("claude-haiku-4-5-20251001", Some("glm-4.5-air")),
    ("claude-fable-5-2", Some("glm-5-plus")),
    ("claude-opus-5-5[1m]", Some("glm-5[1m]")),
    ("glm-5", None),
    ("foo", None),
    ("模型-x \"q\"", None),
    ("claude-3-5-sonnet-20241022", None),
];

fn run(body: &[u8]) -> Result<super::plan::ModelPlan, Rejection> {
    let operation = if body.len().is_multiple_of(2) {
        Operation::Messages
    } else {
        Operation::CountTokens
    };
    plan(
        &profile(),
        operation,
        [b"identity".as_slice()],
        &Bytes::copy_from_slice(body),
    )
}

/// Counts the top-level keys that decode to `model`, independently of the
/// code under test: serde decodes every key to a `String` and every value is
/// skipped. It stops at the second one, since a duplicate is refused before
/// the rest of the body is read (the rest may well be malformed).
fn top_level_model_keys(body: &[u8]) -> usize {
    use serde::de::{Deserializer, MapAccess, Visitor};
    use std::cell::Cell;

    struct Count<'c>(&'c Cell<usize>);
    impl<'de> Visitor<'de> for Count<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(key) = map.next_key::<String>()? {
                if key == "model" {
                    self.0.set(self.0.get() + 1);
                    if self.0.get() == 2 {
                        return Ok(());
                    }
                }
                map.next_value::<IgnoredAny>()?;
            }
            Ok(())
        }
    }
    let count = Cell::new(0);
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let _ = (&mut deserializer).deserialize_map(Count(&count));
    count.get()
}

#[test]
fn random_bodies_change_only_the_top_level_token() {
    let mut rng = Rng(0x5eed_0001);
    for round in 0..4000 {
        let (requested, expected) = *rng.pick(&CASES);
        let generated = generate(&mut rng, requested);
        let body = generated.body();
        let out = run(body.as_bytes()).unwrap_or_else(|e| panic!("round {round}: {e:?}\n{body}"));
        match expected {
            Some(name) => {
                let wanted = format!("{}\"{name}\"{}", generated.prefix, generated.suffix);
                assert_eq!(
                    std::str::from_utf8(out.body()).unwrap(),
                    wanted,
                    "round {round}"
                );
                // The same document apart from the model.
                let mut before: Value = serde_json::from_str(&body).unwrap();
                before["model"] = Value::String(name.to_string());
                let after: Value = serde_json::from_slice(out.body()).unwrap();
                assert_eq!(before, after, "round {round}");
            }
            None => assert_eq!(out.body().as_ref(), body.as_bytes(), "round {round}"),
        }
        let provider = if requested == "claude-fable-5-2" {
            "p_b"
        } else {
            "p_a"
        };
        assert_eq!(out.provider(), provider, "round {round}");
    }
}

#[test]
fn random_duplicates_and_missing_models_fail() {
    let mut rng = Rng(0x5eed_0002);
    for round in 0..2000 {
        let generated = generate(&mut rng, "claude-opus-5-5");
        // A second top-level model, spelled at random, right after the first.
        let extra = format!(
            ",{}{}:{}",
            ws(&mut rng),
            string_token(&mut rng, "model"),
            value(&mut rng, 1)
        );
        let duplicated = format!(
            "{}{}{}{}",
            generated.prefix, generated.token, extra, generated.suffix
        );
        assert_eq!(top_level_model_keys(duplicated.as_bytes()), 2);
        assert_eq!(
            run(duplicated.as_bytes()).unwrap_err(),
            Rejection::DuplicateModel,
            "round {round}: {duplicated}"
        );
        // No top-level model (nested ones may remain).
        let open = generated.prefix.rfind(['{', ',']).unwrap();
        let without = if generated.prefix[open..].starts_with('{') {
            // The model was first: drop it and a following comma.
            let rest = generated.suffix.trim_start_matches([' ', '\t', '\n', '\r']);
            let rest = rest.strip_prefix(',').unwrap_or(rest);
            format!("{}{}", &generated.prefix[..=open], rest)
        } else {
            format!("{}{}", &generated.prefix[..open], generated.suffix)
        };
        let result = run(without.as_bytes());
        assert_eq!(
            result.unwrap_err(),
            Rejection::MissingModel,
            "round {round}: {without}"
        );
    }
}

#[test]
fn random_mutations_never_panic_and_agree_with_serde() {
    let mut rng = Rng(0x5eed_0003);
    let alphabet: &[u8] = b"{}[]\",:\\u0 model\x00\xff\xc3";
    for round in 0..20_000 {
        let (requested, _) = *rng.pick(&CASES);
        let mut body = generate(&mut rng, requested).body().into_bytes();
        for _ in 0..=rng.below(3) {
            if body.is_empty() {
                break;
            }
            let at = rng.below(body.len());
            match rng.below(4) {
                0 => body[at] = *rng.pick(alphabet),
                1 => {
                    body.remove(at);
                }
                2 => body.insert(at, *rng.pick(alphabet)),
                _ => body.truncate(at),
            }
        }
        let result = run(&body);
        let parsed = serde_json::from_slice::<Value>(&body);
        let lexically_valid = serde_json::from_slice::<IgnoredAny>(&body).is_ok();
        // A body serde reads as an object with one usable model string (it
        // keeps the last of duplicate keys, so a duplicate may still fail).
        let usable = parsed.as_ref().ok().and_then(|value| {
            let name = value.as_object()?.get("model")?.as_str()?;
            (!name.is_empty() && name.len() <= 200 && !name.chars().any(char::is_control))
                .then(|| name.to_string())
        });
        match &result {
            Ok(out) => {
                assert!(lexically_valid, "round {round}: accepted invalid JSON");
                let Ok(mut before) = parsed else {
                    // Lexically valid, yet a full decode fails: a lone
                    // surrogate or a number outside f64 in a skipped value.
                    // Forwarded as they are.
                    assert!(
                        serde_json::from_slice::<IgnoredAny>(out.body()).is_ok(),
                        "round {round}"
                    );
                    if out.renamed().is_none() {
                        assert_eq!(out.body().as_ref(), body.as_slice(), "round {round}");
                    }
                    continue;
                };
                assert!(before.is_object(), "round {round}");
                match out.renamed() {
                    Some((from, to)) => {
                        assert_eq!(before["model"], Value::String(from.to_string()));
                        if let Some((_, expected)) = CASES.iter().find(|(name, _)| *name == from) {
                            assert_eq!(Some(to), *expected, "round {round}");
                        }
                        before["model"] = Value::String(to.to_string());
                        let after: Value = serde_json::from_slice(out.body()).unwrap();
                        assert_eq!(before, after, "round {round}");
                    }
                    None => {
                        assert_eq!(out.body().as_ref(), body.as_slice(), "round {round}");
                        if let Some((_, expected)) = CASES
                            .iter()
                            .find(|(name, _)| Some(*name) == before["model"].as_str())
                        {
                            assert_eq!(*expected, None, "round {round}");
                        }
                    }
                }
            }
            Err(Rejection::DuplicateModel) => {
                assert!(
                    top_level_model_keys(&body) >= 2,
                    "round {round}: {}",
                    String::from_utf8_lossy(&body)
                );
            }
            Err(other) => {
                // A body serde reads, with one usable model, is never
                // refused for any other reason under this profile.
                assert!(
                    usable.is_none(),
                    "round {round}: {other:?} for {}",
                    String::from_utf8_lossy(&body)
                );
                if *other == Rejection::NotJson {
                    assert!(parsed.is_err(), "round {round}: serde accepts it");
                }
            }
        }
    }
}
