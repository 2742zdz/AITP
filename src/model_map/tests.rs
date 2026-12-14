//! Rule table, decision and rewrite tests (spec §8.2 "rules" and
//! "rewrite"). Expected bodies are built by hand from a known prefix, the
//! expected token and a known suffix, never with the code under test.

use super::body::{MAX_DEPTH, MAX_PARSE_BYTES, is_identity_encoding, read_model};
use super::classify::{Class, classify, family_of, split_marker};
use super::decide::{ProfileError, Rule, TargetError, check_profile, check_target, decide};
use super::plan::{Basis, ModelPlan, Operation, plan, preview};
use super::reject::{InvalidModel, Rejection};
use super::{MappingProfile, Tier, TierTarget};
use bytes::Bytes;

const A: &str = "p_a";
const B: &str = "p_b";

/// Spec §3.3's profile P: opus→glm-5, sonnet no override, haiku→glm-4.5-air,
/// fable→glm-5-plus, default null, passthrough off, one provider.
fn profile_p() -> MappingProfile {
    MappingProfile {
        passthrough: false,
        default: TierTarget::new(A, None),
        opus: Some(TierTarget::new(A, Some("glm-5"))),
        sonnet: None,
        haiku: Some(TierTarget::new(A, Some("glm-4.5-air"))),
        fable: Some(TierTarget::new(A, Some("glm-5-plus"))),
    }
}

fn with_passthrough(mut profile: MappingProfile) -> MappingProfile {
    profile.passthrough = true;
    profile
}

const NO_ENCODING: [&[u8]; 0] = [];

/// A request shaped like Claude Code's, split around the model token.
const PREFIX: &str = "{\"model\":";
const SUFFIX: &str = ",\"max_tokens\":128000,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"hi \\\"model\\\": x\"}]}],\"metadata\":{\"model\":\"claude-opus-5-5\"},\"stream\":true}";

fn body_of(token: &str) -> Bytes {
    Bytes::from(format!("{PREFIX}{token}{SUFFIX}"))
}

fn run(profile: &MappingProfile, body: &Bytes) -> Result<ModelPlan, Rejection> {
    plan(profile, Operation::Messages, NO_ENCODING, body)
}

/// Asserts the plan renamed the token to `expected_token` (written by hand)
/// and kept every other byte.
fn assert_renamed(profile: &MappingProfile, token: &str, expected_token: &str, tier: Tier) {
    let body = body_of(token);
    let plan = run(profile, &body).unwrap_or_else(|e| panic!("{token}: {e:?}"));
    let expected = format!("{PREFIX}{expected_token}{SUFFIX}");
    assert_eq!(
        std::str::from_utf8(plan.body()).unwrap(),
        expected,
        "{token}"
    );
    assert_eq!(
        plan.basis(),
        Basis::Model {
            tier,
            rule: Rule::Mapped
        },
        "{token}"
    );
}

/// Asserts the plan sends the very same buffer.
fn assert_unchanged(profile: &MappingProfile, token: &str, provider: &str) -> ModelPlan {
    let body = body_of(token);
    let plan = run(profile, &body).unwrap_or_else(|e| panic!("{token}: {e:?}"));
    assert_eq!(plan.body(), &body, "{token}");
    assert_eq!(
        plan.body().as_ptr(),
        body.as_ptr(),
        "{token}: not the same buffer"
    );
    assert_eq!(plan.provider(), provider, "{token}");
    assert_eq!(plan.renamed(), None);
    plan
}

fn rejected(profile: &MappingProfile, body: &[u8]) -> Rejection {
    run(profile, &Bytes::copy_from_slice(body)).expect_err("expected a local rejection")
}

// ---- classification ----

#[test]
fn family_names_with_evidence_and_bounds() {
    for (name, tier) in [
        ("claude-sonnet-5-5", Tier::Sonnet),
        ("claude-opus-5-5", Tier::Opus),
        ("claude-haiku-5-5", Tier::Haiku),
        ("claude-fable-5-2", Tier::Fable),
        ("claude-sonnet-4-6", Tier::Sonnet),
        ("claude-sonnet-4-5-20250929", Tier::Sonnet),
        ("claude-haiku-4-5-20251001", Tier::Haiku),
        ("Claude-Opus-5-5", Tier::Opus),
        ("CLAUDE-FABLE-10-12", Tier::Fable),
        ("opus", Tier::Opus),
        ("Sonnet", Tier::Sonnet),
        ("haiku", Tier::Haiku),
        ("fable", Tier::Fable),
    ] {
        assert_eq!(family_of(name), Some(tier), "{name}");
    }
    for name in [
        "claude-3-5-sonnet-20241022",
        "anthropic.claude-opus-5-5-v1:0",
        "claude-opus-5-5@20251001",
        "claude-opus-5",
        "claude-opus-5-5-",
        "claude-opus-123-5",
        "claude-opus-5-5-2025100",
        "claude-opus-5-5-202510011",
        "claude-opus-5-5-20251001-1",
        "claude-opus5-5",
        "claude-opus-x-5",
        "claude-opus-５-5",
        "claude-sonnetx-5-5",
        "claude--5-5",
        "opus-5",
        " opus",
        "opus ",
        "glm-5",
        "",
    ] {
        assert_eq!(family_of(name), None, "{name}");
    }
}

#[test]
fn markers_split_case_insensitively_and_repeat() {
    assert_eq!(split_marker("claude-opus-5-5[1m]").marker, "[1m]");
    assert_eq!(split_marker("claude-opus-5-5[1M]").base, "claude-opus-5-5");
    assert_eq!(split_marker("x[2m][1m]").marker, "[2m][1m]");
    assert_eq!(split_marker("x[3m]").marker, "");
    assert_eq!(split_marker("x[1m] ").marker, "");
    assert_eq!(split_marker("[1m]").base, "");
    assert_eq!(split_marker("é[1m]").base, "é");
    assert_eq!(split_marker("m]").marker, "");
}

#[test]
fn family_comes_before_already_target() {
    // Spec §3.1 counterexample: haiku sends a Sonnet name.
    let profile = MappingProfile {
        haiku: Some(TierTarget::new(A, Some("claude-sonnet-5-5"))),
        ..with_passthrough(profile_p())
    };
    assert_eq!(
        classify(&profile, "claude-sonnet-5-5"),
        Class::Family {
            tier: Tier::Sonnet,
            marker: ""
        }
    );
    let decision = decide(&profile, "claude-sonnet-5-5").unwrap();
    assert_eq!(decision.tier, Tier::Sonnet);
    assert_eq!(decision.rule, Rule::Passthrough);
    // With passthrough off the Sonnet request fails; it is not sent as Haiku.
    let strict = MappingProfile {
        passthrough: false,
        ..profile
    };
    assert_eq!(
        decide(&strict, "claude-sonnet-5-5"),
        Err(Rejection::NotMapped {
            tier: Tier::Sonnet,
            model: "claude-sonnet-5-5".to_string()
        })
    );
    // A real Haiku request is still renamed.
    assert_eq!(
        decide(&strict, "claude-haiku-5-5")
            .unwrap()
            .rename
            .as_deref(),
        Some("claude-sonnet-5-5")
    );
}

// ---- spec §3.3, one case per row ----

#[test]
fn rule_table_opus_any_case() {
    let p = profile_p();
    assert_renamed(&p, "\"claude-opus-5-5\"", "\"glm-5\"", Tier::Opus);
    assert_renamed(&p, "\"Claude-Opus-5-5\"", "\"glm-5\"", Tier::Opus);
}

#[test]
fn rule_table_haiku_and_quota_probe() {
    let p = profile_p();
    assert_renamed(&p, "\"claude-haiku-5-5\"", "\"glm-4.5-air\"", Tier::Haiku);
    assert_renamed(
        &p,
        "\"claude-haiku-4-5-20251001\"",
        "\"glm-4.5-air\"",
        Tier::Haiku,
    );
}

#[test]
fn rule_table_fable() {
    assert_renamed(
        &profile_p(),
        "\"claude-fable-5-2\"",
        "\"glm-5-plus\"",
        Tier::Fable,
    );
}

#[test]
fn rule_table_uncovered_family_never_inherits_default_model() {
    for name in ["claude-sonnet-5-5", "claude-sonnet-4-6"] {
        let token = format!("\"{name}\"");
        assert_eq!(
            rejected(&profile_p(), body_of(&token).as_ref()),
            Rejection::NotMapped {
                tier: Tier::Sonnet,
                model: name.to_string()
            }
        );
        let plan = assert_unchanged(&with_passthrough(profile_p()), &token, A);
        assert_eq!(
            plan.basis(),
            Basis::Model {
                tier: Tier::Sonnet,
                rule: Rule::Passthrough
            }
        );
    }
    // Spec §3.2: opus→glm-5, default→glm-4.6, sonnet not covered.
    let profile = MappingProfile {
        default: TierTarget::new(A, Some("glm-4.6")),
        ..with_passthrough(profile_p())
    };
    assert_unchanged(&profile, "\"claude-sonnet-5-5\"", A);
}

#[test]
fn rule_table_already_target_goes_as_is_even_strict() {
    let plan = assert_unchanged(&profile_p(), "\"glm-5\"", A);
    assert_eq!(
        plan.basis(),
        Basis::Model {
            tier: Tier::Opus,
            rule: Rule::AlreadyTarget
        }
    );
}

#[test]
fn rule_table_other_names() {
    for name in ["foo", "claude-3-5-sonnet-20241022"] {
        let token = format!("\"{name}\"");
        assert_eq!(
            rejected(&profile_p(), body_of(&token).as_ref()),
            Rejection::NotMapped {
                tier: Tier::Default,
                model: name.to_string()
            }
        );
        let plan = assert_unchanged(&with_passthrough(profile_p()), &token, A);
        assert_eq!(
            plan.basis(),
            Basis::Model {
                tier: Tier::Default,
                rule: Rule::Passthrough
            }
        );
    }
}

#[test]
fn rule_table_marker() {
    assert_renamed(
        &profile_p(),
        "\"claude-opus-5-5[1m]\"",
        "\"glm-5[1m]\"",
        Tier::Opus,
    );
}

#[test]
fn rule_table_invalid_model_values() {
    let long = format!("\"{}\"", "a".repeat(201));
    let cases: [(&str, Rejection); 8] = [
        ("\"\"", Rejection::InvalidModel(InvalidModel::Empty)),
        ("null", Rejection::InvalidModel(InvalidModel::NotString)),
        ("5", Rejection::InvalidModel(InvalidModel::NotString)),
        (
            "[\"claude-opus-5-5\"]",
            Rejection::InvalidModel(InvalidModel::NotString),
        ),
        (&long, Rejection::InvalidModel(InvalidModel::TooLong)),
        (
            "\"claude-opus-5-5\\u0000\"",
            Rejection::InvalidModel(InvalidModel::ControlCharacter),
        ),
        (
            "\"a\\u0085b\"",
            Rejection::InvalidModel(InvalidModel::ControlCharacter),
        ),
        (
            "\"\\ud800\"",
            Rejection::InvalidModel(InvalidModel::BadEscape),
        ),
    ];
    for (token, expected) in cases {
        for profile in [profile_p(), with_passthrough(profile_p())] {
            assert_eq!(
                rejected(&profile, body_of(token).as_ref()),
                expected,
                "{token}"
            );
        }
    }
    // 200 bytes is still a name.
    let ok = format!("\"{}\"", "a".repeat(200));
    assert_unchanged(&with_passthrough(profile_p()), &ok, A);
    assert_eq!(
        rejected(&profile_p(), b"{\"max_tokens\":1}"),
        Rejection::MissingModel
    );
    assert_eq!(
        rejected(&profile_p(), b"{\"model\":\"glm-5\",\"model\":\"glm-5\"}"),
        Rejection::DuplicateModel
    );
}

#[test]
fn rule_table_unreadable_bodies() {
    let p = with_passthrough(profile_p());
    assert_eq!(rejected(&p, b"not json"), Rejection::NotJson);
    assert_eq!(rejected(&p, b""), Rejection::NotJson);
    assert_eq!(rejected(&p, b"[{\"model\":\"x\"}]"), Rejection::NotObject);
    assert_eq!(rejected(&p, b"\"model\""), Rejection::NotObject);
    assert_eq!(rejected(&p, b"{\"model\":\"x\""), Rejection::NotJson);
    assert_eq!(
        rejected(&p, b"{\"model\":\"x\",\"t\":\"\xff\"}"),
        Rejection::InvalidUtf8
    );
    assert_eq!(
        rejected(&p, b"\xef\xbb\xbf{\"model\":\"x\"}"),
        Rejection::NotJson
    );
    let encoded = plan(
        &p,
        Operation::Messages,
        [b"gzip".as_slice()],
        &body_of("\"x\""),
    );
    assert_eq!(encoded, Err(Rejection::ContentEncoding));
}

#[test]
fn rule_table_trivial_profile_never_reads_the_body() {
    let trivial = MappingProfile::single(A);
    for body in [
        &b"not json at all \xff"[..],
        b"{\"model\":\"x\",\"model\":\"y\"}",
        b"[]",
    ] {
        let body = Bytes::copy_from_slice(body);
        for operation in [
            Operation::Messages,
            Operation::CountTokens,
            Operation::Models,
        ] {
            let plan = plan(&trivial, operation, [b"br".as_slice()], &body).unwrap();
            assert_eq!(plan.body().as_ptr(), body.as_ptr());
            assert_eq!(plan.provider(), A);
            assert_eq!(plan.basis(), Basis::Unmapped);
        }
    }
    // An override equal to the default changes nothing: still trivial.
    let same = MappingProfile {
        opus: Some(TierTarget::new(A, None)),
        ..MappingProfile::single(A)
    };
    assert!(same.is_trivial());
    assert_eq!(same.folded(), MappingProfile::single(A));
}

// ---- decision details ----

#[test]
fn null_override_needs_passthrough() {
    let profile = MappingProfile {
        passthrough: false,
        sonnet: Some(TierTarget::new(B, None)),
        ..MappingProfile::single(A)
    };
    assert!(!profile.is_trivial());
    assert!(matches!(
        decide(&profile, "claude-sonnet-5-5"),
        Err(Rejection::NotMapped {
            tier: Tier::Sonnet,
            ..
        })
    ));
    let open = with_passthrough(profile);
    let decision = decide(&open, "claude-sonnet-5-5").unwrap();
    assert_eq!(decision.provider, B);
    assert_eq!(decision.rename, None);
}

#[test]
fn cross_provider_tiers_route_per_tier() {
    let profile = MappingProfile {
        passthrough: true,
        default: TierTarget::new(A, Some("glm-4.6")),
        opus: Some(TierTarget::new(B, Some("doubao-seed-2-1-pro"))),
        sonnet: None,
        haiku: Some(TierTarget::new(B, None)),
        fable: None,
    };
    check_profile(&profile).unwrap();
    let cases = [
        ("claude-opus-5-5", B, "doubao-seed-2-1-pro"),
        ("claude-haiku-4-5-20251001", B, "claude-haiku-4-5-20251001"),
        ("claude-sonnet-5-5", A, "claude-sonnet-5-5"),
        ("claude-fable-5-2", A, "claude-fable-5-2"),
        ("foo", A, "glm-4.6"),
        ("doubao-seed-2-1-pro", B, "doubao-seed-2-1-pro"),
        ("glm-4.6", A, "glm-4.6"),
    ];
    for (name, provider, model) in cases {
        let row = preview(&profile, name).unwrap();
        assert_eq!(
            (row.provider.as_str(), row.model.as_str()),
            (provider, model),
            "{name}"
        );
    }
    // Models requests go to the default tier's provider, unread.
    let body = Bytes::from_static(b"");
    let models = plan(&profile, Operation::Models, NO_ENCODING, &body).unwrap();
    assert_eq!(models.provider(), A);
    assert_eq!(models.basis(), Basis::Models);
    // count_tokens is read and renamed like messages.
    let count = plan(
        &profile,
        Operation::CountTokens,
        NO_ENCODING,
        &Bytes::from_static(b"{\"messages\":[],\"model\":\"claude-opus-5-5\",\"tools\":[]}"),
    )
    .unwrap();
    assert_eq!(count.provider(), B);
    assert_eq!(
        count.body().as_ref(),
        b"{\"messages\":[],\"model\":\"doubao-seed-2-1-pro\",\"tools\":[]}"
    );
    assert_eq!(
        count.renamed(),
        Some(("claude-opus-5-5", "doubao-seed-2-1-pro"))
    );
}

#[test]
fn defensive_marker_rules() {
    let profile = |target: &str| MappingProfile {
        opus: Some(TierTarget::new(A, Some(target))),
        ..profile_p()
    };
    // Target without a marker: target + the request's marker.
    assert_eq!(
        preview(&profile("glm-5"), "claude-opus-5-5[1M]")
            .unwrap()
            .model,
        "glm-5[1M]"
    );
    // The same marker (any case): the target.
    assert_eq!(
        preview(&profile("glm-5[1m]"), "claude-opus-5-5[1M]")
            .unwrap()
            .model,
        "glm-5[1m]"
    );
    // A different marker: a conflict.
    assert_eq!(
        decide(&profile("glm-5[2m]"), "claude-opus-5-5[1m]"),
        Err(Rejection::MarkerConflict {
            tier: Tier::Opus,
            model: "claude-opus-5-5[1m]".to_string(),
            target: "glm-5[2m]".to_string()
        })
    );
    // Longer than 200 bytes with the marker.
    let target = "g".repeat(197);
    assert_eq!(
        decide(&profile(&target), "claude-opus-5-5[1m]"),
        Err(Rejection::OutputTooLong {
            tier: Tier::Opus,
            model: "claude-opus-5-5[1m]".to_string()
        })
    );
    assert_eq!(
        preview(&profile(&"g".repeat(196)), "claude-opus-5-5[1m]")
            .unwrap()
            .model
            .len(),
        200
    );
    // Sent as it is: the marker stays.
    let open = with_passthrough(profile_p());
    assert_unchanged(&open, "\"claude-sonnet-5-5[1m]\"", A);
    // No marker on the request: the target as configured.
    assert_eq!(
        preview(&profile("glm-5[1m]"), "claude-opus-5-5")
            .unwrap()
            .model,
        "glm-5[1m]"
    );
}

#[test]
fn target_checks_and_conflicts() {
    assert_eq!(check_target(""), Err(TargetError::Empty));
    assert_eq!(check_target(&"a".repeat(201)), Err(TargetError::TooLong));
    assert!(check_target(&"a".repeat(200)).is_ok());
    assert_eq!(check_target("a\tb"), Err(TargetError::ControlCharacter));
    assert_eq!(check_target(" a"), Err(TargetError::SurroundingWhitespace));
    assert_eq!(
        check_target("a\u{3000}"),
        Err(TargetError::SurroundingWhitespace)
    );
    assert!(check_target("GLM-5 air").is_ok());

    check_profile(&profile_p()).unwrap();
    let conflict = MappingProfile {
        default: TierTarget::new(A, Some("glm-5")),
        opus: Some(TierTarget::new(B, Some("glm-5"))),
        ..MappingProfile::single(A)
    };
    assert_eq!(
        check_profile(&conflict),
        Err(ProfileError::TargetConflict {
            model: "glm-5".to_string(),
            tiers: vec![Tier::Opus, Tier::Default]
        })
    );
    // At runtime the same profile fails closed instead of guessing.
    assert_eq!(
        decide(&conflict, "glm-5"),
        Err(Rejection::AmbiguousTarget {
            model: "glm-5".to_string()
        })
    );
    // Same name, same provider: fine.
    let same = MappingProfile {
        opus: Some(TierTarget::new(A, Some("glm-5"))),
        haiku: Some(TierTarget::new(A, Some("glm-5"))),
        ..MappingProfile::single(A)
    };
    check_profile(&same).unwrap();
    assert_eq!(decide(&same, "glm-5").unwrap().tier, Tier::Opus);
    // A family-name target is never a conflict: step 1 claims that name.
    let family = MappingProfile {
        opus: Some(TierTarget::new(A, Some("claude-sonnet-5-5"))),
        haiku: Some(TierTarget::new(B, Some("claude-sonnet-5-5"))),
        ..MappingProfile::single(A)
    };
    check_profile(&family).unwrap();
    // Names differing only in case are different names.
    let case = MappingProfile {
        opus: Some(TierTarget::new(A, Some("GLM-5"))),
        haiku: Some(TierTarget::new(B, Some("glm-5"))),
        ..MappingProfile::single(A)
    };
    check_profile(&case).unwrap();
    let invalid = MappingProfile {
        fable: Some(TierTarget::new(A, Some(""))),
        ..MappingProfile::single(A)
    };
    assert_eq!(
        check_profile(&invalid),
        Err(ProfileError::InvalidTarget {
            tier: Tier::Fable,
            error: TargetError::Empty
        })
    );
}

#[test]
fn mapped_to_its_own_name_keeps_the_bytes() {
    let profile = MappingProfile {
        opus: Some(TierTarget::new(A, Some("claude-opus-5-5"))),
        ..profile_p()
    };
    let plan = assert_unchanged(&profile, "\"claude-\\u006fpus-5-5\"", A);
    assert_eq!(
        plan.basis(),
        Basis::Model {
            tier: Tier::Opus,
            rule: Rule::Mapped
        }
    );
}

// ---- rewrite (spec §4.2 point 5) ----

#[test]
fn nested_models_are_never_touched() {
    let p = profile_p();
    let body = br#"{"messages":[{"model":"claude-opus-5-5","content":{"model":"claude-opus-5-5"}}],"model" : "claude-opus-5-5" ,"tools":[{"input_schema":{"properties":{"model":{"type":"string"}}}}]}"#;
    let expected = br#"{"messages":[{"model":"claude-opus-5-5","content":{"model":"claude-opus-5-5"}}],"model" : "glm-5" ,"tools":[{"input_schema":{"properties":{"model":{"type":"string"}}}}]}"#;
    let out = run(&p, &Bytes::from_static(body)).unwrap();
    assert_eq!(out.body().as_ref(), expected.as_slice());
    // Only nested ones: no top-level model.
    assert_eq!(
        rejected(&p, br#"{"metadata":{"model":"claude-opus-5-5"}}"#),
        Rejection::MissingModel
    );
}

#[test]
fn escaped_keys_are_compared_decoded() {
    let p = profile_p();
    for key in [
        r#""\u006dodel""#,
        r#""mod\u0065l""#,
        r#""\u006D\u006F\u0064\u0065\u006C""#,
    ] {
        let body = format!(r#"{{"a":1,{key}:"claude-opus-5-5","b":[1,2]}}"#);
        let expected = format!(r#"{{"a":1,{key}:"glm-5","b":[1,2]}}"#);
        let out = run(&p, &Bytes::from(body)).unwrap();
        assert_eq!(std::str::from_utf8(out.body()).unwrap(), expected);
        // An escaped key and a plain one are the same key: a duplicate.
        let dup = format!(r#"{{"model":"glm-5",{key}:"glm-5"}}"#);
        assert_eq!(rejected(&p, dup.as_bytes()), Rejection::DuplicateModel);
    }
    // Near misses are other keys.
    for key in [r#""Model""#, r#""model ""#, r#""mode""#, r#""model\u0000""#] {
        let body = format!(r#"{{{key}:"claude-opus-5-5","model":"claude-opus-5-5"}}"#);
        let expected = format!(r#"{{{key}:"claude-opus-5-5","model":"glm-5"}}"#);
        let out = run(&p, &Bytes::from(body)).unwrap();
        assert_eq!(std::str::from_utf8(out.body()).unwrap(), expected);
    }
}

#[test]
fn escaped_values_decode_before_matching() {
    let p = profile_p();
    // An escaped spelling of a target that needs no rename: as it is.
    let plan = assert_unchanged(&p, r#""glm\u002d5""#, A);
    assert_eq!(
        plan.basis(),
        Basis::Model {
            tier: Tier::Opus,
            rule: Rule::AlreadyTarget
        }
    );
    // An escaped family name is renamed, the new token written plainly.
    assert_renamed(&p, r#""claude\u002dopus-5-5""#, "\"glm-5\"", Tier::Opus);
    assert_renamed(&p, r#""\u0063laude-opus-5-5""#, "\"glm-5\"", Tier::Opus);
}

#[test]
fn targets_needing_escapes_are_written_as_json() {
    let profile = MappingProfile {
        opus: Some(TierTarget::new(A, Some("we\"ird\\name/é"))),
        ..profile_p()
    };
    assert_renamed(
        &profile,
        "\"claude-opus-5-5\"",
        "\"we\\\"ird\\\\name/é\"",
        Tier::Opus,
    );
}

#[test]
fn numbers_whitespace_and_trailing_bytes() {
    let p = profile_p();
    let body = "\r\n\t {\"n\":1e2,\"z\":-0,\"f\":-0.0E-0,\"big\":123456789012345678901234567890,\n\"model\"\t:\n\"claude-opus-5-5\"\r\n,\"u\":\"\\ud83d\\ude00 é\"} \n\t";
    let expected = "\r\n\t {\"n\":1e2,\"z\":-0,\"f\":-0.0E-0,\"big\":123456789012345678901234567890,\n\"model\"\t:\n\"glm-5\"\r\n,\"u\":\"\\ud83d\\ude00 é\"} \n\t";
    let out = run(&p, &Bytes::from(body)).unwrap();
    assert_eq!(std::str::from_utf8(out.body()).unwrap(), expected);
    // Anything but whitespace after the object fails.
    for tail in ["x", "{}", "\u{0}", "\u{a0}", ",", "]"] {
        let body = format!("{{\"model\":\"claude-opus-5-5\"}}{tail}");
        assert_eq!(
            rejected(&p, body.as_bytes()),
            Rejection::NotJson,
            "{tail:?}"
        );
    }
}

#[test]
fn lone_surrogates_elsewhere_pass_through_unchanged() {
    let p = profile_p();
    let body = br#"{"x":"\ud800","model":"claude-opus-5-5"}"#;
    let out = run(&p, &Bytes::from_static(body)).unwrap();
    assert_eq!(out.body().as_ref(), br#"{"x":"\ud800","model":"glm-5"}"#);
    // In a top-level key the key cannot be decoded: refused.
    assert_eq!(
        rejected(&p, br#"{"\ud800":1,"model":"claude-opus-5-5"}"#),
        Rejection::NotJson
    );
}

#[test]
fn invalid_json_anywhere_fails() {
    let p = profile_p();
    for body in [
        r#"{"model":"claude-opus-5-5","x":01}"#,
        r#"{"model":"claude-opus-5-5","x":[1,]}"#,
        r#"{"model":"claude-opus-5-5","x":"\q"}"#,
        r#"{"model":"claude-opus-5-5","x":tru}"#,
        "{\"model\":\"claude-opus-5-5\",\"x\":\"a\nb\"}",
        r#"{"model":"claude-opus-5-5",}"#,
        r#"{"model" "claude-opus-5-5"}"#,
        r#"{model:"claude-opus-5-5"}"#,
        r#"{"model":'claude-opus-5-5'}"#,
        r#"{"model":"claude-opus-5-5","x":NaN}"#,
    ] {
        assert_eq!(rejected(&p, body.as_bytes()), Rejection::NotJson, "{body}");
    }
}

// ---- parse budget ----

fn nested(depth: usize) -> String {
    // depth counts the top-level object.
    let inner = depth - 1;
    format!(
        "{{\"model\":\"claude-opus-5-5\",\"x\":{}1{}}}",
        "[".repeat(inner),
        "]".repeat(inner)
    )
}

#[test]
fn depth_is_counted_outside_model() {
    let p = profile_p();
    let ok = nested(MAX_DEPTH);
    let out = run(&p, &Bytes::from(ok.clone())).unwrap();
    assert_eq!(
        std::str::from_utf8(out.body()).unwrap(),
        ok.replacen("claude-opus-5-5", "glm-5", 1)
    );
    assert_eq!(
        rejected(&p, nested(MAX_DEPTH + 1).as_bytes()),
        Rejection::TooDeep
    );
    // Far deeper than serde_json's own limit, inside ignored values.
    let deep = format!(
        "{{\"model\":\"claude-opus-5-5\",\"x\":{}{}}}",
        "{\"a\":".repeat(100_000),
        "1".to_string() + &"}".repeat(100_000)
    );
    assert_eq!(rejected(&p, deep.as_bytes()), Rejection::TooDeep);
    // Brackets inside strings (and escaped quotes) do not count.
    let strings = format!(
        "{{\"model\":\"claude-opus-5-5\",\"x\":\"{}\\\"{}\"}}",
        "[".repeat(1000),
        "{".repeat(1000)
    );
    assert!(run(&p, &Bytes::from(strings)).is_ok());
    // A deep model value is counted too.
    let deep_model = format!("{{\"model\":{}1{}}}", "[".repeat(200), "]".repeat(200));
    assert_eq!(rejected(&p, deep_model.as_bytes()), Rejection::TooDeep);
}

#[test]
fn size_budget() {
    let p = profile_p();
    let head = "{\"model\":\"claude-opus-5-5\",\"pad\":\"";
    let tail = "\"}";
    let fill = MAX_PARSE_BYTES - head.len() - tail.len();
    let mut at_limit = String::with_capacity(MAX_PARSE_BYTES + 1);
    at_limit.push_str(head);
    at_limit.extend(std::iter::repeat_n('a', fill));
    at_limit.push_str(tail);
    assert_eq!(at_limit.len(), MAX_PARSE_BYTES);
    let body = Bytes::from(at_limit.clone());
    let out = run(&p, &body).unwrap();
    assert_eq!(
        out.body().len(),
        MAX_PARSE_BYTES - "claude-opus-5-5".len() + "glm-5".len()
    );
    assert_eq!(&out.body()[..20], b"{\"model\":\"glm-5\",\"pa");
    assert_eq!(&out.body()[out.body().len() - 4..], b"aa\"}");
    let mut over = at_limit;
    over.insert(head.len(), 'a');
    assert_eq!(rejected(&p, over.as_bytes()), Rejection::BodyTooLarge);
}

#[test]
fn content_encoding_values() {
    let yes: [&[&[u8]]; 6] = [
        &[],
        &[b"identity"],
        &[b"Identity"],
        &[b"identity, IDENTITY", b" identity "],
        &[b""],
        &[b"identity,,"],
    ];
    for values in yes {
        assert!(is_identity_encoding(values.iter().copied()), "{values:?}");
    }
    let no: [&[&[u8]]; 6] = [
        &[b"gzip"],
        &[b"identity", b"br"],
        &[b"identity, gzip"],
        &[b"identity;q=1"],
        &[b"\xffidentity"],
        &[b"identit"],
    ];
    for values in no {
        assert!(!is_identity_encoding(values.iter().copied()), "{values:?}");
    }
    // Checked before the body, so an unreadable body still says why.
    let p = profile_p();
    let result = plan(
        &p,
        Operation::CountTokens,
        [b"identity".as_slice(), b"zstd".as_slice()],
        &Bytes::from_static(b"\x28\xb5\x2f\xfd"),
    );
    assert_eq!(result, Err(Rejection::ContentEncoding));
}

#[test]
fn large_body_keeps_every_other_byte() {
    let p = profile_p();
    let chunk = "{\"role\":\"user\",\"content\":\"模型 model \\\"model\\\" \\u00e9 \\n\"},";
    let mut messages = String::from("[");
    for _ in 0..50_000 {
        messages.push_str(chunk);
    }
    messages.push_str("{}]");
    let prefix = format!("{{\"messages\":{messages},\"model\":");
    let suffix = ",\"system\":[{\"type\":\"text\",\"text\":\"x\"}]}";
    let body = format!("{prefix}\"claude-haiku-5-5\"{suffix}");
    let out = run(&p, &Bytes::from(body)).unwrap();
    let expected = format!("{prefix}\"glm-4.5-air\"{suffix}");
    assert!(out.body().as_ref() == expected.as_bytes());
}

// ---- plans ----

#[test]
fn plans_are_fixed_and_pin_their_route() {
    let body = body_of("\"claude-opus-5-5\"");
    let p = profile_p();
    let built = run(&p, &body).unwrap();
    // A later change to the profile does not reach a built plan.
    let mut changed = p.clone();
    changed.opus = Some(TierTarget::new(B, Some("other")));
    assert_eq!(built.provider(), A);
    assert_eq!(built.renamed(), Some(("claude-opus-5-5", "glm-5")));
    let pinned = built
        .clone()
        .pin(|id| (id == A).then_some("route-a"))
        .unwrap();
    assert_eq!(*pinned.route(), "route-a");
    assert_eq!(pinned.plan(), &built);
    assert!(built.pin(|_| None::<()>).is_none());
    // A legacy grant never maps.
    let legacy = ModelPlan::unmapped(B, &body);
    assert_eq!(legacy.body().as_ptr(), body.as_ptr());
    assert_eq!(legacy.basis(), Basis::Unmapped);
}

#[test]
fn rejection_bodies_are_anthropic_errors() {
    let rejection = Rejection::NotMapped {
        tier: Tier::Opus,
        model: "claude-opus-5-5".to_string(),
    };
    let body: serde_json::Value =
        serde_json::from_slice(&rejection.body("tool", "my \"p\"")).unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "invalid_request_error");
    let message = body["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("tool: profile \"my \"p\"\""),
        "{message}"
    );
    assert!(message.contains("claude-opus-5-5 (Opus tier)"), "{message}");
    assert!(message.contains("--opus <model>"), "{message}");
    assert_eq!(Rejection::STATUS, 400);
    for rejection in [
        Rejection::ContentEncoding,
        Rejection::BodyTooLarge,
        Rejection::InvalidUtf8,
        Rejection::TooDeep,
        Rejection::NotJson,
        Rejection::NotObject,
        Rejection::DuplicateModel,
        Rejection::MissingModel,
        Rejection::InvalidModel(InvalidModel::TooLong),
    ] {
        let message = rejection.message("tool", "p");
        assert!(message.ends_with("the request was not sent"), "{message}");
        assert!(rejection.kind().starts_with("mapping_"));
    }
    assert!(
        Rejection::TooDeep
            .message("tool", "p")
            .contains("128 levels")
    );
    assert!(
        Rejection::BodyTooLarge
            .message("tool", "p")
            .contains("64 MiB")
    );
}

#[test]
fn read_model_reports_the_token_range() {
    let body = b" { \"a\" : [ ] , \"model\" :  \"x\\\"y\"  } ";
    let token = read_model(body).unwrap().unwrap();
    assert_eq!(&body[token.range.clone()], b"\"x\\\"y\"");
    assert_eq!(token.value, Ok("x\"y".to_string()));
    assert_eq!(read_model(b"{}"), Ok(None));
}

// ---- marked targets meet "already a target" and conflicts ----

#[test]
fn marked_targets_and_already_target() {
    // opus(B)→glm-5, default(A)→other: `glm-5[1m]` is not opus's target.
    let profile = MappingProfile {
        passthrough: true,
        default: TierTarget::new(A, Some("other")),
        opus: Some(TierTarget::new(B, Some("glm-5"))),
        ..MappingProfile::single(A)
    };
    let row = preview(&profile, "glm-5[1m]").unwrap();
    assert_eq!(
        (row.tier, row.provider.as_str(), row.model.as_str()),
        (Tier::Default, A, "other[1m]")
    );
    // opus(B)→glm-5[1m]: the exact name goes to B as it is; another case of
    // the marker is a different name.
    let marked = MappingProfile {
        opus: Some(TierTarget::new(B, Some("glm-5[1m]"))),
        ..profile.clone()
    };
    let exact = decide(&marked, "glm-5[1m]").unwrap();
    assert_eq!(
        (exact.tier, exact.provider, exact.rule, exact.rename),
        (Tier::Opus, B, Rule::AlreadyTarget, None)
    );
    let other_case = decide(&marked, "glm-5[1M]").unwrap();
    assert_eq!((other_case.tier, other_case.provider), (Tier::Default, A));
    // The same marked name on two providers: refused.
    let conflict = MappingProfile {
        default: TierTarget::new(B, Some("glm-5[1m]")),
        opus: Some(TierTarget::new(A, Some("glm-5[1m]"))),
        ..MappingProfile::single(A)
    };
    assert!(matches!(
        check_profile(&conflict),
        Err(ProfileError::TargetConflict { .. })
    ));
    // glm-5 and glm-5[1m] are different names: allowed.
    let distinct = MappingProfile {
        opus: Some(TierTarget::new(A, Some("glm-5"))),
        haiku: Some(TierTarget::new(B, Some("glm-5[1m]"))),
        ..MappingProfile::single(A)
    };
    check_profile(&distinct).unwrap();
    // A marked family name as a target is still a family name.
    let family = MappingProfile {
        opus: Some(TierTarget::new(A, Some("claude-sonnet-5-5[1m]"))),
        haiku: Some(TierTarget::new(B, Some("claude-sonnet-5-5[1m]"))),
        ..MappingProfile::single(A)
    };
    check_profile(&family).unwrap();
    let sonnet = decide(&family, "claude-sonnet-5-5[1m]").unwrap();
    assert_eq!((sonnet.tier, sonnet.provider), (Tier::Sonnet, A));
}

// ---- more fixed samples ----

#[test]
fn other_duplicate_keys_and_big_numbers_are_kept() {
    let p = profile_p();
    let body = br#"{"a":1,"a":[2],"model":"claude-opus-5-5","x":1e400,"a":"3"}"#;
    let out = run(&p, &Bytes::from_static(body)).unwrap();
    assert_eq!(
        out.body().as_ref(),
        br#"{"a":1,"a":[2],"model":"glm-5","x":1e400,"a":"3"}"#.as_slice()
    );
}

#[test]
fn model_length_counts_bytes_not_characters() {
    let open = with_passthrough(profile_p());
    // 'é' is two bytes: 100 of them is exactly 200 bytes.
    let at_limit = format!("\"{}\"", "é".repeat(100));
    assert_unchanged(&open, &at_limit, A);
    let over = format!("\"{}a\"", "é".repeat(100));
    assert_eq!(
        rejected(&open, body_of(&over).as_ref()),
        Rejection::InvalidModel(InvalidModel::TooLong)
    );
    // Escaped, still measured decoded: 200 bytes written as 1202.
    let escaped = format!("\"{}\"", "\\u0061".repeat(200));
    assert_unchanged(&open, &escaped, A);
    let escaped_over = format!("\"{}\"", "\\u0061".repeat(201));
    assert_eq!(
        rejected(&open, body_of(&escaped_over).as_ref()),
        Rejection::InvalidModel(InvalidModel::TooLong)
    );
    // A huge model string is refused without decoding it.
    let huge = format!("\"{}\"", "a".repeat(1 << 20));
    assert_eq!(
        rejected(&open, body_of(&huge).as_ref()),
        Rejection::InvalidModel(InvalidModel::TooLong)
    );
}

#[test]
fn models_requests_skip_every_body_check() {
    let p = profile_p();
    let body = Bytes::from_static(b"\x1f\x8b\xff not json");
    let out = plan(&p, Operation::Models, [b"gzip".as_slice()], &body).unwrap();
    assert_eq!(out.body().as_ptr(), body.as_ptr());
    assert_eq!(out.basis(), Basis::Models);
    assert_eq!(out.provider(), A);
}

#[test]
fn locating_walks_tricky_members() {
    let p = profile_p();
    // Keys and values full of quotes, escapes, braces and the word model,
    // before and after the real member.
    let prefix = r#" {"\"model\"":"}\\\"model\":","model\\":{"model":["]",{"}":"model"}]},"x":-0.0e+0,"y":[true,false,null,"\\"],"#;
    let suffix = r#","model2":"model","z":{"a":{"b":"\"model\":\"x\""}}}"#;
    for key in [r#""model""#, r#""\u006dodel""#] {
        let body = format!("{prefix}{key} :\t\"claude-opus-5-5\"{suffix}");
        let expected = format!("{prefix}{key} :\t\"glm-5\"{suffix}");
        let out = run(&p, &Bytes::from(body)).unwrap();
        assert_eq!(std::str::from_utf8(out.body()).unwrap(), expected);
    }
    // Non-string values are located whole and refused.
    for value in ["{\"a\":\"}\"}", "[1,[2]]", "-1.5e3", "true"] {
        let body = format!("{prefix}\"model\":{value}{suffix}");
        let token = read_model(body.as_bytes()).unwrap().unwrap();
        assert_eq!(&body[token.range], value);
        assert_eq!(token.value, Err(InvalidModel::NotString));
    }
}

#[test]
fn plan_debug_never_shows_the_body() {
    let body = Bytes::from_static(b"{\"model\":\"claude-opus-5-5\",\"secret\":\"do-not-log\"}");
    let out = run(&profile_p(), &body).unwrap();
    let shown = format!("{out:?}");
    assert!(!shown.contains("do-not-log"), "{shown}");
    assert!(shown.contains("body_len"), "{shown}");
}

#[test]
fn long_escaped_keys_are_not_decoded_as_model() {
    let p = profile_p();
    // Long escaped keys that are not `model`, before and after the real one.
    let escaped = "\\u006d".repeat(1 << 18);
    let body = format!("{{\"{escaped}\":1,\"model\":\"claude-opus-5-5\",\"{escaped}l\":2}}");
    let expected = body.replacen("\"claude-opus-5-5\"", "\"glm-5\"", 1);
    let out = run(&p, &Bytes::from(body)).unwrap();
    assert!(out.body().as_ref() == expected.as_bytes());
    // The longest escaped spelling of `model` is still `model`.
    let longest = r#""\u006d\u006f\u0064\u0065\u006c""#;
    assert_eq!(longest.len(), 32);
    let out = run(
        &p,
        &Bytes::from(format!("{{{longest}:\"claude-opus-5-5\"}}")),
    )
    .unwrap();
    assert_eq!(
        std::str::from_utf8(out.body()).unwrap(),
        format!("{{{longest}:\"glm-5\"}}")
    );
}

#[test]
fn debug_output_never_shows_model_names() {
    const SECRET: &str = "claude-opus-5-5";
    const ODD: &str = "zq-distinctive-model-71";
    let profile = MappingProfile {
        opus: Some(TierTarget::new(A, Some("glm-target-xq9"))),
        ..profile_p()
    };
    let body = body_of(&format!("\"{SECRET}\""));
    let out = run(&profile, &body).unwrap();
    let shown = format!("{out:?}");
    for hidden in [SECRET, "glm-target-xq9", "hi \\\"model"] {
        assert!(!shown.contains(hidden), "{shown}");
    }
    assert!(shown.contains("renamed: true"), "{shown}");
    let odd_body = body_of(&format!("\"{ODD}\""));
    let token = read_model(odd_body.as_ref()).unwrap().unwrap();
    assert!(!format!("{token:?}").contains(ODD));
    let rejections = [
        Rejection::NotMapped {
            tier: Tier::Sonnet,
            model: ODD.to_string(),
        },
        Rejection::MarkerConflict {
            tier: Tier::Opus,
            model: ODD.to_string(),
            target: ODD.to_string(),
        },
        Rejection::OutputTooLong {
            tier: Tier::Opus,
            model: ODD.to_string(),
        },
        Rejection::AmbiguousTarget {
            model: ODD.to_string(),
        },
    ];
    for rejection in rejections {
        let shown = format!("{rejection:?}");
        assert!(!shown.contains(ODD), "{shown}");
        assert!(shown.contains("model_len: 23"), "{shown}");
        // The user-facing text keeps the name.
        assert!(rejection.message("tool", "p").contains(ODD));
    }
    // Through a real request too.
    let open = MappingProfile {
        passthrough: false,
        ..profile_p()
    };
    let rejected = run(&open, &body_of(&format!("\"{ODD}\""))).unwrap_err();
    assert!(!format!("{rejected:?}").contains(ODD));
}
