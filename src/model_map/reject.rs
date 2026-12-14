//! Requests a mapping profile answers locally: 400 `invalid_request_error`,
//! `x-should-retry: false`, and no provider sees the request.

use super::body::{MAX_DEPTH, MAX_PARSE_BYTES};
use super::{MAX_MODEL_BYTES, Tier};
use serde_json::json;
use std::fmt;

/// Why a request's top-level `model` is not a usable name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvalidModel {
    NotString,
    Empty,
    TooLong,
    ControlCharacter,
    /// A string whose escapes do not decode (a lone surrogate).
    BadEscape,
}

impl InvalidModel {
    fn describe(self) -> String {
        match self {
            Self::NotString => "is not a string".to_string(),
            Self::Empty => "is empty".to_string(),
            Self::TooLong => format!("is longer than {MAX_MODEL_BYTES} bytes"),
            Self::ControlCharacter => "contains a control character".to_string(),
            Self::BadEscape => "contains an escape that is not a character".to_string(),
        }
    }
}

/// A request a mapping profile refuses before any provider sees it.
/// `Debug` shows model names by length only; [`Rejection::message`] is the
/// text meant for the user.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Rejection {
    /// A `Content-Encoding` other than identity: the body cannot be read.
    ContentEncoding,
    BodyTooLarge,
    InvalidUtf8,
    TooDeep,
    NotJson,
    NotObject,
    DuplicateModel,
    MissingModel,
    InvalidModel(InvalidModel),
    /// The tier sets no model and passthrough is off.
    NotMapped {
        tier: Tier,
        model: String,
    },
    /// The request and the tier's target carry different context markers.
    MarkerConflict {
        tier: Tier,
        model: String,
        target: String,
    },
    /// The mapped name plus the request's marker is longer than allowed.
    OutputTooLong {
        tier: Tier,
        model: String,
    },
    /// A name several tiers send, to different providers. The store refuses
    /// to save such a profile; this only guards against one slipping by.
    AmbiguousTarget {
        model: String,
    },
}

impl fmt::Debug for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidModel(why) => f.debug_tuple("InvalidModel").field(why).finish(),
            Self::NotMapped { tier, model } => f
                .debug_struct("NotMapped")
                .field("tier", tier)
                .field("model_len", &model.len())
                .finish(),
            Self::MarkerConflict {
                tier,
                model,
                target,
            } => f
                .debug_struct("MarkerConflict")
                .field("tier", tier)
                .field("model_len", &model.len())
                .field("target_len", &target.len())
                .finish(),
            Self::OutputTooLong { tier, model } => f
                .debug_struct("OutputTooLong")
                .field("tier", tier)
                .field("model_len", &model.len())
                .finish(),
            Self::AmbiguousTarget { model } => f
                .debug_struct("AmbiguousTarget")
                .field("model_len", &model.len())
                .finish(),
            Self::ContentEncoding => f.write_str("ContentEncoding"),
            Self::BodyTooLarge => f.write_str("BodyTooLarge"),
            Self::InvalidUtf8 => f.write_str("InvalidUtf8"),
            Self::TooDeep => f.write_str("TooDeep"),
            Self::NotJson => f.write_str("NotJson"),
            Self::NotObject => f.write_str("NotObject"),
            Self::DuplicateModel => f.write_str("DuplicateModel"),
            Self::MissingModel => f.write_str("MissingModel"),
        }
    }
}

impl Rejection {
    pub(crate) const STATUS: u16 = 400;
    pub(crate) const ERROR_TYPE: &'static str = "invalid_request_error";

    /// A stable code for logs.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::ContentEncoding => "mapping_content_encoding",
            Self::BodyTooLarge => "mapping_body_too_large",
            Self::InvalidUtf8 => "mapping_invalid_utf8",
            Self::TooDeep => "mapping_too_deep",
            Self::NotJson => "mapping_not_json",
            Self::NotObject => "mapping_not_object",
            Self::DuplicateModel => "mapping_duplicate_model",
            Self::MissingModel => "mapping_missing_model",
            Self::InvalidModel(_) => "mapping_invalid_model",
            Self::NotMapped { .. } => "mapping_not_mapped",
            Self::MarkerConflict { .. } => "mapping_marker_conflict",
            Self::OutputTooLong { .. } => "mapping_output_too_long",
            Self::AmbiguousTarget { .. } => "mapping_ambiguous_target",
        }
    }

    /// The message Claude Code shows. `bin` is the program name, `profile`
    /// the profile's display name.
    pub(crate) fn message(&self, bin: &str, profile: &str) -> String {
        let body_problem = |what: String| {
            format!(
                "{bin}: profile \"{profile}\" maps model names, so {bin} reads the request body, but {what}; the request was not sent"
            )
        };
        match self {
            Self::ContentEncoding => body_problem(
                "the body is encoded (a Content-Encoding other than identity)".to_string(),
            ),
            Self::BodyTooLarge => body_problem(format!(
                "the body is larger than {} MiB, the limit for reading it",
                MAX_PARSE_BYTES / (1024 * 1024)
            )),
            Self::InvalidUtf8 => body_problem("the body is not valid UTF-8".to_string()),
            Self::TooDeep => body_problem(format!(
                "the body nests deeper than {MAX_DEPTH} levels, the limit for reading it"
            )),
            Self::NotJson => body_problem("the body is not valid JSON".to_string()),
            Self::NotObject => body_problem("the body is not a JSON object".to_string()),
            Self::DuplicateModel => {
                body_problem("the body has more than one top-level \"model\"".to_string())
            }
            Self::MissingModel => body_problem("the body has no top-level \"model\"".to_string()),
            Self::InvalidModel(why) => {
                body_problem(format!("the top-level \"model\" {}", why.describe()))
            }
            Self::NotMapped { tier, model } => {
                let flag = tier.key();
                format!(
                    "{bin}: profile \"{profile}\" sets no model for {model} ({} tier) and does not send unmapped names as they are; set one with `{bin} profile edit <profile> --{flag} <model>`, or allow it with `--passthrough on`; the request was not sent",
                    tier.label()
                )
            }
            Self::MarkerConflict {
                tier,
                model,
                target,
            } => format!(
                "{bin}: profile \"{profile}\" maps {model} ({} tier) to {target}, which carries a different context marker; the request was not sent",
                tier.label()
            ),
            Self::OutputTooLong { tier, model } => format!(
                "{bin}: profile \"{profile}\" maps {model} ({} tier) to a name longer than {MAX_MODEL_BYTES} bytes; the request was not sent",
                tier.label()
            ),
            Self::AmbiguousTarget { model } => format!(
                "{bin}: profile \"{profile}\" sends {model} from several tiers to different providers; run `{bin} doctor`; the request was not sent"
            ),
        }
    }

    /// The Anthropic-style error body.
    pub(crate) fn body(&self, bin: &str, profile: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": "error",
            "error": {"type": Self::ERROR_TYPE, "message": self.message(bin, profile)},
        }))
        .unwrap_or_default()
    }
}
