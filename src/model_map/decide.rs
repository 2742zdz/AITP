//! What a profile does with a requested name (spec §3.2), and the checks a
//! profile must pass before it is saved (spec §2.1).
//!
//! Priority: an explicit mapping renames; a verified rule (a family name, or
//! a name some tier already sends) routes; an unmapped name is sent as it is
//! only with passthrough on; anything else fails locally.

use super::classify::{Class, classify, is_family_name, split_marker};
use super::reject::{InvalidModel, Rejection};
use super::{MAX_MODEL_BYTES, MappingProfile, Tier};
use std::fmt;

/// Why a request was routed where it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// The tier sets a model.
    Mapped,
    /// The name is one some tiers send; sent as it is to their provider.
    AlreadyTarget,
    /// The tier sets no model and passthrough is on.
    Passthrough,
}

/// Where a requested name goes, and under which name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Decision<'p> {
    pub(crate) tier: Tier,
    pub(crate) provider: &'p str,
    pub(crate) rule: Rule,
    /// The name to send instead, when it differs from the requested one.
    /// `None`: the request's own `model` bytes are sent unchanged.
    pub(crate) rename: Option<String>,
}

impl Decision<'_> {
    /// The name the provider sees.
    pub(crate) fn output<'a>(&'a self, requested: &'a str) -> &'a str {
        self.rename.as_deref().unwrap_or(requested)
    }
}

/// Checks a requested name: 1 to 200 bytes, no control character.
pub(crate) fn check_requested(name: &str) -> Result<(), InvalidModel> {
    if name.is_empty() {
        return Err(InvalidModel::Empty);
    }
    if name.len() > MAX_MODEL_BYTES {
        return Err(InvalidModel::TooLong);
    }
    if name.chars().any(char::is_control) {
        return Err(InvalidModel::ControlCharacter);
    }
    Ok(())
}

/// Decides one requested name. The same function serves requests and the
/// page's preview of a saved profile.
pub(crate) fn decide<'p>(
    profile: &'p MappingProfile,
    name: &str,
) -> Result<Decision<'p>, Rejection> {
    check_requested(name).map_err(Rejection::InvalidModel)?;
    match classify(profile, name) {
        Class::Family { tier, marker } => resolve(profile, tier, name, marker),
        Class::Other { marker } => resolve(profile, Tier::Default, name, marker),
        Class::AlreadyTarget { tiers } => {
            let mut matched = tiers.into_iter().flatten();
            let first = matched
                .next()
                .expect("AlreadyTarget lists at least one tier");
            let provider = profile.effective(first).provider;
            if matched.any(|tier| profile.effective(tier).provider != provider) {
                return Err(Rejection::AmbiguousTarget {
                    model: name.to_string(),
                });
            }
            Ok(Decision {
                tier: first,
                provider,
                rule: Rule::AlreadyTarget,
                rename: None,
            })
        }
    }
}

fn resolve<'p>(
    profile: &'p MappingProfile,
    tier: Tier,
    name: &str,
    marker: &str,
) -> Result<Decision<'p>, Rejection> {
    let effective = profile.effective(tier);
    let Some(target) = effective.model else {
        if !profile.passthrough {
            return Err(Rejection::NotMapped {
                tier,
                model: name.to_string(),
            });
        }
        return Ok(Decision {
            tier,
            provider: effective.provider,
            rule: Rule::Passthrough,
            rename: None,
        });
    };
    let output = with_marker(target, marker).ok_or_else(|| Rejection::MarkerConflict {
        tier,
        model: name.to_string(),
        target: target.to_string(),
    })?;
    if output.len() > MAX_MODEL_BYTES {
        return Err(Rejection::OutputTooLong {
            tier,
            model: name.to_string(),
        });
    }
    Ok(Decision {
        tier,
        provider: effective.provider,
        rule: Rule::Mapped,
        rename: (output != name).then_some(output),
    })
}

/// The target name carrying the request's context marker (spec §3.2):
/// no marker on the request → the target as configured; a target without a
/// marker → target + marker; the same marker (ASCII case-insensitive) → the
/// target; a different marker → `None` (a conflict).
fn with_marker(target: &str, marker: &str) -> Option<String> {
    if marker.is_empty() {
        return Some(target.to_string());
    }
    let own = split_marker(target).marker;
    if own.is_empty() {
        Some(format!("{target}{marker}"))
    } else if own.eq_ignore_ascii_case(marker) {
        Some(target.to_string())
    } else {
        None
    }
}

/// Why a configured target name cannot be saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetError {
    Empty,
    TooLong,
    ControlCharacter,
    SurroundingWhitespace,
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "is empty"),
            Self::TooLong => write!(f, "is longer than {MAX_MODEL_BYTES} bytes"),
            Self::ControlCharacter => write!(f, "contains a control character"),
            Self::SurroundingWhitespace => write!(f, "starts or ends with whitespace"),
        }
    }
}

/// Checks a target name: 1 to 200 bytes, no control character, no
/// whitespace at either end. Case is kept and matters.
pub(crate) fn check_target(model: &str) -> Result<(), TargetError> {
    if model.is_empty() {
        return Err(TargetError::Empty);
    }
    if model.len() > MAX_MODEL_BYTES {
        return Err(TargetError::TooLong);
    }
    if model.chars().any(char::is_control) {
        return Err(TargetError::ControlCharacter);
    }
    if model.starts_with(char::is_whitespace) || model.ends_with(char::is_whitespace) {
        return Err(TargetError::SurroundingWhitespace);
    }
    Ok(())
}

/// Why a profile cannot be saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProfileError {
    InvalidTarget {
        tier: Tier,
        error: TargetError,
    },
    /// The same non-family name is sent by tiers that go to different
    /// providers, so a request already carrying that name has no single
    /// destination.
    TargetConflict {
        model: String,
        tiers: Vec<Tier>,
    },
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget { tier, error } => {
                write!(f, "the {} tier's model {error}", tier.label())
            }
            Self::TargetConflict { model, tiers } => {
                let names: Vec<&str> = tiers.iter().map(|t| t.label()).collect();
                write!(
                    f,
                    "the tiers {} all send {model} but to different providers",
                    names.join(", ")
                )
            }
        }
    }
}

/// The checks a profile's mapping must pass before it is saved. Whether
/// every provider exists is the store's check.
pub(crate) fn check_profile(profile: &MappingProfile) -> Result<(), ProfileError> {
    for tier in Tier::ALL {
        if let Some(model) = profile.tier(tier).and_then(|t| t.model.as_deref()) {
            check_target(model).map_err(|error| ProfileError::InvalidTarget { tier, error })?;
        }
    }
    for tier in Tier::ALL {
        let Some(model) = profile.tier(tier).and_then(|t| t.model.as_deref()) else {
            continue;
        };
        if is_family_name(model) {
            continue;
        }
        let tiers: Vec<Tier> = Tier::ALL
            .into_iter()
            .filter(|other| profile.tier(*other).and_then(|t| t.model.as_deref()) == Some(model))
            .collect();
        let provider = profile.effective(tier).provider;
        if tiers
            .iter()
            .any(|other| profile.effective(*other).provider != provider)
        {
            return Err(ProfileError::TargetConflict {
                model: model.to_string(),
                tiers,
            });
        }
    }
    Ok(())
}
