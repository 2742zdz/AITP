//! Model mapping: which provider a Claude request goes to, and under which
//! model name.
//!
//! A profile has five tiers (Opus, Sonnet, Haiku, Fable and "other", stored
//! as `default`). Each tier names a provider and, optionally, the model name
//! to send instead of the one Claude Code asked for. A request's top-level
//! `model` string picks the tier ([`classify`]), the tier and the
//! `passthrough` switch decide what is sent ([`decide`]), and the body is
//! changed in one place only: the top-level `model` string token
//! ([`body`]). [`plan`] puts the steps together into one fixed plan per
//! request.
//!
//! Everything here is pure: no I/O, no store, no clock. The proxy pins one
//! [`plan::ModelPlan`] per request from one snapshot of the store.

// The proxy, the store and the management page use these types in the next
// stage; until then only the tests do.
#![allow(dead_code)]

pub(crate) mod body;
pub(crate) mod classify;
pub(crate) mod decide;
pub(crate) mod plan;
pub(crate) mod reject;

#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod tests;

/// The longest model name a request may carry, and the longest a tier may
/// send, in bytes.
pub(crate) const MAX_MODEL_BYTES: usize = 200;

/// One of a profile's five tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Tier {
    Opus,
    Sonnet,
    Haiku,
    Fable,
    /// Every name that is not a Claude family name; "other" on screen.
    Default,
}

impl Tier {
    /// In the order the page lists them; also the order ties are broken in.
    pub(crate) const ALL: [Tier; 5] = [
        Tier::Opus,
        Tier::Sonnet,
        Tier::Haiku,
        Tier::Fable,
        Tier::Default,
    ];

    /// The stored key (`tiers.<key>`) and the command-line flag (`--<key>`).
    pub(crate) fn key(self) -> &'static str {
        match self {
            Tier::Opus => "opus",
            Tier::Sonnet => "sonnet",
            Tier::Haiku => "haiku",
            Tier::Fable => "fable",
            Tier::Default => "default",
        }
    }

    /// The name shown to people.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Tier::Opus => "Opus",
            Tier::Sonnet => "Sonnet",
            Tier::Haiku => "Haiku",
            Tier::Fable => "Fable",
            Tier::Default => "other",
        }
    }
}

/// Where one tier sends: a provider id, and the model name to send instead of
/// the requested one (`None`: keep the requested name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TierTarget {
    pub(crate) provider: String,
    pub(crate) model: Option<String>,
}

impl TierTarget {
    pub(crate) fn new(provider: impl Into<String>, model: Option<&str>) -> Self {
        Self {
            provider: provider.into(),
            model: model.map(str::to_string),
        }
    }
}

/// The mapping part of one profile, as decoded from the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MappingProfile {
    /// Send a name no tier maps as it is. Off: such requests fail locally.
    pub(crate) passthrough: bool,
    /// Required; "other" on screen.
    pub(crate) default: TierTarget,
    /// Optional overrides of the family tiers.
    pub(crate) opus: Option<TierTarget>,
    pub(crate) sonnet: Option<TierTarget>,
    pub(crate) haiku: Option<TierTarget>,
    pub(crate) fable: Option<TierTarget>,
}

/// Where a tier really sends, after the default is applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Effective<'a> {
    pub(crate) provider: &'a str,
    pub(crate) model: Option<&'a str>,
}

impl MappingProfile {
    /// A trivial profile: one provider, nothing mapped, passthrough on.
    pub(crate) fn single(provider: impl Into<String>) -> Self {
        Self {
            passthrough: true,
            default: TierTarget::new(provider, None),
            opus: None,
            sonnet: None,
            haiku: None,
            fable: None,
        }
    }

    /// The override of `tier` (the default tier always has one).
    pub(crate) fn tier(&self, tier: Tier) -> Option<&TierTarget> {
        match tier {
            Tier::Opus => self.opus.as_ref(),
            Tier::Sonnet => self.sonnet.as_ref(),
            Tier::Haiku => self.haiku.as_ref(),
            Tier::Fable => self.fable.as_ref(),
            Tier::Default => Some(&self.default),
        }
    }

    fn tier_mut(&mut self, tier: Tier) -> Option<&mut Option<TierTarget>> {
        match tier {
            Tier::Opus => Some(&mut self.opus),
            Tier::Sonnet => Some(&mut self.sonnet),
            Tier::Haiku => Some(&mut self.haiku),
            Tier::Fable => Some(&mut self.fable),
            Tier::Default => None,
        }
    }

    /// Where `tier` sends. A family tier without an override uses the
    /// default tier's provider but never its model: the name is kept.
    pub(crate) fn effective(&self, tier: Tier) -> Effective<'_> {
        match self.tier(tier) {
            Some(target) => Effective {
                provider: &target.provider,
                model: target.model.as_deref(),
            },
            None => Effective {
                provider: &self.default.provider,
                model: None,
            },
        }
    }

    /// The profile with every override that changes nothing removed: an
    /// override `{provider: <the default's>, model: null}` behaves exactly
    /// like no override.
    pub(crate) fn folded(&self) -> Self {
        let mut folded = self.clone();
        for tier in Tier::ALL {
            let default_provider = folded.default.provider.clone();
            if let Some(slot) = folded.tier_mut(tier)
                && slot
                    .as_ref()
                    .is_some_and(|t| t.provider == default_provider && t.model.is_none())
            {
                *slot = None;
            }
        }
        folded
    }

    /// Passthrough on, one provider, no tier renames anything. Such a profile
    /// sends every body as it is and is never parsed. After [`Self::folded`],
    /// this is also exactly the profile a schema 1 store can hold.
    pub(crate) fn is_trivial(&self) -> bool {
        self.passthrough
            && Tier::ALL.into_iter().all(|tier| match self.tier(tier) {
                None => true,
                Some(t) => t.provider == self.default.provider && t.model.is_none(),
            })
    }
}
