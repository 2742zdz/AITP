//! Which tier a requested model name belongs to (spec §3.1).
//!
//! Family names come first, so a real Sonnet request is never taken for the
//! Haiku tier just because Haiku is mapped to a Sonnet name. Only then is a
//! non-family name compared with the configured targets, and every other
//! name is "other". Request headers play no part.

use super::{MappingProfile, Tier};

/// The longest base name the bounded family format accepts.
const MAX_FAMILY_BYTES: usize = 64;

/// A requested name split into its base and a trailing context marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Marked<'a> {
    pub(crate) base: &'a str,
    /// One or more `[1m]`/`[2m]` (any ASCII case), or empty.
    pub(crate) marker: &'a str,
}

/// Splits off a trailing `([1m]|[2m])+`, ASCII case-insensitive. Claude Code
/// 2.1.326 strips these before sending; the split is defensive.
pub(crate) fn split_marker(name: &str) -> Marked<'_> {
    let bytes = name.as_bytes();
    let mut end = bytes.len();
    while end >= 4 {
        let tail = &bytes[end - 4..end];
        if tail[0] == b'['
            && matches!(tail[1], b'1' | b'2')
            && tail[2].eq_ignore_ascii_case(&b'm')
            && tail[3] == b']'
        {
            end -= 4;
        } else {
            break;
        }
    }
    // `end` sits just before an ASCII `[` (or at the end): a char boundary.
    Marked {
        base: &name[..end],
        marker: &name[end..],
    }
}

/// The source family of a base name, if it has the bounded Claude format:
/// an alias (`opus`, `sonnet`, `haiku`, `fable`) or
/// `claude-<family>-<1-2 digits>-<1-2 digits>[-<8 digits>]`, at most 64
/// bytes, ASCII case-insensitive. Any other spelling (`claude-3-5-sonnet-…`,
/// Bedrock or Vertex ids) has no evidence and is not a family name.
pub(crate) fn family_of(base: &str) -> Option<Tier> {
    if base.len() > MAX_FAMILY_BYTES {
        return None;
    }
    let lower = base.to_ascii_lowercase();
    const FAMILIES: [(&str, Tier); 4] = [
        ("opus", Tier::Opus),
        ("sonnet", Tier::Sonnet),
        ("haiku", Tier::Haiku),
        ("fable", Tier::Fable),
    ];
    if let Some((_, tier)) = FAMILIES.iter().find(|(name, _)| *name == lower) {
        return Some(*tier);
    }
    let rest = lower.strip_prefix("claude-")?;
    let (tier, version) = FAMILIES.iter().find_map(|(name, tier)| {
        rest.strip_prefix(name)
            .and_then(|r| r.strip_prefix('-'))
            .map(|version| (*tier, version))
    })?;
    let digits = |part: &str, min: usize, max: usize| {
        (min..=max).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit())
    };
    let parts: Vec<&str> = version.split('-').collect();
    let ok = match parts.as_slice() {
        [major, minor] => digits(major, 1, 2) && digits(minor, 1, 2),
        [major, minor, date] => digits(major, 1, 2) && digits(minor, 1, 2) && digits(date, 8, 8),
        _ => false,
    };
    ok.then_some(tier)
}

/// How a requested name was classified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class<'a> {
    /// A Claude family name (step 1): the family's tier. `marker` is the
    /// trailing context marker, if any.
    Family { tier: Tier, marker: &'a str },
    /// Not a family name, but byte-for-byte a name some tiers send (step 2).
    /// `tiers` lists them in [`Tier::ALL`] order; they normally agree on the
    /// provider (the store refuses a profile where they do not).
    AlreadyTarget { tiers: [Option<Tier>; 5] },
    /// Every other name (step 3): the default tier.
    Other { marker: &'a str },
}

/// Classifies a valid requested name (spec §3.1).
pub(crate) fn classify<'a>(profile: &MappingProfile, name: &'a str) -> Class<'a> {
    let Marked { base, marker } = split_marker(name);
    if let Some(tier) = family_of(base) {
        return Class::Family { tier, marker };
    }
    let mut tiers = [None; 5];
    let mut found = false;
    for (slot, tier) in tiers.iter_mut().zip(Tier::ALL) {
        if profile
            .tier(tier)
            .and_then(|t| t.model.as_deref())
            .is_some_and(|target| target == name)
        {
            *slot = Some(tier);
            found = true;
        }
    }
    if found {
        Class::AlreadyTarget { tiers }
    } else {
        Class::Other { marker }
    }
}

/// Whether a configured target name is a family name: such a target never
/// takes part in step 2, since step 1 claims every request with that name.
pub(crate) fn is_family_name(name: &str) -> bool {
    family_of(split_marker(name).base).is_some()
}
