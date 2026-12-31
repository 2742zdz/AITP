//! The provider store (`providers.json`, provider profiles only): schema,
//! validation, load classification, locks, the commit journal and its
//! recovery, migration from a legacy `config.json`, the compatibility
//! projection into `config.json`, and the key-only import.
//!
//! Nothing here runs, and none of these files is opened, created or
//! deleted, unless the product policy routes Claude through the store
//! (`ClaudeRouting::Store`).

use super::*;
use crate::env_context::EnvContext;
use crate::model_map::{MappingProfile, Tier as MapTier, TierTarget};
use crate::provider_profiles::{MAX_CREDENTIAL_BYTES, bin};
use crate::upstream_proxy::{EgressChoice, Endpoint};
use std::cell::Cell;
use std::collections::HashSet;
use zeroize::Zeroizing;

/// The store schema without model mapping (one provider per profile).
pub(crate) const SCHEMA_V1: u64 = 1;
/// The store schema with model mapping (five tiers and `passthrough`).
pub(crate) const SCHEMA_V2: u64 = 2;
/// The newest store schema this version reads and writes.
pub(crate) const SCHEMA: u64 = SCHEMA_V2;
pub(crate) const MAX_STORE_BYTES: usize = 1024 * 1024;
const MAX_JOURNAL_BYTES: usize = 2 * MAX_STORE_BYTES;
pub(crate) const OFFICIAL_BASE_URL: &str = "https://api.anthropic.com";
pub(crate) const STORE_FILE: &str = "providers.json";
pub(crate) const LOCK_FILE: &str = "providers.lock";
pub(crate) const JOURNAL_FILE: &str = "providers.journal.json";
pub(crate) const APPLIED_FILE: &str = "providers.applied.json";
/// Held (exclusively) for its lifetime by the one proxy process that may
/// write `providers.applied.json`.
pub(crate) const APPLIED_LOCK_FILE: &str = "providers.applied.lock";
/// Present while an unreadable or superseded journal left the store and
/// config.json disagreeing: writers refuse (and nothing is imported) until a
/// successful `init` removes it.
pub(crate) const RECONCILE_FILE: &str = "providers.journal.json.reconcile";

/// Files of this feature in an environment directory (uninstall owns them).
pub(crate) fn is_store_file(name: &str) -> bool {
    [
        STORE_FILE,
        LOCK_FILE,
        JOURNAL_FILE,
        APPLIED_FILE,
        APPLIED_LOCK_FILE,
    ]
    .iter()
    .any(|file| {
        name == *file
            || name.starts_with(&format!("{file}.bak-"))
            || name.starts_with(&format!("{file}.corrupt-"))
            || name.starts_with(&format!(
                ".{file}.{}-",
                crate::brand::BRAND.config.temp_file_infix
            ))
    }) || name == RECONCILE_FILE
        || crate::agy_credentials::is_agy_file(name)
        || crate::codex_providers::is_store_file(name)
        || crate::agy_providers::is_store_file(name)
        || crate::grok_providers::is_store_file(name)
}

/// A base URL for messages: scheme, host, port and path only (no userinfo,
/// query or fragment from a hand-edited file).
pub(crate) fn display_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.as_str().trim_end_matches('/').to_string()
        }
        Err(_) => "<invalid URL>".to_string(),
    }
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&sha256_bytes(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn now() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn timestamp() -> String {
    Utc::now().format("%Y%m%d-%H%M%S%.9f").to_string()
}

// ------------------------------------------------------------------ Schema

/// A secret string: zeroized on drop, never printed by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Secret(Zeroizing<String>);

impl Secret {
    pub(crate) fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[redacted]")
    }
}

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Template {
    Official,
    Custom,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuthStyle {
    Bearer,
    XApiKey,
    SetupToken,
}

impl AuthStyle {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::XApiKey => "x-api-key",
            Self::SetupToken => "setup-token",
        }
    }
}

/// `{"mode":"inherit"|"system"|"direct"}` or
/// `{"mode":"proxy","url":"http://[user:pass@]host:port"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EgressSetting {
    pub(crate) mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) url: Option<Secret>,
}

impl EgressSetting {
    pub(crate) fn inherit() -> Self {
        Self {
            mode: "inherit".to_string(),
            url: None,
        }
    }

    /// `inherit`, `system`, `direct` or an `http://` proxy URL.
    pub(crate) fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        Ok(match value {
            "inherit" | "system" | "direct" => Self {
                mode: value.to_string(),
                url: None,
            },
            _ => {
                Endpoint::parse(value).map_err(|error| anyhow::anyhow!("egress proxy {error}"))?;
                if !value.starts_with("http://") {
                    bail!("egress must be inherit, system, direct or an http:// proxy URL");
                }
                Self {
                    mode: "proxy".to_string(),
                    url: Some(Secret::new(value)),
                }
            }
        })
    }

    pub(crate) fn is_inherit(&self) -> bool {
        self.mode == "inherit"
    }

    pub(crate) fn choice(&self) -> Result<EgressChoice> {
        Ok(match (self.mode.as_str(), &self.url) {
            ("inherit", None) => EgressChoice::Inherit,
            ("system", None) => EgressChoice::System,
            ("direct", None) => EgressChoice::Direct,
            ("proxy", Some(url)) => EgressChoice::Proxy(
                Endpoint::parse(url.expose())
                    .map_err(|error| anyhow::anyhow!("egress proxy {error}"))?,
            ),
            _ => bail!("invalid egress setting"),
        })
    }

    /// Without credentials.
    pub(crate) fn describe(&self) -> String {
        match self.choice() {
            Ok(EgressChoice::Proxy(endpoint)) => endpoint.to_string(),
            Ok(_) => self.mode.clone(),
            Err(_) => "invalid".to_string(),
        }
    }

    pub(crate) fn validate(&self, listen: Option<SocketAddr>) -> Result<()> {
        if let EgressChoice::Proxy(endpoint) = self.choice()? {
            if !self
                .url
                .as_ref()
                .is_some_and(|url| url.expose().starts_with("http://"))
            {
                bail!("egress proxy must be an http:// URL");
            }
            if endpoint.is_listener(listen) {
                bail!("egress proxy must not be this local proxy");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Source {
    pub(crate) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) slot: Option<String>,
}

impl Source {
    pub(crate) fn one_click(slot: &str) -> Self {
        Self {
            kind: "one_click".to_string(),
            slot: Some(slot.to_string()),
        }
    }

    pub(crate) fn manual() -> Self {
        Self {
            kind: "manual".to_string(),
            slot: None,
        }
    }

    pub(crate) fn slot(&self) -> Option<&str> {
        (self.kind == "one_click")
            .then_some(self.slot.as_deref())
            .flatten()
    }

    fn validate(&self) -> Result<()> {
        match (self.kind.as_str(), &self.slot) {
            ("one_click", Some(_)) | ("manual", None) => Ok(()),
            _ => bail!("invalid source"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Provider {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) protocol: String,
    pub(crate) template: Template,
    pub(crate) base_url: String,
    pub(crate) credential: Secret,
    pub(crate) auth_style: AuthStyle,
    pub(crate) egress: EgressSetting,
    pub(crate) source: Source,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
}

/// Where one tier of a profile sends: a provider and, optionally, the model
/// name to send instead of the requested one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tier {
    pub(crate) provider: String,
    pub(crate) model: Option<String>,
}

/// A profile's tiers. Schema 1 holds only `default`; schema 2 adds the
/// optional family overrides (absent: no override). Read through
/// [`TiersV2In`] (an explicit `null` tier or a tier without `model` is
/// refused, so each state has one spelling).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Tiers {
    pub(crate) default: Tier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) opus: Option<Tier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sonnet: Option<Tier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) haiku: Option<Tier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fable: Option<Tier>,
}

impl Tiers {
    /// Only a default tier, sending to `provider` without renaming.
    pub(crate) fn single(provider: &str) -> Self {
        Self {
            default: Tier {
                provider: provider.to_string(),
                model: None,
            },
            opus: None,
            sonnet: None,
            haiku: None,
            fable: None,
        }
    }

    /// Every tier that is set, with its key, in the page's order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (MapTier, &Tier)> {
        MapTier::ALL.into_iter().filter_map(|tier| {
            match tier {
                MapTier::Opus => self.opus.as_ref(),
                MapTier::Sonnet => self.sonnet.as_ref(),
                MapTier::Haiku => self.haiku.as_ref(),
                MapTier::Fable => self.fable.as_ref(),
                MapTier::Default => Some(&self.default),
            }
            .map(|target| (tier, target))
        })
    }
}

/// One Claude profile: a name, its tiers and `passthrough`. A schema 1
/// file reads as `passthrough: true` with only a default tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Profile {
    pub(crate) id: String,
    pub(crate) name: String,
    /// Send a name no tier maps as it is (off: such requests fail locally).
    pub(crate) passthrough: bool,
    pub(crate) tiers: Tiers,
    pub(crate) source: Source,
}

impl Profile {
    /// The mapping part, as the proxy and the preview use it.
    pub(crate) fn mapping(&self) -> MappingProfile {
        let target = |tier: &Tier| TierTarget::new(tier.provider.clone(), tier.model.as_deref());
        MappingProfile {
            passthrough: self.passthrough,
            default: target(&self.tiers.default),
            opus: self.tiers.opus.as_ref().map(target),
            sonnet: self.tiers.sonnet.as_ref().map(target),
            haiku: self.tiers.haiku.as_ref().map(target),
            fable: self.tiers.fable.as_ref().map(target),
        }
    }

    /// Replaces the mapping part (`mapping` comes from [`Self::mapping`]).
    pub(crate) fn set_mapping(&mut self, mapping: &MappingProfile) {
        let tier = |target: &TierTarget| Tier {
            provider: target.provider.clone(),
            model: target.model.clone(),
        };
        self.passthrough = mapping.passthrough;
        self.tiers = Tiers {
            default: tier(&mapping.default),
            opus: mapping.opus.as_ref().map(tier),
            sonnet: mapping.sonnet.as_ref().map(tier),
            haiku: mapping.haiku.as_ref().map(tier),
            fable: mapping.fable.as_ref().map(tier),
        };
    }

    /// With every override that changes nothing removed (§2.3).
    pub(crate) fn folded(&self) -> Self {
        let mut folded = self.clone();
        folded.set_mapping(&self.mapping().folded());
        folded
    }

    /// One provider, nothing renamed, passthrough on: what schema 1 holds.
    pub(crate) fn is_trivial(&self) -> bool {
        self.mapping().is_trivial()
    }

    /// Whether any tier sends to `provider_id`.
    pub(crate) fn uses(&self, provider_id: &str) -> bool {
        self.tiers
            .iter()
            .any(|(_, tier)| tier.provider == provider_id)
    }

    /// Whether the tiers send to more than one provider.
    pub(crate) fn is_cross_provider(&self) -> bool {
        let mapping = self.mapping();
        MapTier::ALL
            .into_iter()
            .any(|tier| mapping.effective(tier).provider != mapping.default.provider)
    }
}

// The schema 1 profile, byte for byte as before model mapping.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TiersV1 {
    default: Tier,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileV1 {
    id: String,
    name: String,
    tiers: TiersV1,
    source: Source,
}

// The schema 2 profile: `passthrough` is required (no default).
#[derive(Serialize)]
struct ProfileV2 {
    id: String,
    name: String,
    passthrough: bool,
    tiers: Tiers,
    source: Source,
}

// The schema 2 profile as read: every tier names its `model` (a string or
// `null`); nothing is filled in.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileV2In {
    id: String,
    name: String,
    passthrough: bool,
    tiers: TiersV2In,
    source: Source,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TierV2In {
    provider: String,
    #[serde(deserialize_with = "explicit_model")]
    model: Option<String>,
}

/// A `model` that must be present (`null` allowed, absence refused).
fn explicit_model<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TiersV2In {
    default: TierV2In,
    #[serde(default, deserialize_with = "present_tier_v2")]
    opus: Option<TierV2In>,
    #[serde(default, deserialize_with = "present_tier_v2")]
    sonnet: Option<TierV2In>,
    #[serde(default, deserialize_with = "present_tier_v2")]
    haiku: Option<TierV2In>,
    #[serde(default, deserialize_with = "present_tier_v2")]
    fable: Option<TierV2In>,
}

fn present_tier_v2<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<TierV2In>, D::Error> {
    TierV2In::deserialize(deserializer).map(Some)
}

impl TiersV2In {
    fn into_tiers(self) -> Tiers {
        let tier = |tier: TierV2In| Tier {
            provider: tier.provider,
            model: tier.model,
        };
        Tiers {
            default: tier(self.default),
            opus: self.opus.map(tier),
            sonnet: self.sonnet.map(tier),
            haiku: self.haiku.map(tier),
            fable: self.fable.map(tier),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActiveProfiles {
    pub(crate) claude: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LegacyGrant {
    pub(crate) provider: String,
    pub(crate) credential_sha256: String,
    pub(crate) created_at: String,
    pub(crate) reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Projection {
    pub(crate) base_url: String,
    pub(crate) api_key: Secret,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LastProjection {
    pub(crate) claude: Option<Projection>,
}

/// Written by a later version's `--adopt-restored`; kept until the next
/// ordinary commit, which removes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdoptedFrom {
    pub(crate) store_id: String,
    pub(crate) revision: u64,
    pub(crate) digest: String,
}

/// The provider store in memory. On disk it is schema 1 when every profile
/// fits it (§2.3), else schema 2; see [`Store::to_bytes`] and [`classify`].
#[derive(Clone, Debug)]
pub(crate) struct Store {
    /// The schema these bytes were read with ([`SCHEMA_V1`] for a new
    /// store). Writing chooses the schema again from the content.
    pub(crate) schema: u64,
    pub(crate) store_id: String,
    pub(crate) revision: u64,
    pub(crate) local_secret: Option<Secret>,
    pub(crate) providers: Vec<Provider>,
    pub(crate) profiles: Vec<Profile>,
    pub(crate) active: ActiveProfiles,
    pub(crate) legacy_grants: Vec<LegacyGrant>,
    pub(crate) last_projection: LastProjection,
    pub(crate) adopted_from: Option<AdoptedFrom>,
    /// Written only by `rotate-secret`: SHA-256 (hex) of the secret it
    /// replaced. Kept by ordinary commits (an import or a switch never
    /// touches it), dropped by an adoption. The running proxy gives that
    /// secret a short grace when it applies the store that set it; Claude
    /// Code settings still holding it are a rotation whose settings write
    /// is pending (`rotate-secret` finishes it, `init` rewrites them). It
    /// is never trust evidence: the restore check ignores it. Valid in
    /// schema 1 and 2 alike (it never forces schema 2).
    pub(crate) rotated_from: Option<String>,
}

/// The file layout of a store, for one profile layout.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreWire<P> {
    schema: u64,
    store_id: String,
    revision: u64,
    local_secret: Option<Secret>,
    providers: Vec<Provider>,
    profiles: Vec<P>,
    active: ActiveProfiles,
    legacy_grants: Vec<LegacyGrant>,
    last_projection: LastProjection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    adopted_from: Option<AdoptedFrom>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotated_from: Option<String>,
}

impl<P> StoreWire<P> {
    fn into_store(self, profiles: Vec<Profile>) -> Store {
        Store {
            schema: self.schema,
            store_id: self.store_id,
            revision: self.revision,
            local_secret: self.local_secret,
            providers: self.providers,
            profiles,
            active: self.active,
            legacy_grants: self.legacy_grants,
            last_projection: self.last_projection,
            adopted_from: self.adopted_from,
            rotated_from: self.rotated_from,
        }
    }

    fn of(store: &Store, schema: u64, profiles: Vec<P>) -> Self {
        Self {
            schema,
            store_id: store.store_id.clone(),
            revision: store.revision,
            local_secret: store.local_secret.clone(),
            providers: store.providers.clone(),
            profiles,
            active: store.active.clone(),
            legacy_grants: store.legacy_grants.clone(),
            last_projection: store.last_projection.clone(),
            adopted_from: store.adopted_from.clone(),
            rotated_from: store.rotated_from.clone(),
        }
    }
}

impl Serialize for Store {
    /// Schema 1 when every (folded) profile fits it, else schema 2.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let profiles: Vec<Profile> = self.profiles.iter().map(Profile::folded).collect();
        if profiles.iter().all(Profile::is_trivial) {
            let profiles = profiles
                .into_iter()
                .map(|profile| ProfileV1 {
                    id: profile.id,
                    name: profile.name,
                    tiers: TiersV1 {
                        default: profile.tiers.default,
                    },
                    source: profile.source,
                })
                .collect();
            StoreWire::of(self, SCHEMA_V1, profiles).serialize(serializer)
        } else {
            let profiles = profiles
                .into_iter()
                .map(|profile| ProfileV2 {
                    id: profile.id,
                    name: profile.name,
                    passthrough: profile.passthrough,
                    tiers: profile.tiers,
                    source: profile.source,
                })
                .collect();
            StoreWire::of(self, SCHEMA_V2, profiles).serialize(serializer)
        }
    }
}

/// Tests build stores from JSON values (the program reads stores only
/// through [`classify`], which also refuses duplicate fields).
#[cfg(test)]
impl<'de> Deserialize<'de> for Store {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let bytes = serde_json::to_vec(&value).map_err(serde::de::Error::custom)?;
        decode(&bytes).map_err(serde::de::Error::custom)
    }
}

/// Decodes store bytes by their declared schema, strictly (unknown and
/// duplicate fields are errors; nothing is filled in). The reason never
/// quotes a value from the file.
fn decode(bytes: &[u8]) -> Result<Store, String> {
    let shape = |error: serde_json::Error| {
        format!(
            "shape: {:?} error at line {} column {}",
            error.classify(),
            error.line(),
            error.column()
        )
    };
    let schema = serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|value| value.get("schema").and_then(Value::as_u64));
    match schema {
        Some(SCHEMA_V1) => {
            let wire: StoreWire<ProfileV1> = serde_json::from_slice(bytes).map_err(shape)?;
            let mut profiles = Vec::with_capacity(wire.profiles.len());
            for (index, profile) in wire.profiles.iter().enumerate() {
                if profile.tiers.default.model.is_some() {
                    return Err(format!(
                        "invalid: profiles[{index}]: model mapping is not supported in schema 1"
                    ));
                }
                profiles.push(Profile {
                    id: profile.id.clone(),
                    name: profile.name.clone(),
                    passthrough: true,
                    tiers: Tiers::single(&profile.tiers.default.provider),
                    source: profile.source.clone(),
                });
            }
            Ok(wire.into_store(profiles))
        }
        Some(SCHEMA_V2) => {
            let mut wire: StoreWire<ProfileV2In> = serde_json::from_slice(bytes).map_err(shape)?;
            let profiles = std::mem::take(&mut wire.profiles)
                .into_iter()
                .map(|profile| Profile {
                    id: profile.id,
                    name: profile.name,
                    passthrough: profile.passthrough,
                    tiers: profile.tiers.into_tiers(),
                    source: profile.source,
                })
                .collect();
            Ok(wire.into_store(profiles))
        }
        _ => Err("schema".to_string()),
    }
}

/// Where the active route sends one tier or target name: the provider, its
/// full normalized base URL (path prefix included) and its egress (§5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Destination {
    provider: String,
    base_url: String,
    egress: Option<EgressSetting>,
}

/// The active route's destinations per tier ([`Store::active_destinations`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Destinations {
    /// The tiers send to more than one provider.
    cross: bool,
    /// Where `/v1/models` goes (the default tier's provider), independent
    /// of whether any tier forwards.
    models: Destination,
    /// In [`MapTier::ALL`] order; `None`: the tier is refused locally.
    tiers: Vec<Option<Destination>>,
}

/// Whether committing `next` over `current` needs the cross-provider
/// confirmation (§5):
/// - a cross-provider profile becomes the active one (another profile id,
///   or nothing active before), even when its destinations equal the old
///   route's; or
/// - the active route's destinations change (per tier, whether it forwards
///   at all and where; and where each non-family name either side's tiers
///   send goes, by the same decision requests get), and either the route
///   after is cross-provider, or the same profile stays active and was
///   cross-provider before (`--reset` moves a tier back).
///
/// Every other change (single-provider routes, switching to a
/// single-provider profile) keeps the behavior of stage 2.
pub(crate) fn needs_route_confirmation(current: Option<&Store>, next: &Store) -> bool {
    let before = current.and_then(Store::active_destinations);
    let after = next.active_destinations();
    let same_profile =
        current.and_then(|store| store.active.claude.as_deref()) == next.active.claude.as_deref();
    let cross_after = after.as_ref().is_some_and(|d| d.cross);
    if cross_after && !same_profile {
        return true;
    }
    let cross = cross_after || (same_profile && before.as_ref().is_some_and(|d| d.cross));
    if !cross {
        return false;
    }
    if before != after {
        return true;
    }
    let Some(current) = current else {
        return false;
    };
    let mut names = current.active_target_names();
    names.extend(next.active_target_names());
    names
        .iter()
        .any(|name| current.name_destination(name) != next.name_destination(name))
}

/// The non-family target names of either side whose destination (by the
/// decision requests get) differs between `current` and `next`: `(name,
/// provider before, provider after)`, `None` meaning refused locally. Only
/// when both have an active profile.
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
pub(crate) fn changed_name_destinations(
    current: &Store,
    next: &Store,
) -> Vec<(String, Option<String>, Option<String>)> {
    if current.active_profile().is_none() || next.active_profile().is_none() {
        return Vec::new();
    }
    let mut names = current.active_target_names();
    for name in next.active_target_names() {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
        .into_iter()
        .filter_map(|name| {
            let before = current.name_destination(&name);
            let after = next.name_destination(&name);
            (before != after).then(|| (name, before.map(|d| d.provider), after.map(|d| d.provider)))
        })
        .collect()
}

/// One line per tier of the active profile: `Opus: provider (url) · model`.
pub(crate) fn describe_active_tiers(store: &Store) -> Vec<String> {
    let Some(profile) = store.active_profile() else {
        return vec!["(no active profile)".to_string()];
    };
    describe_tiers(store, profile)
}

/// One line per tier of `profile`: where it sends and under which name.
pub(crate) fn describe_tiers(store: &Store, profile: &Profile) -> Vec<String> {
    let mapping = profile.mapping();
    MapTier::ALL
        .into_iter()
        .map(|tier| {
            let effective = mapping.effective(tier);
            let provider = store
                .provider(effective.provider)
                .map(|p| {
                    let egress = if p.egress.is_inherit() {
                        String::new()
                    } else {
                        format!(", egress {}", crate::redact::egress(&p.egress))
                    };
                    format!("{} ({}{egress})", p.name, display_url(&p.base_url))
                })
                .unwrap_or_else(|| effective.provider.to_string());
            let model = match effective.model {
                Some(model) => model.to_string(),
                None if mapping.passthrough => "as requested".to_string(),
                None => "refused (no model, passthrough off)".to_string(),
            };
            format!("{}: {provider} · {model}", tier.label())
        })
        .collect()
}

fn random_hex_id(prefix: &str) -> String {
    let bytes: [u8; 6] = rand::random();
    format!("{prefix}{}", hex(&bytes))
}

pub(crate) fn new_local_secret() -> Secret {
    Secret::new(local_secret::issue())
}

fn is_hex_id(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|rest| {
        rest.len() == 12
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

pub(crate) fn valid_name(name: &str) -> bool {
    let count = name.chars().count();
    (1..=64).contains(&count) && !name.chars().any(char::is_control) && name.trim() == name
}

/// `host[:port]` of a base URL (one-click provider names).
pub(crate) fn host_name(base_url: &str) -> String {
    Url::parse(base_url)
        .ok()
        .and_then(|url| {
            let host = url.host_str()?.to_string();
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        })
        .unwrap_or_else(|| base_url.to_string())
}

impl Store {
    pub(crate) fn new_empty() -> Self {
        Self {
            schema: SCHEMA_V1,
            store_id: Uuid::new_v4().to_string(),
            revision: 0,
            local_secret: None,
            providers: Vec::new(),
            profiles: Vec::new(),
            active: ActiveProfiles::default(),
            legacy_grants: Vec::new(),
            last_projection: LastProjection::default(),
            adopted_from: None,
            rotated_from: None,
        }
    }

    pub(crate) fn provider(&self, id: &str) -> Option<&Provider> {
        self.providers.iter().find(|provider| provider.id == id)
    }

    pub(crate) fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|profile| profile.id == id)
    }

    pub(crate) fn active_profile(&self) -> Option<&Profile> {
        self.active
            .claude
            .as_deref()
            .and_then(|id| self.profile(id))
    }

    pub(crate) fn active_provider_id(&self) -> Option<&str> {
        self.active_profile()
            .map(|profile| profile.tiers.default.provider.as_str())
    }

    pub(crate) fn active_provider(&self) -> Option<&Provider> {
        self.active_provider_id().and_then(|id| self.provider(id))
    }

    /// `config.json`'s Claude route for this store.
    pub(crate) fn projection(&self) -> Option<ProviderCredential> {
        self.active_provider().map(|provider| ProviderCredential {
            base_url: provider.base_url.clone(),
            api_key: provider.credential.expose().to_string(),
        })
    }

    /// The schema [`Self::to_bytes`] writes: 1 when every profile, folded,
    /// fits it (§2.3), else 2.
    pub(crate) fn written_schema(&self) -> u64 {
        if self.profiles.iter().all(Profile::is_trivial) {
            SCHEMA_V1
        } else {
            SCHEMA_V2
        }
    }

    /// The profiles that keep the store at schema 2: passthrough off, a
    /// mapped name, or a tier on another provider (§2.3).
    pub(crate) fn schema2_profiles(&self) -> Vec<&Profile> {
        self.profiles
            .iter()
            .filter(|profile| !profile.is_trivial())
            .collect()
    }

    /// The profiles that send any tier to `provider_id`.
    pub(crate) fn profiles_using(&self, provider_id: &str) -> Vec<&Profile> {
        self.profiles
            .iter()
            .filter(|profile| profile.uses(provider_id))
            .collect()
    }

    /// Where the active profile sends each tier (§5); `None` without an
    /// active profile.
    pub(crate) fn active_destinations(&self) -> Option<Destinations> {
        let profile = self.active_profile()?;
        let mapping = profile.mapping();
        // A tier that is refused locally (no model, passthrough off) sends
        // nowhere: turning it into a forwarding tier is a change of
        // destination even when the provider stays.
        let tiers = MapTier::ALL
            .into_iter()
            .map(|tier| {
                let effective = mapping.effective(tier);
                (effective.model.is_some() || mapping.passthrough)
                    .then(|| self.destination(effective.provider))
            })
            .collect();
        Some(Destinations {
            cross: profile.is_cross_provider(),
            // `/v1/models` goes to the default tier's provider whatever the
            // tiers forward: always compared.
            models: self.destination(&mapping.default.provider),
            tiers,
        })
    }

    /// Where the active profile sends a request named `name` (the decision
    /// requests get); `None` when it is refused locally or nothing is
    /// active.
    fn name_destination(&self, name: &str) -> Option<Destination> {
        let mapping = self.active_profile()?.mapping();
        let decision = crate::model_map::decide::decide(&mapping, name).ok()?;
        Some(self.destination(decision.provider))
    }

    /// The non-family names the active profile's tiers send.
    fn active_target_names(&self) -> Vec<String> {
        let Some(profile) = self.active_profile() else {
            return Vec::new();
        };
        profile
            .tiers
            .iter()
            .filter_map(|(_, tier)| tier.model.clone())
            .filter(|model| !crate::model_map::classify::is_family_name(model))
            .collect()
    }

    fn destination(&self, provider_id: &str) -> Destination {
        let provider = self.provider(provider_id);
        Destination {
            provider: provider_id.to_string(),
            base_url: provider.map(|p| p.base_url.clone()).unwrap_or_default(),
            egress: provider.map(|p| p.egress.clone()),
        }
    }

    pub(crate) fn ensure_local_secret(&mut self) {
        if self.local_secret.is_none() {
            self.local_secret = Some(new_local_secret());
        }
    }

    pub(crate) fn unique_name(&self, wanted: &str, except: Option<&str>) -> String {
        let taken = |name: &str| {
            self.providers.iter().any(|provider| {
                Some(provider.id.as_str()) != except && provider.name.eq_ignore_ascii_case(name)
            })
        };
        let base: String = wanted.chars().take(56).collect();
        if !taken(&base) {
            return base;
        }
        (2..)
            .map(|n| format!("{base} ({n})"))
            .find(|name| !taken(name))
            .expect("an unused name")
    }

    fn profile_name_taken(&self, name: &str) -> bool {
        self.profiles
            .iter()
            .any(|profile| profile.name.eq_ignore_ascii_case(name))
    }

    /// Adds a provider and a single-provider profile with the same name and
    /// source; returns the profile id.
    pub(crate) fn add_provider_with_profile(&mut self, provider: Provider) -> String {
        let mut name = provider.name.clone();
        if self.profile_name_taken(&name) {
            name = (2..)
                .map(|n| format!("{} ({n})", provider.name))
                .find(|name| !self.profile_name_taken(name))
                .expect("an unused name");
        }
        let profile = Profile {
            id: random_hex_id("c_"),
            name,
            passthrough: true,
            tiers: Tiers::single(&provider.id),
            source: provider.source.clone(),
        };
        let id = profile.id.clone();
        self.providers.push(provider);
        self.profiles.push(profile);
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_provider(
        &self,
        name: &str,
        template: Template,
        base_url: &str,
        credential: &str,
        auth_style: AuthStyle,
        egress: EgressSetting,
        source: Source,
    ) -> Provider {
        let at = now();
        Provider {
            id: random_hex_id("p_"),
            name: self.unique_name(name, None),
            protocol: "anthropic".to_string(),
            template,
            base_url: base_url.to_string(),
            credential: Secret::new(credential),
            auth_style,
            egress,
            source,
            created_at: at.clone(),
            updated_at: at,
        }
    }

    /// Recreates the single-provider profile of a one-click slot if it was
    /// deleted; returns its id.
    pub(crate) fn slot_profile(&mut self, provider_id: &str) -> String {
        let provider = self.provider(provider_id).expect("provider exists").clone();
        if let Some(profile) = self.profiles.iter().find(|profile| {
            profile.tiers.default.provider == provider_id && profile.source == provider.source
        }) {
            return profile.id.clone();
        }
        let mut name = provider.name.clone();
        if self.profile_name_taken(&name) {
            name = (2..)
                .map(|n| format!("{} ({n})", provider.name))
                .find(|name| !self.profile_name_taken(name))
                .expect("an unused name");
        }
        let profile = Profile {
            id: random_hex_id("c_"),
            name,
            passthrough: true,
            tiers: Tiers::single(&provider.id),
            source: provider.source.clone(),
        };
        let id = profile.id.clone();
        self.profiles.push(profile);
        id
    }

    fn credential_digest_counts(&self) -> HashMap<[u8; 32], usize> {
        let mut counts = HashMap::new();
        for provider in &self.providers {
            *counts
                .entry(sha256_bytes(provider.credential.expose().as_bytes()))
                .or_insert(0) += 1;
        }
        counts
    }

    /// Valid, unambiguous grants: digest → the grant's own provider id.
    /// Independent of the order of providers and grants.
    pub(crate) fn unambiguous_grants(&self) -> Vec<([u8; 32], &str)> {
        let counts = self.credential_digest_counts();
        let mut grants: Vec<([u8; 32], &str)> = Vec::new();
        for grant in &self.legacy_grants {
            let Some(provider) = self.provider(&grant.provider) else {
                continue;
            };
            let digest = sha256_bytes(provider.credential.expose().as_bytes());
            if hex(&digest) != grant.credential_sha256 || counts.get(&digest) != Some(&1) {
                continue;
            }
            grants.push((digest, provider.id.as_str()));
        }
        let mut seen: HashMap<[u8; 32], usize> = HashMap::new();
        for (digest, _) in &grants {
            *seen.entry(*digest).or_insert(0) += 1;
        }
        grants.retain(|(digest, _)| seen.get(digest) == Some(&1));
        grants
    }

    /// Adds a legacy grant for `provider_id`'s current credential unless
    /// another provider uses the same key (a warning is returned then).
    pub(crate) fn grant(&mut self, provider_id: &str, reason: &str) -> Option<String> {
        self.legacy_grants
            .retain(|grant| grant.provider != provider_id);
        let provider = self.provider(provider_id)?;
        let digest = sha256_bytes(provider.credential.expose().as_bytes());
        if let Some(other) = self.providers.iter().find(|other| {
            other.id != provider_id && sha256_bytes(other.credential.expose().as_bytes()) == digest
        }) {
            return Some(ambiguous_grant_warning(&other.name));
        }
        let grant = LegacyGrant {
            provider: provider_id.to_string(),
            credential_sha256: hex(&digest),
            created_at: now(),
            reason: reason.to_string(),
        };
        self.legacy_grants.push(grant);
        None
    }

    /// Drops grants that are stale (key changed, provider deleted) or
    /// ambiguous (another provider uses the key); warnings for the latter.
    pub(crate) fn drop_invalid_grants(&mut self) -> Vec<String> {
        let counts = self.credential_digest_counts();
        let mut warnings = Vec::new();
        let providers = self.providers.clone();
        self.legacy_grants.retain(|grant| {
            let Some(provider) = providers.iter().find(|p| p.id == grant.provider) else {
                return false;
            };
            let digest = sha256_bytes(provider.credential.expose().as_bytes());
            if hex(&digest) != grant.credential_sha256 {
                return false;
            }
            if counts.get(&digest).copied().unwrap_or(0) > 1 {
                if let Some(other) = providers.iter().find(|other| {
                    other.id != provider.id
                        && sha256_bytes(other.credential.expose().as_bytes()) == digest
                }) {
                    warnings.push(ambiguous_grant_warning(&other.name));
                }
                return false;
            }
            true
        });
        warnings
    }

    pub(crate) fn validate(&self, listen: Option<SocketAddr>) -> Result<()> {
        if !matches!(self.schema, SCHEMA_V1 | SCHEMA_V2) {
            bail!("unsupported schema");
        }
        match Uuid::parse_str(&self.store_id) {
            Ok(id) if id.get_version_num() == 4 && id.to_string() == self.store_id => {}
            _ => bail!("store_id is not a UUID v4"),
        }
        if self.revision < 1 {
            bail!("revision must be at least 1");
        }
        if let Some(secret) = &self.local_secret {
            if !local_secret::is_own(secret.expose()) {
                bail!("local_secret has an invalid shape");
            }
        } else if !self.providers.is_empty() || self.active.claude.is_some() {
            bail!("providers exist without a local_secret");
        }
        if let Some(digest) = &self.rotated_from
            && (digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || self.local_secret.is_none())
        {
            bail!("rotated_from has an invalid shape");
        }
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        let mut slots = HashSet::new();
        // Messages name entries by position, never by a value from the file.
        for (index, provider) in self.providers.iter().enumerate() {
            let id = &provider.id;
            let label = format!("providers[{index}]");
            if !is_hex_id(id, "p_") || !ids.insert(id.clone()) {
                bail!("{label}: id is invalid or duplicated");
            }
            if !valid_name(&provider.name) || !names.insert(provider.name.to_lowercase()) {
                bail!("{label}: invalid or duplicated name");
            }
            if provider.protocol != "anthropic" {
                bail!("{label}: unsupported protocol");
            }
            let official = provider.template == Template::Official;
            if official != (provider.auth_style == AuthStyle::SetupToken) {
                bail!("{label}: only the official template uses setup_token auth");
            }
            if official && provider.base_url != OFFICIAL_BASE_URL {
                bail!("{label}: the official template uses {OFFICIAL_BASE_URL}");
            }
            if normalize_base_url(&provider.base_url).ok().as_deref()
                != Some(provider.base_url.as_str())
            {
                bail!("{label}: base_url is not normalized");
            }
            let credential = provider.credential.expose();
            // A credential that is a local secret (the current one
            // included) is not refused here: one bad record must not make
            // the whole store unusable. Writers
            // refuse it (`provider_tx::check_key`, init, migration, import);
            // a saved one is refused where it would be sent
            // (`local_proxy::forward_to_provider`, the management page's
            // probes) and reported by `doctor`.
            if validate_api_key(credential).is_err()
                || credential.trim() != credential
                || credential.len() > MAX_CREDENTIAL_BYTES
            {
                bail!("{label}: invalid credential");
            }
            provider
                .egress
                .validate(listen)
                .with_context(|| label.clone())?;
            provider.source.validate()?;
            if let Some(slot) = provider.source.slot()
                && (official || slot != provider.base_url || !slots.insert(slot.to_string()))
            {
                bail!("{label}: invalid one-click slot");
            }
            if official && provider.source.kind != "manual" {
                bail!("{label}: official providers are manual");
            }
        }
        let mut profile_ids = HashSet::new();
        let mut profile_names = HashSet::new();
        let mut profile_slots = HashSet::new();
        for (index, profile) in self.profiles.iter().enumerate() {
            let id = &profile.id;
            let label = format!("profiles[{index}]");
            if !is_hex_id(id, "c_") || !profile_ids.insert(id.clone()) {
                bail!("{label}: id is invalid or duplicated");
            }
            if !valid_name(&profile.name) || !profile_names.insert(profile.name.to_lowercase()) {
                bail!("{label}: invalid or duplicated name");
            }
            let Some(provider) = self.provider(&profile.tiers.default.provider) else {
                bail!("{label}: names a missing provider");
            };
            if profile
                .tiers
                .iter()
                .any(|(_, tier)| self.provider(&tier.provider).is_none())
            {
                bail!("{label}: a tier names a missing provider");
            }
            if let Err(error) = crate::model_map::decide::check_profile(&profile.mapping()) {
                bail!("{label}: {error}");
            }
            profile.source.validate()?;
            if let Some(slot) = profile.source.slot()
                && (slot != provider.base_url || !profile_slots.insert(slot.to_string()))
            {
                bail!("{label}: invalid one-click slot");
            }
        }
        if let Some(active) = &self.active.claude
            && self.profile(active).is_none()
        {
            bail!("the active profile does not exist");
        }
        let mut granted = HashSet::new();
        let mut digests = HashSet::new();
        for grant in &self.legacy_grants {
            if self.provider(&grant.provider).is_none() || !granted.insert(&grant.provider) {
                bail!("legacy grant for a missing or repeated provider");
            }
            if grant.credential_sha256.len() != 64
                || !grant
                    .credential_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || !digests.insert(&grant.credential_sha256)
            {
                bail!("legacy grant digest is invalid or repeated");
            }
            if !matches!(grant.reason.as_str(), "migration" | "import") {
                bail!("legacy grant reason is invalid");
            }
        }
        Ok(())
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// A provider by exact id or unique case-insensitive name.
    pub(crate) fn find_provider(&self, reference: &str) -> Result<&Provider, Vec<String>> {
        find(&self.providers, reference, |p| (&p.id, &p.name))
    }

    pub(crate) fn find_profile(&self, reference: &str) -> Result<&Profile, Vec<String>> {
        find(&self.profiles, reference, |p| (&p.id, &p.name))
    }
}

fn find<'a, T>(
    items: &'a [T],
    reference: &str,
    key: impl Fn(&T) -> (&String, &String),
) -> Result<&'a T, Vec<String>> {
    if let Some(item) = items.iter().find(|item| key(item).0 == reference) {
        return Ok(item);
    }
    let matching: Vec<&T> = items
        .iter()
        .filter(|item| key(item).1.eq_ignore_ascii_case(reference))
        .collect();
    match matching.as_slice() {
        [item] => Ok(item),
        items => Err(items.iter().map(|item| key(item).0.clone()).collect()),
    }
}

pub(crate) fn ambiguous_grant_warning(other: &str) -> String {
    format!(
        "the old session key is also used by {other}; sessions started before the upgrade must be restarted"
    )
}

// ------------------------------------------------------------------ Paths and loading

pub(crate) struct StorePaths {
    pub(crate) dir: PathBuf,
    pub(crate) store: PathBuf,
    pub(crate) lock: PathBuf,
    pub(crate) journal: PathBuf,
    pub(crate) config: PathBuf,
}

impl StorePaths {
    pub(crate) fn for_dir(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            store: dir.join(STORE_FILE),
            lock: dir.join(LOCK_FILE),
            journal: dir.join(JOURNAL_FILE),
            config: dir.join(CONFIG_FILENAME.get()),
        }
    }

    pub(crate) fn current() -> Result<Self> {
        Ok(Self::for_dir(&app_config_dir()?))
    }
}

/// The store of one environment together with that environment: built once
/// by the caller and passed through a whole transaction (startup, locks,
/// recovery, migration, import, commit, the settings step and the poller),
/// so every step reads the same environment's files. Derefs to its paths.
pub(crate) struct StoreCtx {
    pub(crate) paths: StorePaths,
    env: Arc<EnvContext>,
}

impl std::ops::Deref for StoreCtx {
    type Target = StorePaths;

    fn deref(&self) -> &StorePaths {
        &self.paths
    }
}

impl StoreCtx {
    /// The store in `env`'s program directory.
    pub(crate) fn new(env: Arc<EnvContext>) -> Result<Self> {
        Ok(Self {
            paths: env.store_paths()?,
            env,
        })
    }

    /// The store of this process's environment (the CLI commands).
    pub(crate) fn current() -> Result<Self> {
        Self::new(EnvContext::process())
    }

    /// `paths` (already resolved by the caller) of `env`.
    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
    pub(crate) fn at(env: Arc<EnvContext>, paths: StorePaths) -> Self {
        Self { paths, env }
    }

    /// `dir` as the store of this process's environment.
    #[cfg(test)]
    pub(crate) fn for_dir(dir: &Path) -> Self {
        Self::at(EnvContext::process(), StorePaths::for_dir(dir))
    }

    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
    pub(crate) fn env(&self) -> &Arc<EnvContext> {
        &self.env
    }

    /// The Claude settings this environment manages (see [`claude_paths`]).
    pub(crate) fn claude_paths(&self) -> Result<ClaudeConfigPaths> {
        self.env.claude_paths()
    }
}

pub(crate) enum Loaded {
    Missing,
    Unreadable(String),
    FutureSchema(u64),
    Corrupt(String),
    Ok(Box<Store>, String),
}

impl Loaded {
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::Missing => "missing".to_string(),
            Self::Unreadable(reason) => format!("unreadable: {reason}"),
            Self::FutureSchema(schema) => format!("future_schema: {schema}"),
            Self::Corrupt(reason) => format!("corrupt: {reason}"),
            Self::Ok(store, _) => format!("ok (revision {})", store.revision),
        }
    }

    pub(crate) fn store(&self) -> Option<(&Store, &str)> {
        match self {
            Self::Ok(store, digest) => Some((store, digest)),
            _ => None,
        }
    }

    /// The reason a non-Ok, non-missing store is broken.
    pub(crate) fn broken_reason(&self) -> Option<String> {
        match self {
            Self::Unreadable(reason) => Some(format!("unreadable: {reason}")),
            Self::FutureSchema(_) => Some("future_schema".to_string()),
            Self::Corrupt(reason) => Some(format!("corrupt: {reason}")),
            _ => None,
        }
    }
}

pub(crate) fn load(path: &Path, listen: Option<SocketAddr>) -> Loaded {
    load_with(path, listen, private_file::Repair::Fix)
}

/// [`load`] that never changes a permission (uninstall's discovery and
/// plan, which must leave everything as it was before the confirmation).
pub(crate) fn inspect(path: &Path, listen: Option<SocketAddr>) -> Loaded {
    load_with(path, listen, private_file::Repair::Inspect)
}

fn load_with(path: &Path, listen: Option<SocketAddr>, repair: private_file::Repair) -> Loaded {
    if let Some(directory) = path.parent()
        && let Err(error) = private_file::check_directory_with(directory, repair)
    {
        return Loaded::Unreadable(format!("untrusted_directory: {error:#}"));
    }
    match private_file::read_with(path, MAX_STORE_BYTES, repair) {
        private_file::PrivateRead::Missing => Loaded::Missing,
        private_file::PrivateRead::Unreadable(reason) => Loaded::Unreadable(reason),
        private_file::PrivateRead::Bytes { bytes, .. } => classify(&bytes, listen),
    }
}

/// Classifies store bytes (the schema is read before the strict parse).
pub(crate) fn classify(bytes: &[u8], listen: Option<SocketAddr>) -> Loaded {
    if bytes.len() > MAX_STORE_BYTES {
        return Loaded::Corrupt("too_large".to_string());
    }
    let value: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(_) => return Loaded::Corrupt("syntax".to_string()),
    };
    let Some(object) = value.as_object() else {
        return Loaded::Corrupt("not_an_object".to_string());
    };
    match object.get("schema").and_then(Value::as_u64) {
        Some(SCHEMA_V1 | SCHEMA_V2) => {}
        Some(schema) if schema > SCHEMA => return Loaded::FutureSchema(schema),
        _ => return Loaded::Corrupt("schema".to_string()),
    }
    // Strictly from the same bytes, by the declared schema (duplicate and
    // unknown fields are errors; nothing is filled in); the reason never
    // quotes a value from the file. The digest is of exactly these bytes.
    let store = match decode(bytes) {
        Ok(store) => store,
        Err(reason) => return Loaded::Corrupt(reason),
    };
    if let Err(error) = store.validate(listen) {
        return Loaded::Corrupt(format!("invalid: {error:#}"));
    }
    Loaded::Ok(Box::new(store), sha256_hex(bytes))
}

/// Proof that profiles were never enabled in this environment: no store
/// file of any kind, and Claude settings without a local secret.
/// Whether this process knows which environment it serves. A background
/// process for an isolated environment runs with that directory as its
/// home and looks like the default environment; the product-dir record in
/// it tells otherwise, and then no "never enabled" proof (which reads the
/// Claude settings) can be trusted.
pub(crate) fn identity_confirmed(paths: &StoreCtx) -> bool {
    paths.env.isolated()
        || !paths
            .dir
            .join(environment_scope::PRODUCT_DIR_FILENAME)
            .exists()
}

pub(crate) fn never_enabled(paths: &StoreCtx) -> bool {
    if !identity_confirmed(paths) {
        return false;
    }
    let Ok(entries) = fs::read_dir(&paths.dir) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if [STORE_FILE, JOURNAL_FILE, APPLIED_FILE]
            .iter()
            .any(|file| name.starts_with(file))
        {
            return false;
        }
    }
    matches!(settings_local_token(paths), Ok(false))
}

/// Whether the Claude settings token is a local secret of this program (its
/// exact shape); an unreadable settings file is an error ("not proven").
pub(crate) fn settings_local_token(paths: &StoreCtx) -> Result<bool> {
    // A registered environment without Claude: no Claude settings exist to
    // hold one (never the default directory instead).
    if paths.env.claude_not_applicable() {
        return Ok(false);
    }
    settings_has_local_token(&paths.claude_paths()?.settings_path)
}

/// [`settings_local_token`] for a known settings file.
pub(crate) fn settings_has_local_token(settings_path: &Path) -> Result<bool> {
    let settings = match private_file::read_owned(settings_path)? {
        Some(raw) => parse_json_object_bytes(settings_path, &raw)?,
        None => return Ok(false),
    };
    Ok(settings
        .get("env")
        .and_then(|env| env.get("CLAUDE_CODE_OAUTH_TOKEN"))
        .and_then(Value::as_str)
        .is_some_and(local_secret::is_own))
}

/// The Claude settings this environment manages: the recorded directory of
/// an isolated environment (the service does not inherit
/// `CLAUDE_CONFIG_DIR`), else the usual locations.
pub(crate) fn claude_paths() -> Result<ClaudeConfigPaths> {
    #[cfg(test)]
    if let Some(dir) = TEST_CLAUDE_DIR.with(|dir| dir.borrow().clone()) {
        return Ok(claude_dir_paths(dir));
    }
    // An isolated environment's settings are only its recorded directory;
    // never fall back to another profile's settings.
    if environment_scope::isolated() {
        return environment_scope::recorded_product_dir()
            .map(claude_dir_paths)
            .context("this environment's Claude directory is not available");
    }
    resolve_claude_config_paths()
}

fn claude_dir_paths(dir: PathBuf) -> ClaudeConfigPaths {
    ClaudeConfigPaths {
        settings_path: dir.join("settings.json"),
        state_path: dir.join(".claude.json"),
        credentials_path: dir.join(".credentials.json"),
        config_dir: dir,
    }
}

#[cfg(test)]
thread_local! {
    /// Tests: the Claude directory of this thread (no process environment).
    pub(crate) static TEST_CLAUDE_DIR: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

// ------------------------------------------------------------------ Locks

/// `providers.lock`, taken only while the initialization lock is held.
pub(crate) fn lock_providers(paths: &StorePaths) -> Result<fs::File> {
    let file = open_lock(paths)?;
    file.lock().context("failed to lock the provider store")?;
    Ok(file)
}

/// [`lock_providers`] that never changes a permission (the management
/// page; its eligibility check refuses a directory others may write).
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
pub(crate) fn lock_providers_inspect(paths: &StorePaths) -> Result<fs::File> {
    private_file::check_directory_with(&paths.dir, private_file::Repair::Inspect)?;
    private_file::create_dir_all(&paths.dir)?;
    private_file::check_directory_with(&paths.dir, private_file::Repair::Inspect)?;
    let file = private_file::open_lock(&paths.lock)?;
    file.lock().context("failed to lock the provider store")?;
    Ok(file)
}

/// The lock file, in a directory of this user only, never through a link.
/// Every store write takes it: this program's own directories are created
/// 0700 and narrowed to 0700 here (Unix).
fn open_lock(paths: &StorePaths) -> Result<fs::File> {
    private_file::check_directory(&paths.dir)?;
    private_file::create_dir_all(&paths.dir)?;
    private_file::check_directory(&paths.dir)?;
    narrow_own_directories(&paths.dir);
    private_file::open_lock(&paths.lock)
}

/// Removes group and other access from the store's directory when it is
/// this program's default one: `<home>/<program dir>` itself, or an
/// environment in its `environments` (then also `environments` and the
/// program directory). A directory placed elsewhere (the home variable,
/// `--instance-dir`) may be shared with something else and is skipped.
/// Never a precondition of the write: every failure (the layout, a
/// directory that cannot be opened, inspected or changed) is a warning
/// naming the directory, and the write goes on.
pub(crate) fn narrow_own_directories(dir: &Path) {
    let warnings = match crate::home_dir() {
        Some(home) => narrow_own_directories_in(&home, dir),
        None => vec![format!(
            "{} keeps its permissions: the home directory is unknown",
            dir.display()
        )],
    };
    for warning in warnings {
        svc_log!("warning: {warning}");
    }
}

/// [`narrow_own_directories`] against `home`; the warnings it would print.
/// Paths are compared with their parents resolved (a link above the home
/// or the program directory, such as macOS `/var`), the last component as
/// it is (a program directory that is itself a link is never followed).
fn narrow_own_directories_in(home: &Path, dir: &Path) -> Vec<String> {
    let resolve_parent = |path: &Path| -> Result<PathBuf> {
        let parent = path.parent().context("no parent directory")?;
        let name = path.file_name().context("no file name")?;
        Ok(fs::canonicalize(parent)?.join(name))
    };
    let layout = (|| -> Result<(PathBuf, PathBuf)> {
        Ok((
            fs::canonicalize(home)?.join(BRAND.home_dir_name),
            resolve_parent(dir)?,
        ))
    })();
    let (root, dir) = match layout {
        Ok(layout) => layout,
        Err(error) => {
            return vec![format!(
                "{} keeps its permissions: its location could not be resolved ({error:#})",
                dir.display()
            )];
        }
    };
    let environments = root.join("environments");
    let dirs = if dir == root {
        vec![root]
    } else if dir.parent() == Some(environments.as_path()) {
        vec![dir, environments, root]
    } else {
        return Vec::new();
    };
    dirs.iter()
        .filter_map(|dir| private_file::narrow_own_directory(dir).err())
        .map(|error| format!("{error:#}"))
        .collect()
}

/// Both locks (initialization first), each retried every 100 ms for at
/// most 2 s; `None` when either stays busy.
pub(crate) fn try_lock_bounded(paths: &StoreCtx) -> Result<Option<(fs::File, fs::File)>> {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let initialization = loop {
        if let Some(lock) = paths.env.try_lock_initialization()? {
            break lock;
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let providers = open_lock(paths)?;
    loop {
        match providers.try_lock() {
            Ok(()) => return Ok(Some((initialization, providers))),
            Err(fs::TryLockError::WouldBlock) => {}
            Err(fs::TryLockError::Error(error)) => {
                return Err(error).context("failed to lock the provider store");
            }
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ------------------------------------------------------------------ Receipt and trusted floor

/// Largest receipt read (it holds ids and digests only).
const MAX_RECEIPT_BYTES: usize = 64 * 1024;

/// A store identity: `(store_id, revision, sha256 of its bytes)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Trusted {
    pub(crate) store_id: String,
    pub(crate) revision: u64,
    pub(crate) store_sha256: String,
    /// SHA-256 (hex) of the local secret that store carried.
    pub(crate) secret_sha256: Option<String>,
}

impl Trusted {
    pub(crate) fn of(store: &Store, digest: &str) -> Self {
        Self {
            store_id: store.store_id.clone(),
            revision: store.revision,
            store_sha256: digest.to_string(),
            secret_sha256: store.local_secret.as_ref().map(secret_digest),
        }
    }

    pub(crate) fn adopted_from(&self) -> AdoptedFrom {
        AdoptedFrom {
            store_id: self.store_id.clone(),
            revision: self.revision,
            digest: self.store_sha256.clone(),
        }
    }
}

/// What the proxy applies (`applied` in the receipt and the state path).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AppliedBlock {
    pub(crate) store_id: Option<String>,
    pub(crate) revision: u64,
    pub(crate) store_sha256: Option<String>,
    pub(crate) active_profile: Option<String>,
    pub(crate) status: String,
}

/// The latest store the proxy refused to apply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RefusedBlock {
    pub(crate) store_id: Option<String>,
    pub(crate) revision: Option<u64>,
    pub(crate) store_sha256: Option<String>,
    pub(crate) reason: String,
}

/// `providers.applied.json`: written by the process that bound the
/// listener (and, for a rebuilt or adopted store, the new floor by the CLI
/// that committed it). The same document is served on the authenticated
/// local-only state path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    pub(crate) schema: u64,
    pub(crate) run_id: String,
    pub(crate) pid: u32,
    pub(crate) listen: String,
    pub(crate) user: String,
    pub(crate) applied: AppliedBlock,
    pub(crate) trusted: Option<Trusted>,
    pub(crate) last_refused: Option<RefusedBlock>,
    pub(crate) pending_journal: bool,
    pub(crate) written_at: String,
}

impl Receipt {
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        if value.get("schema").and_then(Value::as_u64) != Some(1) {
            return None;
        }
        serde_json::from_value(value).ok()
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// What the authenticated local-only state path serves: only what the
/// CLI decides on (the run, the user it runs as, the applied store and the
/// last refusal). No pid, no secret digest, no journal details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StateResponse {
    pub(crate) schema: u64,
    pub(crate) run_id: String,
    pub(crate) user: String,
    pub(crate) applied: AppliedBlock,
    pub(crate) last_refused: Option<RefusedBlock>,
}

impl StateResponse {
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        if value.get("schema").and_then(Value::as_u64) != Some(1) {
            return None;
        }
        serde_json::from_value(value).ok()
    }
}

/// The version of [`Capabilities`].
pub(crate) const CAPABILITIES_VERSION: u64 = 1;

/// What the authenticated local-only capabilities path serves (§2.4): a
/// document with its own version, so the receipt and the state response
/// keep schema 1. A writer about to save the first schema 2 store asks it
/// first; a proxy that does not answer it (204) has not declared that it
/// reads schema 2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Capabilities {
    pub(crate) capabilities: u64,
    pub(crate) store_schemas: Vec<u64>,
    pub(crate) user: String,
    pub(crate) run_id: String,
}

impl Capabilities {
    /// `Err` with a reason for another version or a malformed document.
    pub(crate) fn parse(bytes: &[u8]) -> std::result::Result<Self, &'static str> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| "malformed")?;
        match value.get("capabilities").and_then(Value::as_u64) {
            Some(CAPABILITIES_VERSION) => {}
            Some(_) => return Err("unknown_version"),
            None => return Err("malformed"),
        }
        serde_json::from_slice(bytes).map_err(|_| "malformed")
    }
}

/// This process's user, as the receipt records it (`uid:<n>`; Windows
/// reports `unknown` until its identity check lands).
pub(crate) fn current_user() -> String {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        format!("uid:{}", unsafe { libc::geteuid() })
    }
    #[cfg(not(unix))]
    {
        "unknown".to_string()
    }
}

pub(crate) fn receipt_path(paths: &StorePaths) -> PathBuf {
    paths.dir.join(APPLIED_FILE)
}

/// The receipt on disk: `Ok(None)` when missing, `Err` when present but
/// unreadable or invalid.
pub(crate) fn read_receipt(paths: &StorePaths) -> Result<Option<Receipt>> {
    read_receipt_with(paths, private_file::Repair::Fix)
}

/// [`read_receipt`]; with `Repair::Inspect` nothing is changed (the local
/// management page reads without repairing).
pub(crate) fn read_receipt_with(
    paths: &StorePaths,
    repair: private_file::Repair,
) -> Result<Option<Receipt>> {
    match private_file::read_with(&receipt_path(paths), MAX_RECEIPT_BYTES, repair) {
        private_file::PrivateRead::Missing => Ok(None),
        private_file::PrivateRead::Unreadable(reason) => {
            bail!("{APPLIED_FILE} is unreadable ({reason})")
        }
        private_file::PrivateRead::Bytes { bytes, .. } => Receipt::parse(&bytes)
            .map(Some)
            .with_context(|| format!("{APPLIED_FILE} is not a valid receipt")),
    }
}

/// The trusted floor recorded on disk (`None` when there is none, or with
/// a warning when the receipt cannot be read).
pub(crate) fn read_floor(paths: &StorePaths) -> Option<Trusted> {
    match read_receipt(paths) {
        Ok(receipt) => receipt.and_then(|receipt| receipt.trusted),
        Err(error) => {
            svc_log!("warning: {error:#}; restored-store detection uses the settings only");
            None
        }
    }
}

/// SHA-256 (hex, as in the receipt's `secret_sha256`) of a local secret.
pub(crate) fn secret_digest(secret: &Secret) -> String {
    sha256_hex(secret.expose().as_bytes())
}

/// The settings token's SHA-256 (hex, as [`secret_digest`]) when it is a
/// local secret of this program (its exact shape).
pub(crate) fn settings_secret_sha256(settings_path: &Path) -> Option<String> {
    let raw = private_file::read_owned(settings_path).ok()??;
    let settings = parse_json_object_bytes(settings_path, &raw).ok()?;
    let token = settings
        .get("env")?
        .get("CLAUDE_CODE_OAUTH_TOKEN")?
        .as_str()?;
    local_secret::is_own(token).then(|| sha256_hex(token.as_bytes()))
}

/// A store on disk compared with the trusted floor (§2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FloorCheck {
    /// No floor, the floor itself, a later revision of it, or a store
    /// adopted from it.
    Accept,
    Restored(&'static str),
}

/// §2.5: same id and a lower revision, the same revision with other bytes,
/// or another store id (unless it was adopted from this floor) is refused.
/// Without a floor, a settings token with the local prefix that is not
/// this store's secret marks a replaced store.
pub(crate) fn check_floor(
    store: &Store,
    digest: &str,
    floor: Option<&Trusted>,
    settings_secret: Option<&str>,
) -> FloorCheck {
    let Some(floor) = floor else {
        let store_secret = store.local_secret.as_ref().map(secret_digest);
        return match settings_secret {
            Some(settings) if store_secret.as_deref() != Some(settings) => {
                FloorCheck::Restored("store_replaced")
            }
            _ => FloorCheck::Accept,
        };
    };
    if store.store_id != floor.store_id {
        return if store
            .adopted_from
            .as_ref()
            .is_some_and(|adopted| *adopted == floor.adopted_from())
        {
            FloorCheck::Accept
        } else {
            FloorCheck::Restored("store_replaced")
        };
    }
    match store.revision.cmp(&floor.revision) {
        std::cmp::Ordering::Greater => FloorCheck::Accept,
        std::cmp::Ordering::Less => FloorCheck::Restored("revision_regressed"),
        std::cmp::Ordering::Equal if digest == floor.store_sha256 => FloorCheck::Accept,
        std::cmp::Ordering::Equal => FloorCheck::Restored("digest_conflict"),
    }
}

/// The writer-side check: the recorded floor, else the settings token.
pub(crate) fn restored_kind(paths: &StoreCtx, store: &Store, digest: &str) -> Option<&'static str> {
    let settings = paths
        .claude_paths()
        .ok()
        .and_then(|claude| settings_secret_sha256(&claude.settings_path));
    match check_floor(
        store,
        digest,
        read_floor(paths).as_ref(),
        settings.as_deref(),
    ) {
        FloorCheck::Accept => None,
        FloorCheck::Restored(kind) => Some(kind),
    }
}

/// The message writers print for a restored store (`init` never adopts).
pub(crate) fn restored_message(kind: &str) -> String {
    format!(
        "providers.json looks restored from a backup ({kind}); run `{} profile use <name> --adopt-restored` to use it",
        bin()
    )
}

// ------------------------------------------------------------------ Journal

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Op {
    Init,
    Create,
    Switch,
    ProviderAdd,
    ProviderRm,
    Import,
    CodexInit,
    AntigravityInit,
    GrokInit,
    UpstreamProxy,
    /// `profile use --adopt-restored`.
    Adopt,
    /// `rotate-secret`: a new local secret, nothing else.
    RotateSecret,
}

impl Op {
    fn name(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Create => "create",
            Self::Switch => "switch",
            Self::ProviderAdd => "provider_add",
            Self::ProviderRm => "provider_rm",
            Self::Import => "import",
            Self::CodexInit => "codex_init",
            Self::AntigravityInit => "antigravity_init",
            Self::GrokInit => "grok_init",
            Self::UpstreamProxy => "upstream_proxy",
            Self::Adopt => "adopt",
            Self::RotateSecret => "rotate_secret",
        }
    }

    fn config_only(self) -> bool {
        matches!(
            self,
            Self::CodexInit | Self::AntigravityInit | Self::GrokInit | Self::UpstreamProxy
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SettingsStep {
    None,
    WriteLocalSecret,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: u64,
    op: Op,
    store_id: String,
    from_revision: u64,
    target_revision: u64,
    from_store_sha256: Option<String>,
    target_store_sha256: String,
    config_prev_sha256: Option<String>,
    config_target: Option<Value>,
    settings_step: SettingsStep,
    /// The Claude settings file the settings step targets (bound to this
    /// operation; recovery never writes another one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settings_path: Option<String>,
    started_at: String,
    pid: u32,
}

/// The exact bytes this version writes for a config (as `write_json_object`).
pub(crate) fn config_bytes(config: &AppConfig) -> Result<Vec<u8>> {
    let value = serde_json::to_value(config)?;
    let mut bytes = serde_json::to_vec_pretty(&value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn config_value_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Digest of a file this user owns (`config.json`; another owner is
/// refused with the manual fix).
fn file_digest(path: &Path) -> Result<Option<String>> {
    Ok(crate::read_owned_config(path)?.map(|bytes| sha256_hex(&bytes)))
}

/// A JSON object from a file this user owns (empty when missing).
fn load_owned_json_object(path: &Path) -> Result<Map<String, Value>> {
    match private_file::read_owned(path)? {
        Some(raw) => parse_json_object_bytes(path, &raw),
        None => Ok(Map::new()),
    }
}

/// Crash points for the recovery tests: the commit stops (as if killed)
/// right after the named step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Journal,
    Store,
    Config,
    SettingsFile,
    Settings,
    /// The reconcile marker is written, the journal not yet moved aside.
    Reconcile,
}

thread_local! {
    static CRASH_AFTER: Cell<Option<Step>> = const { Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn crash_after(step: Option<Step>) {
    CRASH_AFTER.with(|cell| cell.set(step));
}

pub(crate) fn crash_point(step: Step) -> Result<()> {
    if CRASH_AFTER.with(Cell::get) == Some(step) {
        bail!("simulated crash after {step:?}");
    }
    Ok(())
}

/// What a commit saved. The applied-state check (a later change) waits on
/// exactly `(store_id, revision, digest)`.
pub(crate) struct CommitOutcome {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) store_id: String,
    pub(crate) revision: u64,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) digest: String,
    pub(crate) warnings: Vec<String>,
    /// Why the settings step did not run (R4), if it did not.
    pub(crate) settings_error: Option<String>,
}

/// Commits `next` (the caller holds both locks and ran `recover`).
/// `current` is the store on disk (`None` when missing or being rebuilt).
pub(crate) fn commit(
    paths: &StoreCtx,
    current: Option<(&Store, &str)>,
    op: Op,
    next: Store,
    config_target: Option<&AppConfig>,
    settings_step: SettingsStep,
    listen: Option<SocketAddr>,
) -> Result<CommitOutcome> {
    commit_with(
        paths,
        current,
        op,
        next,
        config_target,
        settings_step,
        listen,
        FloorRead::Repair,
    )
}

/// How a commit reads the trusted floor (the receipt).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FloorRead {
    /// As every CLI writer: permissions repaired, an unreadable receipt
    /// warned about and treated as no floor.
    Repair,
    /// The management page: nothing changed, an unreadable receipt is an
    /// error (a repair state).
    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
    Inspect,
}

/// [`commit`] with the floor read by `floor_read`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_with(
    paths: &StoreCtx,
    current: Option<(&Store, &str)>,
    op: Op,
    mut next: Store,
    config_target: Option<&AppConfig>,
    settings_step: SettingsStep,
    listen: Option<SocketAddr>,
    floor_read: FloorRead,
) -> Result<CommitOutcome> {
    let read_floor = |paths: &StorePaths| -> Result<Option<Trusted>> {
        match floor_read {
            FloorRead::Repair => Ok(read_floor(paths)),
            FloorRead::Inspect => Ok(read_receipt_with(paths, private_file::Repair::Inspect)?
                .and_then(|receipt| receipt.trusted)),
        }
    };
    let warnings = next.drop_invalid_grants();
    // §2.5: a store that looks restored is never healed by an ordinary
    // commit, and the local secret never changes behind the floor.
    if let Some((store, digest)) = current
        && op != Op::Adopt
    {
        let restored = match floor_read {
            FloorRead::Repair => restored_kind(paths, store, digest),
            FloorRead::Inspect => {
                let settings = paths
                    .claude_paths()
                    .ok()
                    .and_then(|claude| settings_secret_sha256(&claude.settings_path));
                match check_floor(
                    store,
                    digest,
                    read_floor(paths)?.as_ref(),
                    settings.as_deref(),
                ) {
                    FloorCheck::Accept => None,
                    FloorCheck::Restored(kind) => Some(kind),
                }
            }
        };
        if let Some(kind) = restored {
            bail!(restored_message(kind));
        }
        // The secret never changes in an ordinary commit (only `rotate-secret`
        // replaces it, on a store trusted as below). The store's own
        // secret is trusted when the floor names it, or when the store
        // records an adoption (`--adopt-restored` issued it; the floor
        // follows once the proxy confirms the store).
        let current_secret = store.local_secret.as_ref().map(secret_digest);
        let next_secret = next.local_secret.as_ref().map(secret_digest);
        if op != Op::RotateSecret && current_secret.is_some() && next_secret != current_secret {
            bail!("refusing to change the local secret of a trusted store");
        }
        // A secret other than the floor's is trusted only through an
        // adoption recorded from exactly this floor (store id, revision and
        // digest); any other `adopted_from` is not evidence.
        if let Some(floor) = read_floor(paths)?
            && floor.store_id == store.store_id
            && let Some(expected) = &floor.secret_sha256
            && current_secret.as_ref() != Some(expected)
            && store.adopted_from.as_ref() != Some(&floor.adopted_from())
        {
            bail!(
                "the local secret of providers.json is not the trusted one; run `{bin} init …` or `{bin} profile use <name> --adopt-restored`",
                bin = bin()
            );
        }
    }
    // Written by the commit that adopts a store (`--adopt-restored`, or init
    // rebuilding a missing or corrupt one). An ordinary commit keeps it
    // until the floor on disk names this store (the proxy confirmed it):
    // the proxy accepts a store of another id only through it.
    // `rotate-secret` sets it like an adoption (its new secret is trusted
    // from the floor until the proxy confirms it).
    if !(matches!(op, Op::Adopt | Op::RotateSecret) || (op == Op::Init && current.is_none())) {
        let floor = match current {
            Some(_) => read_floor(paths)?,
            None => None,
        };
        next.adopted_from = current.and_then(|(store, _)| {
            // Confirmed: the floor names this store with its secret (an
            // adoption of the same id that issued a new secret is not
            // confirmed by a floor that still names the old one).
            let confirmed = floor.as_ref().is_some_and(|floor| {
                floor.store_id == store.store_id
                    && floor.secret_sha256 == store.local_secret.as_ref().map(secret_digest)
            });
            if confirmed {
                None
            } else {
                store.adopted_from.clone()
            }
        });
    }
    // Only a rotation sets the replaced secret's digest; ordinary commits
    // keep the current one, an adoption or a new store has none. A rotation
    // is a store write only: its settings write follows separately
    // (`complete_rotation`), its pending state derived, never journaled.
    next.rotated_from = match op {
        Op::RotateSecret => {
            if settings_step != SettingsStep::None {
                bail!("rotate-secret writes the settings after its commit");
            }
            Some(
                current
                    .and_then(|(store, _)| store.local_secret.as_ref().map(secret_digest))
                    .context("rotate-secret needs a store with a local secret")?,
            )
        }
        Op::Adopt => None,
        _ => current.and_then(|(store, _)| store.rotated_from.clone()),
    };
    let base = current.map(|(store, _)| store.revision).unwrap_or(0);
    // An adopted store continues above the floor's revision (the caller
    // puts it in `next.revision`).
    let base = if op == Op::Adopt {
        base.max(next.revision)
    } else {
        base
    };
    next.revision = base
        .checked_add(1)
        .context("the store revision cannot advance any further")?;
    if let Some(projection) = next.projection() {
        next.last_projection.claude = Some(Projection {
            base_url: projection.base_url,
            api_key: Secret::new(projection.api_key),
        });
    }
    next.validate(listen)
        .context("refusing to save an invalid provider store")?;
    let store_bytes = next.to_bytes()?;
    if store_bytes.len() > MAX_STORE_BYTES {
        bail!("the provider store would exceed 1 MiB; remove providers first");
    }
    let target_digest = sha256_hex(&store_bytes);
    let config_target_value = config_target.map(serde_json::to_value).transpose()?;
    let journal = Journal {
        schema: 1,
        op,
        store_id: next.store_id.clone(),
        from_revision: current.map(|(store, _)| store.revision).unwrap_or(0),
        target_revision: next.revision,
        from_store_sha256: current.map(|(_, digest)| digest.to_string()),
        target_store_sha256: target_digest.clone(),
        config_prev_sha256: file_digest(&paths.config)?,
        config_target: config_target_value.clone(),
        settings_step,
        settings_path: match settings_step {
            SettingsStep::WriteLocalSecret => Some(
                paths
                    .claude_paths()?
                    .settings_path
                    .to_string_lossy()
                    .into_owned(),
            ),
            SettingsStep::None => None,
        },
        started_at: now(),
        pid: std::process::id(),
    };
    let mut journal_bytes = serde_json::to_vec_pretty(&journal)?;
    journal_bytes.push(b'\n');
    // A change is committed (every writer, the management page included):
    // this program's own directories lose group/other access (Unix).
    narrow_own_directories(&paths.dir);
    private_file::write(&paths.journal, &journal_bytes)?;
    let interrupted = |error: anyhow::Error| {
        error.context("nothing was rolled back; the next command will finish or undo it")
    };
    crash_point(Step::Journal)?;
    private_file::write(&paths.store, &store_bytes).map_err(interrupted)?;
    crash_point(Step::Store)?;
    if let Some(value) = &config_target_value {
        private_file::write(&paths.config, &config_value_bytes(value)?).map_err(interrupted)?;
    }
    crash_point(Step::Config)?;
    let mut settings_error = None;
    if settings_step == SettingsStep::WriteLocalSecret
        && let Some(config) = config_target
            .cloned()
            .or_else(|| read_config(paths).ok().flatten())
        && let Err(error) = run_settings_step(paths, op, &next, &config)
    {
        if error.to_string().starts_with("simulated crash") {
            return Err(error);
        }
        settings_error = Some(format!("{error:#}"));
    }
    crash_point(Step::Settings)?;
    remove_journal(paths)?;
    Ok(CommitOutcome {
        store_id: next.store_id,
        revision: next.revision,
        digest: target_digest,
        warnings,
        settings_error,
    })
}

fn remove_journal(paths: &StorePaths) -> Result<()> {
    match fs::remove_file(&paths.journal) {
        Ok(()) => private_file::sync_directory(&paths.dir),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("failed to remove the provider journal"),
    }
}

/// `config.json` written by an operation that does not change the store
/// (`init-codex`, `upstream-proxy`), journaled against the store on disk.
pub(crate) fn write_config_journaled(
    paths: &StorePaths,
    store: Option<(&Store, &str)>,
    op: Op,
    config: &AppConfig,
) -> Result<()> {
    let Some((store, digest)) = store else {
        return private_file::write(&paths.config, &config_bytes(config)?);
    };
    let journal = Journal {
        schema: 1,
        op,
        store_id: store.store_id.clone(),
        from_revision: store.revision,
        target_revision: store.revision,
        from_store_sha256: Some(digest.to_string()),
        target_store_sha256: digest.to_string(),
        config_prev_sha256: file_digest(&paths.config)?,
        config_target: Some(serde_json::to_value(config)?),
        settings_step: SettingsStep::None,
        settings_path: None,
        started_at: now(),
        pid: std::process::id(),
    };
    let mut journal_bytes = serde_json::to_vec_pretty(&journal)?;
    journal_bytes.push(b'\n');
    private_file::write(&paths.journal, &journal_bytes)?;
    crash_point(Step::Journal)?;
    private_file::write(&paths.config, &config_bytes(config)?)?;
    crash_point(Step::Config)?;
    remove_journal(paths)
}

/// `config.json`, owned by this user (another owner is refused with the
/// manual fix).
pub(crate) fn read_config(paths: &StorePaths) -> Result<Option<AppConfig>> {
    match crate::read_owned_config(&paths.config)? {
        Some(raw) => Ok(Some(serde_json::from_slice(&raw).with_context(|| {
            format!("failed to parse {}", paths.config.display())
        })?)),
        None => Ok(None),
    }
}

/// `config.json` for init: one that cannot be read or parsed is rebuilt
/// from init's arguments (`None`), but one of another account is refused
/// here, before init changes anything (its commit would refuse it anyway).
fn init_config(paths: &StorePaths) -> Result<Option<AppConfig>> {
    match read_config(paths) {
        Err(error) if error.is::<crate::ConfigNotOwned>() => Err(error),
        result => Ok(result.ok().flatten()),
    }
}

/// The settings step of `op` (idempotent; derived from the store and the
/// config): `init` writes the full init settings, `create` replaces a
/// migrated key with the local secret under the startup-migration guards.
fn run_settings_step(paths: &StoreCtx, op: Op, store: &Store, config: &AppConfig) -> Result<()> {
    match op {
        // init, and the first Claude provider added to a Codex-only setup.
        Op::Init | Op::ProviderAdd => write_init_settings(paths, store, config),
        Op::Adopt => adopt_settings(paths, store, config),
        _ => migrate_settings_token(paths, store, config).map(|_| ()),
    }
}

/// Settings and Claude state as `init` writes them, with the local secret.
pub(crate) fn write_init_settings(
    store_paths: &StoreCtx,
    store: &Store,
    config: &AppConfig,
) -> Result<()> {
    let secret = store
        .local_secret
        .as_ref()
        .context("the store has no local secret")?;
    let paths = store_paths.claude_paths()?;
    let mut settings = load_owned_json_object(&paths.settings_path)?;
    clean_claude_settings(&mut settings);
    let mut env_obj = settings
        .remove("env")
        .and_then(as_object)
        .unwrap_or_default();
    // The user's model choices stay: the active provider changes, the
    // models Claude Code asks for are the user's (only the keys this
    // program manages are rewritten).
    let models: Vec<(String, Value)> = env_obj
        .iter()
        .filter(|(key, _)| is_user_model_env(key))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    apply_common_claude_env(&mut env_obj, secret.expose());
    env_obj.extend(models);
    apply_claude_local_proxy_env(
        &mut env_obj,
        &config.listen,
        Path::new(&config.ca_cert_path),
    );
    settings.insert("env".to_string(), Value::Object(env_obj));
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(settings))?;
    bytes.push(b'\n');
    private_file::write(&paths.settings_path, &bytes)?;
    crash_point(Step::SettingsFile)?;
    let mut state = load_json_object(&paths.state_path)?;
    clean_claude_state(&mut state);
    state.insert("hasCompletedOnboarding".to_string(), Value::Bool(true));
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(state))?;
    bytes.push(b'\n');
    private_file::write(&paths.state_path, &bytes)
}

/// Model selections in the Claude settings (`ANTHROPIC_MODEL`, the tier
/// defaults with their labels, the small/fast and custom model options, the
/// subagent model): kept when init rewrites the settings with profiles on.
/// `ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION` is not a model choice: it only
/// applies with Bedrock routing, which init removes with it.
pub(crate) fn is_user_model_env(key: &str) -> bool {
    let key = key.to_ascii_uppercase();
    key == "ANTHROPIC_MODEL"
        || key == "ANTHROPIC_SMALL_FAST_MODEL"
        || key == "CLAUDE_CODE_SUBAGENT_MODEL"
        || key.starts_with("ANTHROPIC_CUSTOM_MODEL_OPTION")
        || ["OPUS", "SONNET", "HAIKU"]
            .iter()
            .any(|tier| key.starts_with(&format!("ANTHROPIC_DEFAULT_{tier}_MODEL")))
}

/// A `no_proxy` entry that sends api.anthropic.com around the proxy.
pub(crate) fn bypasses_anthropic(entry: &str) -> bool {
    let entry = entry.trim().to_ascii_lowercase();
    if entry == "*" {
        return true;
    }
    let domain = entry.trim_start_matches("*.").trim_start_matches('.');
    !domain.is_empty()
        && (domain == "api.anthropic.com" || "api.anthropic.com".ends_with(&format!(".{domain}")))
}

/// Startup settings migration: replaces the token with the local secret
/// only in settings this listener manages that still carry the active
/// provider's legacy-granted key. `Ok(true)` when written.
pub(crate) fn migrate_settings_token(
    paths: &StoreCtx,
    store: &Store,
    config: &AppConfig,
) -> Result<bool> {
    migrate_settings_token_for(paths, store, config, TokenRule::GrantOfActive)
}

/// `--adopt-restored` with a new local secret: the settings this listener
/// manages must end up holding it. Already holding it is success; a
/// missing file, a missing `env`, or settings the guards refuse are errors
/// (the command reports them and exits 3).
fn adopt_settings(store_paths: &StoreCtx, store: &Store, config: &AppConfig) -> Result<()> {
    let secret = store
        .local_secret
        .as_ref()
        .context("the store has no local secret")?;
    let paths = store_paths.claude_paths()?;
    let raw = private_file::read_owned(&paths.settings_path)?.with_context(|| {
        format!(
            "the Claude Code settings file {} is missing",
            paths.settings_path.display()
        )
    })?;
    let settings = parse_json_object_bytes(&paths.settings_path, &raw)?;
    let env = settings
        .get("env")
        .and_then(Value::as_object)
        .context("the Claude Code settings have no env section")?;
    if env.get("CLAUDE_CODE_OAUTH_TOKEN").and_then(Value::as_str) == Some(secret.expose()) {
        return Ok(());
    }
    if !migrate_settings_token_for(store_paths, store, config, TokenRule::LocalSecret)? {
        bail!("the Claude Code settings could not be updated");
    }
    Ok(())
}

/// Where a rotation's settings step stands.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rotation {
    /// The settings hold the new secret.
    Done,
    /// The settings were left alone (why).
    NotDone(String),
    /// The settings could not be read or written back reliably (why).
    Unknown(String),
}

/// `rotate-secret`'s settings write, for its first run and for a re-run
/// that finds it pending: settings that already hold the store's secret
/// are done; settings that hold exactly the secret the store replaced
/// (`rotated_from`) and pass the ownership and route guards get the new
/// secret in `CLAUDE_CODE_OAUTH_TOKEN` (nothing else changes); anything
/// else is never overwritten. `Err` only for a simulated crash or an
/// unserializable value.
pub(crate) fn complete_rotation(
    store_paths: &StoreCtx,
    store: &Store,
    config: &AppConfig,
) -> Result<Rotation> {
    let (Some(secret), Some(from_sha256)) = (store.local_secret.as_ref(), &store.rotated_from)
    else {
        return Ok(Rotation::NotDone(
            "the store records no rotation".to_string(),
        ));
    };
    let paths = match store_paths.claude_paths() {
        Ok(paths) => paths,
        Err(error) => return Ok(Rotation::Unknown(format!("{error:#}"))),
    };
    type Read = std::result::Result<Option<(Vec<u8>, Map<String, Value>)>, String>;
    let read = |path: &Path| -> Read {
        match private_file::read_owned(path) {
            Ok(Some(raw)) => parse_json_object_bytes(path, &raw)
                .map(|settings| Some((raw, settings)))
                .map_err(|error| format!("{error:#}")),
            Ok(None) => Ok(None),
            Err(error) => Err(format!("{error:#}")),
        }
    };
    let token = |settings: &Map<String, Value>| {
        settings
            .get("env")
            .and_then(|env| env.get("CLAUDE_CODE_OAUTH_TOKEN"))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let (original, mut settings) = match read(&paths.settings_path) {
        Ok(Some(found)) => found,
        Ok(None) => {
            return Ok(Rotation::NotDone(format!(
                "the Claude Code settings file {} is missing",
                paths.settings_path.display()
            )));
        }
        Err(error) => {
            return Ok(Rotation::Unknown(format!(
                "the Claude Code settings cannot be read ({error})"
            )));
        }
    };
    let current = token(&settings);
    if current.as_deref() == Some(secret.expose()) {
        return Ok(Rotation::Done);
    }
    if current
        .as_deref()
        .map(|token| sha256_hex(token.as_bytes()))
        .as_deref()
        != Some(from_sha256.as_str())
    {
        return Ok(Rotation::NotDone(
            "the Claude Code settings no longer hold the replaced secret (something else changed them)"
                .to_string(),
        ));
    }
    // The same ownership and route guards as every settings token write:
    // not another program's, no other API origin, no bypass, pointing at
    // this proxy and its CA.
    match settings_token_migratable(store, config, &settings, TokenRule::LocalSecret) {
        Ok(true) => {}
        Ok(false) => {
            return Ok(Rotation::NotDone(
                "the Claude Code settings cannot take it".to_string(),
            ));
        }
        Err(error) => return Ok(Rotation::NotDone(format!("{error:#}"))),
    }
    if let Some(env) = settings.get_mut("env").and_then(Value::as_object_mut) {
        env.insert(
            "CLAUDE_CODE_OAUTH_TOKEN".to_string(),
            Value::String(secret.expose().to_string()),
        );
    }
    match private_file::read_owned(&paths.settings_path) {
        Ok(Some(now)) if now == original => {}
        Ok(_) => {
            return Ok(Rotation::NotDone(
                "the Claude Code settings changed meanwhile".to_string(),
            ));
        }
        Err(error) => {
            return Ok(Rotation::Unknown(format!(
                "the Claude Code settings cannot be read ({error:#})"
            )));
        }
    }
    if let Err(error) = private_file::backup(&paths.settings_path, &timestamp()) {
        return Ok(Rotation::NotDone(format!(
            "the Claude Code settings could not be backed up ({error:#})"
        )));
    }
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(settings))?;
    bytes.push(b'\n');
    if let Err(error) = private_file::write(&paths.settings_path, &bytes) {
        return Ok(Rotation::Unknown(format!(
            "writing the Claude Code settings failed ({error:#})"
        )));
    }
    crash_point(Step::SettingsFile)?;
    // Confirmed only by reading the new secret back.
    Ok(match read(&paths.settings_path) {
        Ok(Some((_, written))) if token(&written).as_deref() == Some(secret.expose()) => {
            Rotation::Done
        }
        Ok(_) => Rotation::NotDone(
            "the Claude Code settings changed right after they were written".to_string(),
        ),
        Err(error) => Rotation::Unknown(format!(
            "the Claude Code settings cannot be read back ({error})"
        )),
    })
}

/// A rotation whose settings write is pending: the store records the
/// secret it replaced and the Claude Code settings still hold exactly that
/// one (derived from the store and the settings, never journaled).
pub(crate) fn rotation_pending(store_paths: &StoreCtx, store: &Store) -> bool {
    let (Some(secret), Some(from)) = (store.local_secret.as_ref(), &store.rotated_from) else {
        return false;
    };
    store_paths
        .claude_paths()
        .ok()
        .and_then(|paths| settings_token_sha256(&paths.settings_path))
        .is_some_and(|token| token == *from && token != secret_digest(secret))
}

/// SHA-256 (hex) of the settings token, whatever its shape.
fn settings_token_sha256(settings_path: &Path) -> Option<String> {
    let raw = private_file::read_owned(settings_path).ok()??;
    let settings = parse_json_object_bytes(settings_path, &raw).ok()?;
    let token = settings
        .get("env")?
        .get("CLAUDE_CODE_OAUTH_TOKEN")?
        .as_str()?;
    Some(sha256_hex(token.as_bytes()))
}

/// Which settings token may be replaced by the local secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenRule {
    /// The active provider's legacy-granted key (startup migration).
    GrantOfActive,
    /// A local secret of this program, by its exact shape (`--adopt-restored`
    /// re-issues it).
    LocalSecret,
}

/// The guards of [`migrate_settings_token_for`] on settings already read,
/// without writing: `Ok(true)` when it would replace the token, `Ok(false)`
/// when there is nothing to do, an error when it would refuse.
pub(crate) fn settings_token_migratable(
    store: &Store,
    config: &AppConfig,
    settings: &Map<String, Value>,
    rule: TokenRule,
) -> Result<bool> {
    let Some(secret) = store.local_secret.as_ref() else {
        return Ok(false);
    };
    let Some(active) = store.active_provider() else {
        return Ok(false);
    };
    if coexistence::claude_settings_evidence(settings).is_some() {
        bail!("Claude Code settings are managed by another program");
    }
    let Some(env) = settings.get("env").and_then(Value::as_object) else {
        return Ok(false);
    };
    let token = env
        .get("CLAUDE_CODE_OAUTH_TOKEN")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if token == secret.expose() {
        return Ok(false);
    }
    // Requests carrying the secret must reach this proxy as api.anthropic.com:
    // no other API origin, no bypass, no second proxy setting.
    let proxy_url = format!("http://{}", config.listen);
    let value = |key: &str| {
        env.iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(key))
            .filter_map(|(_, value)| value.as_str())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
    };
    if !value("ANTHROPIC_BASE_URL").is_empty() {
        bail!(
            "Claude Code settings set ANTHROPIC_BASE_URL; run `{} init …` to replace them",
            bin()
        );
    }
    if value("no_proxy").iter().any(|list| {
        list.split(',').any(bypasses_anthropic)
            || crate::upstream_proxy::no_proxy_matches(list, "api.anthropic.com", 443)
    }) {
        bail!(
            "Claude Code settings bypass the proxy for api.anthropic.com (no_proxy); run `{} init …`",
            bin()
        );
    }
    if ["https_proxy", "all_proxy"]
        .iter()
        .any(|key| value(key).iter().any(|value| *value != proxy_url))
    {
        bail!(
            "Claude Code settings name another proxy; run `{} init …`",
            bin()
        );
    }
    if env.get("https_proxy").and_then(Value::as_str) != Some(&format!("http://{}", config.listen))
        || env.get("NODE_EXTRA_CA_CERTS").and_then(Value::as_str)
            != Some(config.ca_cert_path.as_str())
    {
        bail!("Claude Code settings do not point at this local proxy");
    }
    let digest = sha256_bytes(token.as_bytes());
    match rule {
        TokenRule::GrantOfActive => {
            if !store
                .unambiguous_grants()
                .iter()
                .any(|(granted, provider)| *granted == digest && *provider == active.id)
            {
                bail!("the Claude Code token is not the migrated key of the active provider");
            }
        }
        TokenRule::LocalSecret => {
            if !local_secret::is_own(token) {
                bail!("the Claude Code token is not a local secret of {}", bin());
            }
        }
    }
    Ok(true)
}

pub(crate) fn migrate_settings_token_for(
    store_paths: &StoreCtx,
    store: &Store,
    config: &AppConfig,
    rule: TokenRule,
) -> Result<bool> {
    let Some(secret) = store.local_secret.as_ref() else {
        return Ok(false);
    };
    if store.active_provider().is_none() || store_paths.env.claude_not_applicable() {
        return Ok(false);
    }
    let paths = store_paths.claude_paths()?;
    let Some(original) = private_file::read_owned(&paths.settings_path)? else {
        return Ok(false);
    };
    let mut settings = parse_json_object_bytes(&paths.settings_path, &original)?;
    if !settings_token_migratable(store, config, &settings, rule)? {
        return Ok(false);
    }
    let Some(env) = settings.get_mut("env").and_then(Value::as_object_mut) else {
        return Ok(false);
    };
    env.insert(
        "CLAUDE_CODE_OAUTH_TOKEN".to_string(),
        Value::String(secret.expose().to_string()),
    );
    if private_file::read_owned(&paths.settings_path)
        .ok()
        .flatten()
        .as_deref()
        != Some(original.as_slice())
    {
        bail!("Claude Code settings changed meanwhile");
    }
    private_file::backup(&paths.settings_path, &timestamp())?;
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(settings))?;
    bytes.push(b'\n');
    private_file::write(&paths.settings_path, &bytes)?;
    Ok(true)
}

// ------------------------------------------------------------------ Recovery

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Caller {
    Cli,
    Proxy,
}

#[derive(Default, Debug)]
pub(crate) struct Recovery {
    pub(crate) message: Option<String>,
    pub(crate) pending_journal: bool,
    pub(crate) settings_pending: bool,
    /// The store and config disagree after an unreadable journal: provider
    /// and profile writers refuse until `init`.
    pub(crate) refuse_writes: bool,
}

pub(crate) fn quarantine_journal(paths: &StorePaths) -> Result<()> {
    let target = paths
        .dir
        .join(format!("{JOURNAL_FILE}.corrupt-{}", timestamp()));
    fs::rename(&paths.journal, &target).context("failed to set the provider journal aside")
}

fn consistent(paths: &StorePaths, listen: Option<SocketAddr>) -> bool {
    let Loaded::Ok(store, _) = load(&paths.store, listen) else {
        return true;
    };
    let current = read_config(paths)
        .ok()
        .flatten()
        .and_then(|config| config.providers.claude);
    match (current, store.last_projection.claude.as_ref()) {
        (None, None) => true,
        (Some(current), Some(last)) => {
            current.base_url == last.base_url && current.api_key == last.api_key.expose()
        }
        _ => false,
    }
}

/// Finishes or undoes an interrupted commit (§1.6). Runs first in every
/// locked writer and at proxy startup.
pub(crate) fn recover(
    paths: &StoreCtx,
    caller: Caller,
    listen: Option<SocketAddr>,
) -> Result<Recovery> {
    let bin = bin();
    let mut recovery = Recovery {
        refuse_writes: paths.dir.join(RECONCILE_FILE).exists(),
        ..Recovery::default()
    };
    let raw = match private_file::read(&paths.journal, MAX_JOURNAL_BYTES) {
        private_file::PrivateRead::Missing => return Ok(recovery),
        private_file::PrivateRead::Unreadable(reason) => {
            bail!("the provider journal is unreadable ({reason})")
        }
        private_file::PrivateRead::Bytes { bytes, .. } => bytes,
    };
    let unreadable = |recovery: &mut Recovery| -> Result<()> {
        // The refusal is on disk before the journal is moved aside: an
        // interruption in between leaves the journal or the marker.
        if !consistent(paths, listen) {
            // Kept across processes until a successful init.
            private_file::write(&paths.dir.join(RECONCILE_FILE), b"")?;
            recovery.refuse_writes = true;
        }
        crash_point(Step::Reconcile)?;
        quarantine_journal(paths)?;
        recovery.pending_journal = true;
        recovery.message = Some(format!(
            "an interrupted operation left an unreadable journal; run `{bin} init …` to reconcile"
        ));
        Ok(())
    };
    let journal: Journal = match serde_json::from_slice::<Value>(&raw)
        .ok()
        .filter(|value| value.get("schema").and_then(Value::as_u64) == Some(1))
        .and_then(|value| serde_json::from_value(value).ok())
    {
        Some(journal) => journal,
        None => {
            unreadable(&mut recovery)?;
            return Ok(recovery);
        }
    };
    let op = journal.op.name();
    let loaded = load(&paths.store, listen);
    let (store, digest) = match &loaded {
        Loaded::Ok(store, digest) => (store, digest.clone()),
        Loaded::Missing if journal.op == Op::Create => {
            remove_journal(paths)?;
            recovery.message = Some("migration was interrupted; restarted".to_string());
            return Ok(recovery);
        }
        // The first store of an operation was never written: nothing changed.
        Loaded::Missing if journal.from_store_sha256.is_none() => {
            remove_journal(paths)?;
            recovery.message = Some(format!(
                "previous {op} was interrupted before saving; nothing changed"
            ));
            return Ok(recovery);
        }
        _ => {
            // R7: something else changed the store.
            unreadable(&mut recovery)?;
            return Ok(recovery);
        }
    };
    if journal.store_id != store.store_id {
        quarantine_journal(paths)?;
        recovery.message = Some("discarded a journal for a replaced store".to_string());
        return Ok(recovery);
    }
    let config_digest = file_digest(&paths.config)?;
    let target_config_digest = journal
        .config_target
        .as_ref()
        .map(|value| config_value_bytes(value).map(|bytes| sha256_hex(&bytes)))
        .transpose()?;
    if journal.op.config_only() {
        if digest != journal.target_store_sha256 {
            unreadable(&mut recovery)?;
        } else if config_digest == journal.config_prev_sha256 {
            remove_journal(paths)?;
            recovery.message = Some(format!(
                "previous {op} was interrupted before saving; nothing changed — rerun it"
            ));
        } else if config_digest.is_some() && config_digest == target_config_digest {
            remove_journal(paths)?;
            recovery.message = Some(format!("previous {op} had completed"));
        } else {
            remove_journal(paths)?;
        }
        return Ok(recovery);
    }
    if journal.from_store_sha256.as_deref() == Some(digest.as_str()) {
        remove_journal(paths)?;
        recovery.message = Some(format!(
            "previous {op} was interrupted before saving; nothing changed"
        ));
        return Ok(recovery);
    }
    if digest != journal.target_store_sha256 || store.revision != journal.target_revision {
        unreadable(&mut recovery)?;
        return Ok(recovery);
    }
    // The store is the target: finish config, then the settings step.
    let finished = format!("finished interrupted {op} (revision {})", store.revision);
    if let Some(value) = &journal.config_target {
        if config_digest == journal.config_prev_sha256 {
            private_file::write(&paths.config, &config_value_bytes(value)?)?;
        } else if config_digest != target_config_digest {
            // R8: a third-party edit; the import check runs next.
            remove_journal(paths)?;
            return Ok(recovery);
        }
    }
    if journal.settings_step == SettingsStep::WriteLocalSecret {
        // The proxy finishes only its own guarded settings migration
        // (`create`); init's settings write is left to the next CLI writer.
        if caller == Caller::Proxy && journal.op != Op::Create {
            recovery.pending_journal = true;
            recovery.settings_pending = true;
            return Ok(recovery);
        }
        // Only the settings file this operation targeted (an isolated
        // environment's directory may be unavailable now: stay pending).
        let target = paths
            .claude_paths()
            .ok()
            .map(|paths| paths.settings_path.to_string_lossy().into_owned());
        if journal.settings_path.is_some() && target != journal.settings_path {
            recovery.pending_journal = true;
            recovery.settings_pending = true;
            recovery.message = Some(format!(
                "the Claude Code settings of an interrupted {op} are not available here; rerun `{bin} init …` in that environment"
            ));
            return Ok(recovery);
        }
        let config = match &journal.config_target {
            Some(value) => serde_json::from_value(value.clone())?,
            None => read_config(paths)?.context("config.json is missing")?,
        };
        if let Err(error) = run_settings_step(paths, journal.op, store, &config) {
            remove_journal(paths)?;
            recovery.settings_pending = true;
            recovery.message = Some(format!(
                "saved, but Claude Code settings were not updated ({error:#}); rerun `{bin} init …`"
            ));
            return Ok(recovery);
        }
    }
    remove_journal(paths)?;
    recovery.message = Some(finished);
    Ok(recovery)
}

// ------------------------------------------------------------------ Migration and import

/// `legacy_claude_proxy_configured`, through [`claude_paths`] (the same
/// file outside an isolated environment, where alone it is consulted).
fn legacy_settings_present(store_paths: &StoreCtx) -> bool {
    let Ok(paths) = store_paths.claude_paths() else {
        return false;
    };
    let Ok(settings) = load_owned_json_object(&paths.settings_path) else {
        return false;
    };
    let Some(env) = settings.get("env").and_then(Value::as_object) else {
        return false;
    };
    [
        "CLAUDE_CODE_OAUTH_TOKEN",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NODE_EXTRA_CA_CERTS",
    ]
    .into_iter()
    .any(|key| {
        env.get(key)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
    })
}

/// The refusal of a route base URL with user information, as migration and
/// the proxy start word it (the URL itself is never repeated).
/// The command that rewrites the route: `init-codex` for the Codex route,
/// `init` for the Claude and default routes.
pub(crate) fn userinfo_message(route: &str) -> String {
    let route = route.to_ascii_lowercase();
    let command = if route == "codex" {
        "init-codex"
    } else {
        "init"
    };
    format!(
        "the {route} route's base URL contains user information (user:password); remove the user:password from the URL and pass the key with --api-key (`{} {command} --base-url <url> --api-key <key>`)",
        bin()
    )
}

/// A new store from a legacy `config.json` Claude route (§1.10), or `None`
/// when there is none (or its URL does not normalize).
pub(crate) fn migrated_store(
    paths: &StoreCtx,
    config: &AppConfig,
) -> (Option<Store>, Option<String>) {
    let (route, recorded) = match &config.providers.claude {
        Some(route) => (route.clone(), true),
        None if config.providers.is_empty()
            && !paths.env.isolated()
            && !(config.base_url.trim().is_empty() && config.api_key.trim().is_empty())
            && legacy_settings_present(paths) =>
        {
            (
                ProviderCredential {
                    base_url: config.base_url.clone(),
                    api_key: config.api_key.clone(),
                },
                false,
            )
        }
        None => return (None, None),
    };
    if Url::parse(&route.base_url)
        .is_ok_and(|url| !url.username().is_empty() || url.password().is_some())
    {
        return (
            None,
            Some(format!(
                "warning: {}; providers were not migrated",
                userinfo_message("Claude")
            )),
        );
    }
    let Ok(base_url) = normalize_base_url(&route.base_url) else {
        return (
            None,
            Some(format!(
                "warning: the Claude route {} is not a valid base URL; providers were not migrated",
                display_url(&route.base_url)
            )),
        );
    };
    if local_secret::issuer(route.api_key.trim()).is_some() {
        return (
            None,
            Some(
                "warning: the Claude key in config.json is a local secret of a local proxy program, not a provider key; providers were not migrated"
                    .to_string(),
            ),
        );
    }
    if validate_api_key(&route.api_key).is_err()
        || route.api_key.trim() != route.api_key
        || route.api_key.len() > MAX_CREDENTIAL_BYTES
    {
        return (
            None,
            Some(
                "warning: the Claude key in config.json is invalid; providers were not migrated"
                    .to_string(),
            ),
        );
    }
    let mut store = Store::new_empty();
    store.ensure_local_secret();
    let provider = store.new_provider(
        &host_name(&base_url),
        Template::Custom,
        &base_url,
        &route.api_key,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
        Source::one_click(&base_url),
    );
    let provider_id = provider.id.clone();
    let profile = store.add_provider_with_profile(provider);
    store.active.claude = Some(profile);
    let warning = store.grant(&provider_id, "migration");
    store.last_projection.claude = recorded.then(|| Projection {
        base_url: route.base_url.clone(),
        api_key: Secret::new(route.api_key.clone()),
    });
    (Some(store), warning)
}

/// The store [`prepare`] would migrate from a legacy `config.json` Claude
/// route, computed without writing anything (for read-only commands, which
/// must not write it themselves): its conditions — no store file, no
/// pending reconcile, never enabled here, and a route that migrates. It
/// errs on the side of `None`: with a journal left (one that recovery may
/// discard before migrating) nothing is shown as pending. Its ids and
/// secret are not the ones the real migration will draw.
pub(crate) fn pending_migration(
    paths: &StoreCtx,
    loaded: &Loaded,
    config: Option<&AppConfig>,
) -> Option<Store> {
    let config = config?;
    if !matches!(loaded, Loaded::Missing)
        || paths.dir.join(RECONCILE_FILE).exists()
        || !never_enabled(paths)
    {
        return None;
    }
    migrated_store(paths, config).0
}

pub(crate) enum Mismatch {
    None,
    Imported(String),
    Notice(String),
}

/// `config.json`'s Claude route compared with the store's last projection
/// (§1.8), without changing anything.
pub(crate) enum ProjectionCheck {
    /// No route, or the route is the last projection.
    Same,
    /// A key-only change on the active one-click slot: the next locked
    /// writer imports it.
    Importable,
    /// Another change: only reported.
    Notice(String),
}

pub(crate) fn projection_check(store: &Store, config: &AppConfig) -> ProjectionCheck {
    let Some(current) = &config.providers.claude else {
        return ProjectionCheck::Same;
    };
    let last = store.last_projection.claude.as_ref();
    if last.is_some_and(|last| {
        last.base_url == current.base_url && last.api_key.expose() == current.api_key
    }) {
        return ProjectionCheck::Same;
    }
    let notice = || {
        ProjectionCheck::Notice(format!(
            "检测到本版本之外的修改: config.json names {}; to use it run `{} init --base-url {} --api-key <key>`",
            display_url(&current.base_url),
            bin(),
            display_url(&current.base_url)
        ))
    };
    let Some(last) = last else {
        return notice();
    };
    let Some(active) = store.active_provider() else {
        return notice();
    };
    let importable = current.base_url == last.base_url
        && local_secret::issuer(current.api_key.trim()).is_none()
        && active.template == Template::Custom
        && active.source.slot() == Some(current.base_url.as_str())
        && active.credential.expose() == last.api_key.expose()
        && store
            .local_secret
            .as_ref()
            .is_none_or(|secret| secret.expose() != current.api_key)
        && validate_api_key(&current.api_key).is_ok()
        && current.api_key.trim() == current.api_key
        && current.api_key.len() <= MAX_CREDENTIAL_BYTES;
    if importable {
        ProjectionCheck::Importable
    } else {
        notice()
    }
}

/// §1.8: compares `config.json`'s Claude route with the last projection;
/// imports a key-only change on the active one-click slot. The caller holds
/// both locks.
pub(crate) fn check_projection(
    paths: &StoreCtx,
    store: &Store,
    digest: &str,
    config: &AppConfig,
    listen: Option<SocketAddr>,
) -> Result<Mismatch> {
    let (current, active) = match projection_check(store, config) {
        ProjectionCheck::Same => return Ok(Mismatch::None),
        ProjectionCheck::Notice(text) => return Ok(Mismatch::Notice(text)),
        ProjectionCheck::Importable => (
            config.providers.claude.as_ref().expect("a route to import"),
            store.active_provider().expect("an active provider"),
        ),
    };
    let mut next = store.clone();
    let id = active.id.clone();
    let name = active.name.clone();
    if let Some(provider) = next.providers.iter_mut().find(|p| p.id == id) {
        provider.credential = Secret::new(current.api_key.clone());
        provider.updated_at = now();
    }
    next.legacy_grants.retain(|grant| grant.provider != id);
    let mut warnings = Vec::new();
    if let Some(warning) = next.grant(&id, "import") {
        warnings.push(warning);
    }
    if let Some(grant) = next
        .legacy_grants
        .iter_mut()
        .find(|grant| grant.provider == id)
    {
        grant.reason = "import".to_string();
    }
    let outcome = commit(
        paths,
        Some((store, digest)),
        Op::Import,
        next,
        None,
        SettingsStep::None,
        listen,
    )?;
    for warning in warnings.into_iter().chain(outcome.warnings) {
        svc_log!("warning: {warning}");
    }
    Ok(Mismatch::Imported(format!(
        "检测到本版本之外的修改: imported the new key for {name}"
    )))
}

/// Who prepares the store under both locks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Preparer {
    /// `init` (writes the settings itself; may reconcile).
    Init,
    /// provider/profile commands, init-codex, upstream-proxy.
    Writer,
    Proxy,
}

/// The state after [`prepare`].
pub(crate) struct Prepared {
    pub(crate) recovery: Recovery,
    /// Re-read after recovery and migration.
    pub(crate) config: Option<AppConfig>,
    pub(crate) loaded: Loaded,
    /// Lines for the user (CLI) or the log (proxy).
    pub(crate) notices: Vec<String>,
    /// A settings step that did not run (R4).
    pub(crate) settings_error: Option<String>,
    /// init only: the store migrated from a legacy route, not yet saved.
    pub(crate) migrated: Option<Store>,
    /// The store on disk looked restored (§2.5) before anything ran:
    /// nothing was recovered, migrated or imported.
    pub(crate) restored: Option<&'static str>,
}

/// Everything a locked writer or the proxy startup does before its own
/// change, in one order (§1.4–1.10): recovery first, then config.json is
/// read again, then a legacy route is migrated (only with proof that
/// profiles were never enabled here) and a key-only change imported —
/// neither while a reconcile is pending. The caller holds both locks.
pub(crate) fn prepare(paths: &StoreCtx, preparer: Preparer) -> Result<Prepared> {
    let caller = match preparer {
        Preparer::Proxy => Caller::Proxy,
        _ => Caller::Cli,
    };
    let listen = read_config(paths)
        .ok()
        .flatten()
        .and_then(|config| config.listen.parse().ok());
    // §2.5 before any replay: the trusted floor and the settings token are
    // read and the store on disk is classified first. A store that looks
    // restored is never the target of a recovery: an old journal restored
    // with it must not rewrite config.json or the settings (the token there
    // is the evidence that tells the restore apart).
    let before = load(&paths.store, listen);
    if let Loaded::Ok(store, digest) = &before
        && !journal_finishes_adopt(paths, store, digest)
        && let Some(kind) = restored_kind(paths, store, digest)
    {
        let config = match preparer {
            Preparer::Init => init_config(paths)?,
            _ => read_config(paths)?,
        };
        return Ok(Prepared {
            recovery: Recovery {
                pending_journal: paths.journal.exists(),
                refuse_writes: paths.dir.join(RECONCILE_FILE).exists(),
                ..Recovery::default()
            },
            config,
            loaded: before,
            notices: Vec::new(),
            settings_error: None,
            migrated: None,
            restored: Some(kind),
        });
    }
    let recovery = recover(paths, caller, listen)?;
    let mut notices: Vec<String> = recovery.message.iter().cloned().collect();
    let mut settings_error = None;
    let mut pending_migration = None;
    // init repairs from its own arguments: an unreadable config.json is
    // rebuilt by it, so it must not stop init here.
    let mut config = match preparer {
        Preparer::Init => init_config(paths)?,
        _ => read_config(paths)?,
    };
    let listen = config
        .as_ref()
        .and_then(|config| config.listen.parse().ok());
    let mut loaded = load(&paths.store, listen);
    if !recovery.refuse_writes
        && matches!(loaded, Loaded::Missing)
        && let Some(current) = &config
        && never_enabled(paths)
    {
        let (migrated, warning) = migrated_store(paths, current);
        notices.extend(warning);
        if preparer == Preparer::Init {
            // init commits the migrated store with its own change and the
            // settings in one journaled operation.
            pending_migration = migrated;
        } else if let Some(migrated) = migrated {
            let mut target = current.clone();
            target.providers.claude = migrated.projection();
            // The settings token moves to the secret in the same journaled
            // operation.
            let outcome = commit(
                paths,
                None,
                Op::Create,
                migrated,
                Some(&target),
                SettingsStep::WriteLocalSecret,
                listen,
            )?;
            notices.extend(outcome.warnings);
            settings_error = outcome.settings_error;
            notices.push(format!(
                "migrated the Claude route into {}",
                paths.store.display()
            ));
            config = read_config(paths)?;
            loaded = load(&paths.store, listen);
        }
    }
    // A store that looks restored is never imported into (§2.5): only
    // `--adopt-restored` accepts it.
    if !recovery.refuse_writes
        && let (Some(current), Loaded::Ok(store, digest)) = (&config, &loaded)
        && restored_kind(paths, store, digest).is_none()
    {
        match check_projection(paths, store, digest, current, listen)? {
            Mismatch::None => {}
            Mismatch::Notice(text) => notices.push(text),
            Mismatch::Imported(text) => {
                notices.push(text);
                loaded = load(&paths.store, listen);
            }
        }
    }
    Ok(Prepared {
        recovery,
        config,
        loaded,
        notices,
        settings_error,
        migrated: pending_migration,
        restored: None,
    })
}

/// A pending journal of `--adopt-restored` whose target is exactly the
/// store on disk (same id, same bytes): an adoption interrupted before its
/// settings step. It is finished before any restored-store classification
/// (the settings still hold the secret it replaced).
fn journal_finishes_adopt(paths: &StorePaths, store: &Store, digest: &str) -> bool {
    // The recovery's checked read: one handle, a regular file of this user,
    // at most the journal cap (a FIFO or an oversized file is not read).
    let private_file::PrivateRead::Bytes { bytes, .. } =
        private_file::read(&paths.journal, MAX_JOURNAL_BYTES)
    else {
        return false;
    };
    if bytes.len() > MAX_JOURNAL_BYTES {
        return false;
    }
    serde_json::from_slice::<Journal>(&bytes).is_ok_and(|journal| {
        journal.schema == 1
            && journal.op == Op::Adopt
            && journal.store_id == store.store_id
            && journal.target_revision == store.revision
            && journal.target_store_sha256 == digest
    })
}

/// The settings file a pending journal targets, if it names one.
pub(crate) fn pending_settings_path(paths: &StorePaths) -> Option<String> {
    let private_file::PrivateRead::Bytes { bytes, .. } =
        private_file::read(&paths.journal, MAX_JOURNAL_BYTES)
    else {
        return None;
    };
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value.get("settings_path")?.as_str().map(str::to_string)
}

/// Clears a pending reconcile (after a successful `init`).
pub(crate) fn clear_reconcile(paths: &StorePaths) -> Result<()> {
    match fs::remove_file(paths.dir.join(RECONCILE_FILE)) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

/// Quarantines a corrupt store as `providers.json.corrupt-<ts>` (private).
pub(crate) fn quarantine_store(paths: &StorePaths) -> Result<PathBuf> {
    let target = paths
        .dir
        .join(format!("{STORE_FILE}.corrupt-{}", timestamp()));
    // Removed only once the copy exists (a link or a vanished store is
    // never copied, so nothing is removed either).
    if !private_file::copy(&paths.store, &target)? {
        bail!(
            "failed to set the corrupt provider store aside: {} is missing or a link",
            paths.store.display()
        );
    }
    fs::remove_file(&paths.store).context("failed to set the corrupt provider store aside")?;
    Ok(target)
}

#[cfg(test)]
#[path = "provider_store_tests.rs"]
mod tests;
