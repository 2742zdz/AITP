//! Typed provider/profile transactions shared by the command line and the
//! local management page (`ui`): they compute the next store and return
//! results; they never print, read standard input or exit. Each caller
//! holds the locks, renders the errors in its own words and reports.

use super::*;
use crate::model_map::decide::{ProfileError, check_profile};
use crate::model_map::{MappingProfile, Tier as MapTier, TierTarget};
use crate::provider_profiles::bin;
use crate::provider_store::{
    self as store, AuthStyle, CommitOutcome, EgressSetting, OFFICIAL_BASE_URL, Op, Secret,
    SettingsStep, Source, Store, StorePaths, Template,
};

// ------------------------------------------------------------------ Add

/// What `provider add` was asked for (before the key is read).
#[derive(Debug, Default, Clone)]
pub(crate) struct AddInput {
    pub(crate) template: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) auth: Option<String>,
    pub(crate) egress: Option<String>,
}

/// The checked fields of an add.
#[derive(Debug, Clone)]
pub(crate) struct AddFields {
    pub(crate) template: Template,
    pub(crate) name: Option<String>,
    pub(crate) base_url: String,
    pub(crate) auth: AuthStyle,
    pub(crate) egress: EgressSetting,
}

/// Why an add (or an edit) is refused. The command line prints
/// [`TxError::cli_message`]; the page shows fixed text per variant.
#[derive(Debug)]
pub(crate) enum TxError {
    UnknownTemplate,
    OfficialBaseUrl,
    OfficialAuth,
    OfficialEgressMissing,
    CustomBaseUrlMissing,
    BaseUrl(anyhow::Error),
    SetupTokenCustom,
    UnknownAuth,
    Egress(anyhow::Error),
    KeyShape,
    LocalSecret,
    /// Another local proxy program's local secret.
    ForeignLocalSecret,
    NameTaken(String),
    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
    NameInvalid,
    /// The store would not validate (for example an egress proxy that is
    /// this local proxy).
    Invalid(anyhow::Error),
    // Edit only.
    ProviderMissing,
    /// A one-click record keeps its address (another address is a new
    /// manual record).
    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
    OneClickLocked,
    /// Address or auth changed: the stored credential is not reused.
    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
    CredentialRequired,
    /// `keep` asked for an egress proxy address that is not stored.
    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
    EgressKeepWithoutProxy,
    // Remove only.
    ActiveProvider(String),
    // Profile edit only.
    ProfileMissing,
    /// `inherit` (remove the override) on the default tier.
    DefaultInherit,
    /// Removing the override of a tier on another provider changes where
    /// that tier sends; only `--reset` does that (with confirmation).
    CrossProviderRemove(MapTier),
    /// A model name or the combination of tiers is not valid.
    Mapping(ProfileError),
}

impl TxError {
    /// The command line's message (unchanged wording).
    pub(crate) fn cli_message(&self) -> String {
        let bin = bin();
        match self {
            Self::UnknownTemplate => "unknown template; use official or custom".to_string(),
            Self::OfficialBaseUrl => format!(
                "the official template always uses {OFFICIAL_BASE_URL}; remove --base-url"
            ),
            Self::OfficialAuth => {
                "the official template always uses its setup-token; remove --auth".to_string()
            }
            Self::OfficialEgressMissing => "the official template needs an explicit --egress (inherit, system, direct or http://host:port)".to_string(),
            Self::CustomBaseUrlMissing => {
                "--base-url is required for a custom provider".to_string()
            }
            Self::BaseUrl(error) | Self::Egress(error) | Self::Invalid(error) => {
                format!("{error:#}")
            }
            Self::SetupTokenCustom => {
                "setup-token auth is only for --template official".to_string()
            }
            Self::UnknownAuth => "unknown auth; use bearer or x-api-key".to_string(),
            Self::KeyShape => {
                "the key must be one non-empty line without surrounding spaces".to_string()
            }
            Self::LocalSecret => {
                format!("that is {bin}'s local secret (from Claude settings), not a provider key")
            }
            Self::ForeignLocalSecret => {
                "that is the local secret of another local proxy program (from Claude settings), not a provider key".to_string()
            }
            Self::NameTaken(name) => format!("a provider named {name} already exists"),
            Self::NameInvalid => "the name must be 1 to 64 characters without control characters or surrounding spaces".to_string(),
            Self::ProviderMissing => "no such provider".to_string(),
            Self::OneClickLocked => "a one-click provider keeps its address; add another address as a new provider".to_string(),
            Self::CredentialRequired => {
                "the address or auth changed; enter the key again".to_string()
            }
            Self::EgressKeepWithoutProxy => "no egress proxy address is saved".to_string(),
            Self::ActiveProvider(name) => format!(
                "{name} is used by the active profile; switch to another profile first"
            ),
            Self::ProfileMissing => "no such profile".to_string(),
            Self::DefaultInherit => {
                "the default tier has no override to remove; use `--default -` to send names as they are".to_string()
            }
            Self::CrossProviderRemove(tier) => format!(
                "the {} tier sends to another provider; removing its override would change where it sends (use `--reset` for the whole profile)",
                tier.label()
            ),
            Self::Mapping(error) => format!("{error}"),
        }
    }
}

fn parse_custom_auth(auth: Option<&str>) -> Result<AuthStyle, TxError> {
    match auth {
        None | Some("bearer") => Ok(AuthStyle::Bearer),
        Some("x-api-key") => Ok(AuthStyle::XApiKey),
        Some("setup-token") => Err(TxError::SetupTokenCustom),
        Some(_) => Err(TxError::UnknownAuth),
    }
}

/// The checks `provider add` runs before its key is read, in its order.
pub(crate) fn add_fields(input: &AddInput) -> Result<AddFields, TxError> {
    let template = match input.template.as_deref() {
        None | Some("custom") => Template::Custom,
        Some("official") => Template::Official,
        Some(_) => return Err(TxError::UnknownTemplate),
    };
    let (base_url, auth, egress) = match template {
        Template::Official => {
            if input.base_url.is_some() {
                return Err(TxError::OfficialBaseUrl);
            }
            if input.auth.is_some() {
                return Err(TxError::OfficialAuth);
            }
            let Some(egress) = &input.egress else {
                return Err(TxError::OfficialEgressMissing);
            };
            (
                OFFICIAL_BASE_URL.to_string(),
                AuthStyle::SetupToken,
                egress.clone(),
            )
        }
        Template::Custom => {
            let Some(url) = &input.base_url else {
                return Err(TxError::CustomBaseUrlMissing);
            };
            let url = normalize_base_url(url).map_err(TxError::BaseUrl)?;
            let auth = parse_custom_auth(input.auth.as_deref())?;
            (
                url,
                auth,
                input
                    .egress
                    .clone()
                    .unwrap_or_else(|| "inherit".to_string()),
            )
        }
    };
    let egress = EgressSetting::parse(&egress).map_err(TxError::Egress)?;
    Ok(AddFields {
        template,
        name: input.name.clone(),
        base_url,
        auth,
        egress,
    })
}

/// A provider key: one non-empty line without surrounding spaces, and no
/// program's local secret.
pub(crate) fn check_key(key: &Secret) -> Result<(), TxError> {
    if let Some(error) = local_secret_error(key.expose()) {
        return Err(error);
    }
    if validate_api_key(key.expose()).is_err() || key.expose().trim() != key.expose() {
        return Err(TxError::KeyShape);
    }
    Ok(())
}

/// The refusal for a key that is a local secret: this program's or another
/// local proxy program's.
pub(crate) fn local_secret_error(key: &str) -> Option<TxError> {
    match crate::local_secret::issuer(key.trim())? {
        name if name == bin() => Some(TxError::LocalSecret),
        _ => Some(TxError::ForeignLocalSecret),
    }
}

/// The store after an add.
pub(crate) struct Added {
    pub(crate) next: Store,
    pub(crate) name: String,
}

/// Adds a provider and its 1:1 profile (`activate`: also selects it).
/// The local secret is issued if the store has none. The result is
/// validated with the revision its commit gives it.
pub(crate) fn add(
    current: &Store,
    fields: &AddFields,
    key: &Secret,
    activate: bool,
    listen: Option<SocketAddr>,
) -> Result<Added, TxError> {
    let mut next = current.clone();
    next.ensure_local_secret();
    if next
        .local_secret
        .as_ref()
        .is_some_and(|secret| secret.expose() == key.expose())
    {
        return Err(TxError::LocalSecret);
    }
    let wanted = fields
        .name
        .clone()
        .unwrap_or_else(|| match fields.template {
            Template::Official => "Claude official".to_string(),
            Template::Custom => store::host_name(&fields.base_url),
        });
    if fields.name.is_some()
        && next
            .providers
            .iter()
            .any(|provider| provider.name.eq_ignore_ascii_case(&wanted))
    {
        return Err(TxError::NameTaken(wanted));
    }
    let provider = next.new_provider(
        &wanted,
        fields.template,
        &fields.base_url,
        key.expose(),
        fields.auth,
        fields.egress.clone(),
        Source::manual(),
    );
    let name = provider.name.clone();
    let profile = next.add_provider_with_profile(provider);
    if activate {
        next.active.claude = Some(profile);
    }
    let mut checked = next.clone();
    checked.revision = checked.revision.max(1);
    checked.validate(listen).map_err(TxError::Invalid)?;
    Ok(Added { next, name })
}

// ------------------------------------------------------------------ Edit

/// The egress part of an edit: a mode, or the proxy address kept or
/// replaced (the redacted address shown is never sent back as a value).
#[derive(Debug)]
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
pub(crate) enum EgressEdit {
    /// `inherit`, `system` or `direct`.
    Mode(String),
    ProxyKeep,
    ProxyReplace(Secret),
}

/// An edit of one provider; `None` keeps a field.
#[derive(Debug, Default)]
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
pub(crate) struct EditInput {
    pub(crate) name: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) auth: Option<String>,
    /// `None`: keep the stored credential (only when the origin and the
    /// auth style stay the same).
    pub(crate) credential: Option<Secret>,
    pub(crate) egress: Option<EgressEdit>,
}

/// `scheme://host:port` of a URL (the credential's destination).
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
fn origin(url: &str) -> Option<String> {
    Url::parse(url)
        .ok()
        .map(|url| url.origin().ascii_serialization())
}

/// Edits provider `provider_id` (name, address, credential, auth,
/// egress). The official template keeps its address and auth; a one-click
/// record keeps its address and auth and egress (only its name and key
/// change).
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
pub(crate) fn edit(
    current: &Store,
    provider_id: &str,
    input: EditInput,
    listen: Option<SocketAddr>,
) -> Result<Store, TxError> {
    let mut next = current.clone();
    let Some(old) = current.provider(provider_id).cloned() else {
        return Err(TxError::ProviderMissing);
    };
    let official = old.template == Template::Official;
    let one_click = old.source.slot().is_some();
    let base_url = match &input.base_url {
        None => old.base_url.clone(),
        Some(_) if official => return Err(TxError::OfficialBaseUrl),
        Some(url) => {
            let url = normalize_base_url(url).map_err(TxError::BaseUrl)?;
            if one_click && url != old.base_url {
                return Err(TxError::OneClickLocked);
            }
            url
        }
    };
    let auth = match &input.auth {
        None => old.auth_style,
        Some(_) if official => return Err(TxError::OfficialAuth),
        Some(auth) => {
            let auth = parse_custom_auth(Some(auth))?;
            if one_click && auth != old.auth_style {
                return Err(TxError::OneClickLocked);
            }
            auth
        }
    };
    let same_destination = origin(&base_url).is_some()
        && origin(&base_url) == origin(&old.base_url)
        && auth == old.auth_style;
    let credential = match input.credential {
        Some(key) => {
            check_key(&key)?;
            if next
                .local_secret
                .as_ref()
                .is_some_and(|secret| secret.expose() == key.expose())
            {
                return Err(TxError::LocalSecret);
            }
            key
        }
        None if same_destination => old.credential.clone(),
        None => return Err(TxError::CredentialRequired),
    };
    let egress = match input.egress {
        None => old.egress.clone(),
        Some(_) if one_click => return Err(TxError::OneClickLocked),
        Some(EgressEdit::Mode(mode)) => match mode.as_str() {
            "inherit" | "system" | "direct" => {
                EgressSetting::parse(&mode).map_err(TxError::Egress)?
            }
            _ => {
                return Err(TxError::Egress(anyhow::anyhow!(
                    "egress must be inherit, system, direct or an http:// proxy URL"
                )));
            }
        },
        Some(EgressEdit::ProxyKeep) => {
            if old.egress.mode != "proxy" || old.egress.url.is_none() {
                return Err(TxError::EgressKeepWithoutProxy);
            }
            old.egress.clone()
        }
        Some(EgressEdit::ProxyReplace(url)) => {
            let parsed = EgressSetting::parse(url.expose()).map_err(TxError::Egress)?;
            if parsed.mode != "proxy" {
                return Err(TxError::Egress(anyhow::anyhow!(
                    "egress proxy must be an http:// URL"
                )));
            }
            parsed
        }
    };
    let name =
        match input.name {
            None => old.name.clone(),
            Some(name) => {
                if !store::valid_name(&name) {
                    return Err(TxError::NameInvalid);
                }
                if current.providers.iter().any(|provider| {
                    provider.id != old.id && provider.name.eq_ignore_ascii_case(&name)
                }) {
                    return Err(TxError::NameTaken(name));
                }
                name
            }
        };
    let provider = next
        .providers
        .iter_mut()
        .find(|provider| provider.id == old.id)
        .expect("the provider exists");
    let changed = provider.name != name
        || provider.base_url != base_url
        || provider.auth_style != auth
        || provider.credential != credential
        || provider.egress != egress;
    provider.name = name;
    provider.base_url = base_url;
    provider.auth_style = auth;
    provider.credential = credential;
    provider.egress = egress;
    if changed {
        provider.updated_at = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    }
    let mut checked = next.clone();
    checked.revision = checked.revision.max(1);
    checked.validate(listen).map_err(TxError::Invalid)?;
    Ok(next)
}

// ------------------------------------------------------------------ Remove and use

/// `provider rm`: the provider, every profile that uses it and its legacy
/// grant go; the active provider is refused.
pub(crate) fn remove(current: &Store, provider_id: &str) -> Result<Store, TxError> {
    let Some(provider) = current.provider(provider_id) else {
        return Err(TxError::ProviderMissing);
    };
    // Any tier of the active profile (§2.7).
    if current
        .active_profile()
        .is_some_and(|profile| profile.uses(&provider.id))
    {
        return Err(TxError::ActiveProvider(provider.name.clone()));
    }
    let mut next = current.clone();
    next.providers.retain(|p| p.id != provider_id);
    next.profiles.retain(|profile| !profile.uses(provider_id));
    next.legacy_grants
        .retain(|grant| grant.provider != provider_id);
    Ok(next)
}

/// The profiles `provider rm` removes with the provider: every profile any
/// of whose tiers sends to it (names, in store order).
pub(crate) fn cascaded_profiles(current: &Store, provider_id: &str) -> Vec<String> {
    current
        .profiles_using(provider_id)
        .into_iter()
        .map(|profile| profile.name.clone())
        .collect()
}

/// One tier's change in a profile edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TierEdit {
    /// `{"op":"set","model":…}` / `--<tier> <model>` or `-` (`None`: send
    /// the requested name). The tier keeps its provider; a family tier
    /// without an override gets one on the default tier's provider.
    Set(Option<String>),
    /// `{"op":"remove"}` / `--<tier> inherit`: no override (the default
    /// tier's provider, the requested name).
    Remove,
}

/// A profile edit; absent fields keep what is stored.
#[derive(Clone, Debug, Default)]
pub(crate) struct ProfileEditInput {
    pub(crate) passthrough: Option<bool>,
    pub(crate) tiers: Vec<(MapTier, TierEdit)>,
    /// Back to one provider (the default tier's), nothing mapped,
    /// passthrough on; applied before nothing else (exclusive).
    pub(crate) reset: bool,
}

/// What a profile edit commits.
pub(crate) enum ProfileEditPlan {
    /// The result, normalized (§2.3 folding), is what is stored.
    Unchanged,
    Commit(Box<Store>),
}

/// Edits the mapping of profile `profile_id`. Providers come only from the
/// store: an edit never moves a tier to another provider; it may keep one
/// that is already there, but never removes it (only `reset` does).
pub(crate) fn edit_profile(
    current: &Store,
    profile_id: &str,
    input: &ProfileEditInput,
) -> Result<ProfileEditPlan, TxError> {
    let Some(profile) = current.profile(profile_id) else {
        return Err(TxError::ProfileMissing);
    };
    let before = profile.mapping();
    let mut mapping = if input.reset {
        MappingProfile::single(before.default.provider.clone())
    } else {
        before.clone()
    };
    if let Some(passthrough) = input.passthrough {
        mapping.passthrough = passthrough;
    }
    for (tier, edit) in &input.tiers {
        let default_provider = mapping.default.provider.clone();
        let slot = match tier {
            MapTier::Default => {
                match edit {
                    TierEdit::Set(model) => mapping.default.model = model.clone(),
                    TierEdit::Remove => return Err(TxError::DefaultInherit),
                }
                continue;
            }
            MapTier::Opus => &mut mapping.opus,
            MapTier::Sonnet => &mut mapping.sonnet,
            MapTier::Haiku => &mut mapping.haiku,
            MapTier::Fable => &mut mapping.fable,
        };
        match edit {
            TierEdit::Set(model) => {
                let provider = slot
                    .as_ref()
                    .map_or(default_provider, |target| target.provider.clone());
                *slot = Some(TierTarget {
                    provider,
                    model: model.clone(),
                });
            }
            TierEdit::Remove => {
                if slot
                    .as_ref()
                    .is_some_and(|target| target.provider != default_provider)
                {
                    return Err(TxError::CrossProviderRemove(*tier));
                }
                *slot = None;
            }
        }
    }
    check_profile(&mapping).map_err(TxError::Mapping)?;
    if mapping.folded() == before.folded() {
        // A schema 2 file whose profiles all fit schema 1 (hand-written, or
        // with overrides that change nothing): a reset writes it back as
        // schema 1, so the way back to an older version always works.
        if input.reset
            && current.schema >= store::SCHEMA_V2
            && current.written_schema() == store::SCHEMA_V1
        {
            return Ok(ProfileEditPlan::Commit(Box::new(current.clone())));
        }
        return Ok(ProfileEditPlan::Unchanged);
    }
    let mut next = current.clone();
    let edited = next
        .profiles
        .iter_mut()
        .find(|profile| profile.id == profile_id)
        .expect("the profile exists");
    edited.set_mapping(&mapping.folded());
    let mut checked = next.clone();
    checked.revision = checked.revision.max(1);
    checked.validate(None).map_err(TxError::Invalid)?;
    Ok(ProfileEditPlan::Commit(Box::new(next)))
}

/// Whether committing `next` over `current` writes the first schema 2
/// store: the store on disk is schema 1 (or missing) and `next` is not
/// (§2.4). Such a commit needs the running proxy's capabilities first.
pub(crate) fn is_schema_upgrade(current: Option<&Store>, next: &Store) -> bool {
    current.map_or(store::SCHEMA_V1, |store| store.schema) < store::SCHEMA_V2
        && next.written_schema() >= store::SCHEMA_V2
}

/// Whether a commit may write the first schema 2 store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Upgrade {
    /// Refused (the caller has not asked the running proxy).
    Refuse,
    /// The caller checked the running proxy's capabilities (§2.4).
    Checked,
}

/// Commits a pure mapping change (`profile edit`, §2.5): `switch` without
/// a config.json or settings step (the default tier's provider, so the
/// projection, does not change), even when config.json disagrees with the
/// store (that is reported elsewhere, never rewritten by a mapping edit).
pub(crate) fn commit_mapping(
    paths: &StorePaths,
    current: (&Store, &str),
    next: Store,
    listen: Option<SocketAddr>,
    upgrade: Upgrade,
    floor_read: store::FloorRead,
) -> Result<CommitOutcome> {
    if upgrade == Upgrade::Refuse && is_schema_upgrade(Some(current.0), &next) {
        bail!(SCHEMA_UPGRADE_UNCHECKED);
    }
    if next.projection() != current.0.projection() {
        bail!("a mapping change must keep the default tier's provider");
    }
    store::commit_with(
        paths,
        Some(current),
        Op::Switch,
        next,
        None,
        SettingsStep::None,
        listen,
        floor_read,
    )
}

/// `profile use`: nothing to commit when the profile is already selected.
pub(crate) enum UsePlan {
    AlreadySelected,
    Switch(Box<Store>),
}

pub(crate) fn use_profile(current: &Store, profile_id: &str) -> UsePlan {
    if current.active.claude.as_deref() == Some(profile_id) {
        return UsePlan::AlreadySelected;
    }
    let mut next = current.clone();
    next.active.claude = Some(profile_id.to_string());
    UsePlan::Switch(Box::new(next))
}

// ------------------------------------------------------------------ Commit

/// The error of a commit that would write the first schema 2 store without
/// the capabilities check.
pub(crate) const SCHEMA_UPGRADE_UNCHECKED: &str =
    "refusing to write the first schema 2 store without checking the running proxy";

/// Commits `next` with config.json's Claude route following the
/// projection (the caller holds both locks). Nothing is printed: warnings
/// and a settings step that did not run are in the outcome.
#[allow(clippy::too_many_arguments)]
pub(crate) fn commit(
    paths: &StorePaths,
    current: Option<(&Store, &str)>,
    config: &AppConfig,
    op: Op,
    next: Store,
    settings_step: SettingsStep,
    floor_read: store::FloorRead,
    upgrade: Upgrade,
) -> Result<CommitOutcome> {
    if upgrade == Upgrade::Refuse && is_schema_upgrade(current.map(|(store, _)| store), &next) {
        bail!(SCHEMA_UPGRADE_UNCHECKED);
    }
    let mut target = config.clone();
    target.providers.claude = next.projection();
    let config_target = (target != *config).then_some(&target);
    store::commit_with(
        paths,
        current,
        op,
        next,
        config_target,
        settings_step,
        config.listen.parse().ok(),
        floor_read,
    )
}
