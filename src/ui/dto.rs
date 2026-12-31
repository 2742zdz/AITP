//! What the page receives: whitelist structures built field by field.
//! No store type is serialized here, and no field holds a secret type
//! (`dto_never_names_a_secret_type` reads this file and fails if one
//! appears); credentials appear only as their masked tail.

use super::state::{Classified, ReceiptView, Repair, Settings, StoreView};
use crate::agy_providers::{AgyUiInspect, AgyUiRepair};
use crate::codex_providers::{CodexUiInspect, CodexUiRepair};
use crate::grok_providers::{GrokUiInspect, GrokUiRepair};
use crate::model_map::Tier as MapTier;
use crate::model_map::decide::Rule;
use crate::provider_cli::{Probe, SavedStatus};
use crate::provider_store::{Store, Template};
use crate::redact;
use crate::simple_provider_store::SimpleProviderStore;
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Serialize)]
pub(crate) struct RepairDto {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    /// `null` when the path could not be put in a command safely.
    pub(crate) command: Option<String>,
    /// The manual steps instead (`null` when there is a command). Both
    /// `null` only for `foreign_owner` (nothing for this user to run).
    pub(crate) manual: Option<String>,
}

impl From<&Repair> for RepairDto {
    fn from(repair: &Repair) -> Self {
        Self {
            code: repair.code,
            message: repair.message.to_string(),
            command: repair.command.clone(),
            manual: repair.manual.clone(),
        }
    }
}

#[derive(Serialize)]
pub(crate) struct EgressDto {
    pub(crate) mode: String,
    /// `http://host:port`, marked when credentials are set; never the
    /// credentials.
    pub(crate) proxy: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct ProviderDto {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) template: &'static str,
    pub(crate) protocol: String,
    pub(crate) base_url: String,
    pub(crate) auth: &'static str,
    pub(crate) credential: String,
    pub(crate) egress: EgressDto,
    pub(crate) source: &'static str,
    pub(crate) active: bool,
    /// Plain HTTP to a host that is not this machine (warned before a
    /// test).
    pub(crate) plain_http_remote: bool,
    /// Every tier that sends to this provider (a family tier without an
    /// override sends to its profile's default provider).
    pub(crate) used_by: Vec<UseDto>,
    /// The profiles deleting this provider removes with it.
    pub(crate) removes: Vec<String>,
    /// A tier of the active profile sends to it (it cannot be deleted).
    pub(crate) in_active_route: bool,
}

#[derive(Serialize)]
pub(crate) struct UseDto {
    pub(crate) profile_id: String,
    pub(crate) tier: &'static str,
}

/// One tier of a profile as it routes now.
#[derive(Serialize)]
pub(crate) struct TierDto {
    /// `opus`, `sonnet`, `haiku`, `fable` or `default` ("other").
    pub(crate) tier: &'static str,
    /// `inherit`: no override (the default tier's provider, the requested
    /// name); `keep`: an override sending the requested name; `model`: an
    /// override sending `model`. The default tier is `keep` or `model`.
    pub(crate) state: &'static str,
    /// Where the tier sends.
    pub(crate) provider_id: String,
    pub(crate) model: Option<String>,
    /// `false`: no model and passthrough off, refused locally.
    pub(crate) forwards: bool,
}

/// One row of the saved profile's preview (the decision requests get).
#[derive(Serialize)]
pub(crate) struct PreviewDto {
    pub(crate) name: &'static str,
    pub(crate) tier: Option<&'static str>,
    pub(crate) provider_id: Option<String>,
    pub(crate) sent: Option<String>,
    /// `mapped`, `already_target` or `passthrough`; `null` when refused.
    pub(crate) rule: Option<&'static str>,
    /// The refusal kind; `null` when sent.
    pub(crate) refused: Option<&'static str>,
}

/// A model variable of the Claude settings under the active mapping
/// profile (only a hint; the settings are never changed).
/// Only the variable's name and how it is handled: never its value (a
/// settings variable may hold anything, a key included).
#[derive(Serialize)]
pub(crate) struct HintDto {
    pub(crate) variable: &'static str,
    /// The tier whose target it is; `null`: handled as "other".
    pub(crate) tier: Option<&'static str>,
}

#[derive(Serialize)]
pub(crate) struct ProfileDto {
    pub(crate) id: String,
    pub(crate) name: String,
    /// The default tier's provider.
    pub(crate) provider_id: String,
    /// The default tier's model (`null`: the requested name).
    pub(crate) model: Option<String>,
    pub(crate) active: bool,
    pub(crate) source: &'static str,
    pub(crate) passthrough: bool,
    /// The tiers send to more than one provider.
    pub(crate) cross_provider: bool,
    /// Five rows, in the page's order (Opus, Sonnet, Haiku, Fable, other).
    pub(crate) tiers: Vec<TierDto>,
    pub(crate) preview: Vec<PreviewDto>,
}

#[derive(Serialize)]
pub(crate) struct ReceiptDto {
    pub(crate) status: &'static str,
    pub(crate) applied_active: Option<String>,
    pub(crate) applied_revision: Option<u64>,
}

#[derive(Serialize)]
pub(crate) struct ProxyDto {
    /// applied | pending | refused | running | not_running | foreign |
    /// unsupported | user_mismatch | unknown
    pub(crate) state: &'static str,
    pub(crate) observed_at: String,
    pub(crate) applied_revision: Option<u64>,
    pub(crate) applied_profile: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct SimpleProviderDto {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) base_url: String,
    pub(crate) credential: String,
    pub(crate) egress: EgressDto,
    pub(crate) source: String,
    pub(crate) active: bool,
    pub(crate) plain_http_remote: bool,
}

#[derive(Serialize)]
pub(crate) struct SimpleReceiptDto {
    pub(crate) status: &'static str,
    pub(crate) applied_active: Option<String>,
    pub(crate) applied_revision: Option<u64>,
    pub(crate) error: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct CodexSnapshotDto {
    pub(crate) supported: bool,
    pub(crate) configured: bool,
    pub(crate) pending_migration: bool,
    pub(crate) baseline: Option<String>,
    pub(crate) revision: Option<u64>,
    pub(crate) active_id: Option<String>,
    pub(crate) providers: Vec<SimpleProviderDto>,
    pub(crate) receipt: SimpleReceiptDto,
    pub(crate) repair: Option<RepairDto>,
}

#[derive(Serialize)]
pub(crate) struct AgyListenerDto {
    pub(crate) status: &'static str,
    pub(crate) mode: Option<&'static str>,
    pub(crate) listen: Option<String>,
    pub(crate) readiness_ok: bool,
}

#[derive(Serialize)]
pub(crate) struct AntigravitySnapshotDto {
    pub(crate) supported: bool,
    pub(crate) configured: bool,
    pub(crate) pending_migration: bool,
    pub(crate) baseline: Option<String>,
    pub(crate) revision: Option<u64>,
    pub(crate) active_id: Option<String>,
    pub(crate) providers: Vec<SimpleProviderDto>,
    pub(crate) receipt: SimpleReceiptDto,
    pub(crate) listener_status: AgyListenerDto,
    pub(crate) repair: Option<RepairDto>,
}

#[derive(Serialize)]
pub(crate) struct GrokListenerDto {
    pub(crate) status: &'static str,
    pub(crate) mode: Option<&'static str>,
    pub(crate) listen: Option<String>,
    pub(crate) readiness_ok: bool,
}

#[derive(Serialize)]
pub(crate) struct GrokSnapshotDto {
    pub(crate) supported: bool,
    pub(crate) configured: bool,
    pub(crate) pending_migration: bool,
    pub(crate) baseline: Option<String>,
    pub(crate) revision: Option<u64>,
    pub(crate) active_id: Option<String>,
    pub(crate) providers: Vec<SimpleProviderDto>,
    pub(crate) receipt: SimpleReceiptDto,
    pub(crate) listener_status: GrokListenerDto,
    pub(crate) repair: Option<RepairDto>,
}

#[derive(Serialize)]
pub(crate) struct SnapshotDto {
    pub(crate) mode: &'static str,
    pub(crate) repair: Option<RepairDto>,
    pub(crate) baseline: Option<String>,
    pub(crate) revision: Option<u64>,
    pub(crate) saved_active: Option<String>,
    pub(crate) providers: Vec<ProviderDto>,
    pub(crate) profiles: Vec<ProfileDto>,
    pub(crate) settings: &'static str,
    pub(crate) receipt: ReceiptDto,
    pub(crate) proxy: ProxyDto,
    pub(crate) listen: Option<String>,
    pub(crate) notice: Option<String>,
    pub(crate) version: &'static str,
    /// The schema of providers.json on disk (`null` without a store).
    pub(crate) store_schema: Option<u64>,
    /// What the receipt on disk says about exactly the saved store:
    /// `applied`, `refused` (the proxy does not read its schema) or
    /// `unconfirmed`; `null` without a store or a readable receipt.
    pub(crate) saved_status: Option<&'static str>,
    pub(crate) model_hints: Vec<HintDto>,
    pub(crate) codex: CodexSnapshotDto,
    pub(crate) antigravity: AntigravitySnapshotDto,
    pub(crate) grok: GrokSnapshotDto,
}

fn plain_http_remote(base_url: &str) -> bool {
    let Ok(url) = url::Url::parse(base_url) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) => !ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => !ip.is_loopback(),
        Some(url::Host::Domain(host)) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            host != "localhost" && !host.ends_with(".localhost")
        }
        None => true,
    }
}

pub(crate) fn providers(store: &Store) -> Vec<ProviderDto> {
    let active = store.active_provider_id();
    store
        .providers
        .iter()
        .map(|provider| ProviderDto {
            id: provider.id.clone(),
            name: provider.name.clone(),
            template: match provider.template {
                Template::Official => "official",
                Template::Custom => "custom",
            },
            protocol: provider.protocol.clone(),
            base_url: redact::url(&provider.base_url),
            auth: provider.auth_style.label(),
            credential: redact::last4(provider.credential.expose()),
            egress: EgressDto {
                mode: provider.egress.mode.clone(),
                proxy: (provider.egress.mode == "proxy").then(|| redact::egress(&provider.egress)),
            },
            source: if provider.source.slot().is_some() {
                "one_click"
            } else {
                "manual"
            },
            active: active == Some(provider.id.as_str()),
            plain_http_remote: plain_http_remote(&provider.base_url),
            used_by: store
                .profiles
                .iter()
                .flat_map(|profile| {
                    let mapping = profile.mapping();
                    MapTier::ALL
                        .into_iter()
                        .filter(move |tier| mapping.effective(*tier).provider == provider.id)
                        .map(|tier| UseDto {
                            profile_id: profile.id.clone(),
                            tier: tier.key(),
                        })
                        .collect::<Vec<_>>()
                })
                .collect(),
            removes: store
                .profiles_using(&provider.id)
                .into_iter()
                .map(|profile| profile.id.clone())
                .collect(),
            in_active_route: store
                .active_profile()
                .is_some_and(|profile| profile.uses(&provider.id)),
        })
        .collect()
}

fn rule_code(rule: Rule) -> &'static str {
    match rule {
        Rule::Mapped => "mapped",
        Rule::AlreadyTarget => "already_target",
        Rule::Passthrough => "passthrough",
    }
}

pub(crate) fn profiles(store: &Store) -> Vec<ProfileDto> {
    store
        .profiles
        .iter()
        .map(|profile| {
            let mapping = profile.mapping();
            let tiers = MapTier::ALL
                .into_iter()
                .map(|tier| {
                    let effective = mapping.effective(tier);
                    TierDto {
                        tier: tier.key(),
                        state: match (mapping.tier(tier), effective.model) {
                            (None, _) => "inherit",
                            (Some(_), None) => "keep",
                            (Some(_), Some(_)) => "model",
                        },
                        provider_id: effective.provider.to_string(),
                        model: effective.model.map(str::to_string),
                        forwards: effective.model.is_some() || mapping.passthrough,
                    }
                })
                .collect();
            let preview = crate::provider_cli::PREVIEW_NAMES
                .iter()
                .map(
                    |name| match crate::model_map::plan::preview(&mapping, name) {
                        Ok(preview) => PreviewDto {
                            name,
                            tier: Some(preview.tier.key()),
                            provider_id: Some(preview.provider),
                            sent: Some(preview.model),
                            rule: Some(rule_code(preview.rule)),
                            refused: None,
                        },
                        Err(rejection) => PreviewDto {
                            name,
                            tier: None,
                            provider_id: None,
                            sent: None,
                            rule: None,
                            refused: Some(rejection.kind()),
                        },
                    },
                )
                .collect();
            ProfileDto {
                id: profile.id.clone(),
                name: profile.name.clone(),
                provider_id: profile.tiers.default.provider.clone(),
                model: profile.tiers.default.model.clone(),
                active: store.active.claude.as_deref() == Some(profile.id.as_str()),
                source: if profile.source.slot().is_some() {
                    "one_click"
                } else {
                    "manual"
                },
                passthrough: profile.passthrough,
                cross_provider: profile.is_cross_provider(),
                tiers,
                preview,
            }
        })
        .collect()
}

/// The settings model variables under the active profile, when it maps.
fn model_hints(env: Option<&Map<String, Value>>, store: &Store) -> Vec<HintDto> {
    let Some(profile) = store
        .active_profile()
        .filter(|profile| !profile.is_trivial())
    else {
        return Vec::new();
    };
    let Some(env) = env else {
        return Vec::new();
    };
    crate::provider_cli::model_hint_rows(env, &profile.mapping())
        .into_iter()
        .map(|hint| HintDto {
            variable: hint.variable,
            tier: hint.tier.map(MapTier::key),
        })
        .collect()
}

/// The proxy observation compared with the saved store.
pub(crate) fn proxy(
    probe: Option<&Probe>,
    classified: &Classified,
    observed_at: String,
) -> ProxyDto {
    let saved = classified.current();
    let (state, applied_revision, applied_profile) = match probe {
        None => ("unknown", None, None),
        Some(Probe::NotRunning) => ("not_running", None, None),
        Some(Probe::Foreign(_)) => ("foreign", None, None),
        Some(Probe::Unsupported) => ("unsupported", None, None),
        Some(Probe::Error(_)) => ("unknown", None, None),
        Some(Probe::State(receipt)) => {
            let user = crate::provider_store::current_user();
            let applied = &receipt.applied;
            let state = if receipt.user != user && receipt.user != "unknown" && user != "unknown" {
                "user_mismatch"
            } else {
                match saved {
                    None => "running",
                    Some((store, digest)) => {
                        let same = applied.store_id.as_deref() == Some(store.store_id.as_str())
                            && applied.revision == store.revision
                            && applied.store_sha256.as_deref() == Some(digest);
                        let refused = receipt
                            .last_refused
                            .as_ref()
                            .is_some_and(|refused| refused.store_sha256.as_deref() == Some(digest));
                        if same {
                            "applied"
                        } else if refused {
                            "refused"
                        } else {
                            "pending"
                        }
                    }
                }
            };
            (
                state,
                Some(applied.revision),
                applied.active_profile.clone(),
            )
        }
    };
    ProxyDto {
        state,
        observed_at,
        applied_revision,
        applied_profile,
    }
}

fn simple_providers(store: &SimpleProviderStore, pending: bool) -> Vec<SimpleProviderDto> {
    store
        .providers
        .iter()
        .map(|provider| SimpleProviderDto {
            id: if pending {
                "(pending)".to_string()
            } else {
                provider.id.clone()
            },
            name: provider.name.clone(),
            base_url: redact::url(&provider.base_url),
            credential: redact::last4(provider.api_key.expose()),
            egress: EgressDto {
                mode: provider.egress.mode.clone(),
                proxy: (provider.egress.mode == "proxy").then(|| redact::egress(&provider.egress)),
            },
            source: provider.source.clone(),
            active: store.active_id == provider.id,
            plain_http_remote: plain_http_remote(&provider.base_url),
        })
        .collect()
}

pub(crate) fn codex_repair(repair: &CodexUiRepair) -> RepairDto {
    RepairDto {
        code: repair.code,
        message: repair.message.clone(),
        command: repair.command.clone(),
        manual: None,
    }
}

pub(crate) fn agy_repair(repair: &AgyUiRepair) -> RepairDto {
    RepairDto {
        code: repair.code,
        message: repair.message.clone(),
        command: repair.command.clone(),
        manual: None,
    }
}

pub(crate) fn grok_repair(repair: &GrokUiRepair) -> RepairDto {
    RepairDto {
        code: repair.code,
        message: repair.message.clone(),
        command: repair.command.clone(),
        manual: None,
    }
}

pub(crate) fn codex_snapshot(
    supported: bool,
    inspect: Option<&CodexUiInspect>,
    override_repair: Option<&Repair>,
) -> CodexSnapshotDto {
    if !supported {
        return CodexSnapshotDto {
            supported: false,
            configured: false,
            pending_migration: false,
            baseline: None,
            revision: None,
            active_id: None,
            providers: Vec::new(),
            receipt: SimpleReceiptDto {
                status: "missing",
                applied_active: None,
                applied_revision: None,
                error: None,
            },
            repair: None,
        };
    }
    if let Some(repair) = override_repair {
        return CodexSnapshotDto {
            supported: true,
            configured: false,
            pending_migration: false,
            baseline: None,
            revision: None,
            active_id: None,
            providers: Vec::new(),
            receipt: SimpleReceiptDto {
                status: "unconfirmed",
                applied_active: None,
                applied_revision: None,
                error: None,
            },
            repair: Some(RepairDto::from(repair)),
        };
    }
    let Some(inspect) = inspect else {
        return CodexSnapshotDto {
            supported: true,
            configured: false,
            pending_migration: false,
            baseline: Some("absent".to_string()),
            revision: None,
            active_id: None,
            providers: Vec::new(),
            receipt: SimpleReceiptDto {
                status: "missing",
                applied_active: None,
                applied_revision: None,
                error: None,
            },
            repair: None,
        };
    };
    let (revision, active_id, providers) = match &inspect.store {
        Some(store) => (
            if inspect.pending_migration {
                Some(0)
            } else {
                Some(store.revision)
            },
            if inspect.pending_migration || store.active_id.is_empty() {
                None
            } else {
                Some(store.active_id.clone())
            },
            simple_providers(store, inspect.pending_migration),
        ),
        None => (None, None, Vec::new()),
    };
    CodexSnapshotDto {
        supported: true,
        configured: inspect.configured,
        pending_migration: inspect.pending_migration,
        baseline: inspect.baseline.clone(),
        revision,
        active_id,
        providers,
        receipt: SimpleReceiptDto {
            status: inspect.receipt.status,
            applied_active: inspect.receipt.applied_active.clone(),
            applied_revision: inspect.receipt.applied_revision,
            error: inspect.receipt.error.clone(),
        },
        repair: inspect.repair.as_ref().map(codex_repair),
    }
}

pub(crate) fn antigravity_snapshot(
    supported: bool,
    inspect: Option<&AgyUiInspect>,
    override_repair: Option<&Repair>,
) -> AntigravitySnapshotDto {
    if !supported {
        return AntigravitySnapshotDto {
            supported: false,
            configured: false,
            pending_migration: false,
            baseline: None,
            revision: None,
            active_id: None,
            providers: Vec::new(),
            receipt: SimpleReceiptDto {
                status: "missing",
                applied_active: None,
                applied_revision: None,
                error: None,
            },
            listener_status: AgyListenerDto {
                status: "not_running",
                mode: None,
                listen: None,
                readiness_ok: false,
            },
            repair: None,
        };
    }
    if let Some(repair) = override_repair {
        return AntigravitySnapshotDto {
            supported: true,
            configured: false,
            pending_migration: false,
            baseline: None,
            revision: None,
            active_id: None,
            providers: Vec::new(),
            receipt: SimpleReceiptDto {
                status: "unconfirmed",
                applied_active: None,
                applied_revision: None,
                error: None,
            },
            listener_status: AgyListenerDto {
                status: "unknown",
                mode: None,
                listen: None,
                readiness_ok: false,
            },
            repair: Some(RepairDto::from(repair)),
        };
    }
    let Some(inspect) = inspect else {
        return AntigravitySnapshotDto {
            supported: true,
            configured: false,
            pending_migration: false,
            baseline: Some("absent".to_string()),
            revision: None,
            active_id: None,
            providers: Vec::new(),
            receipt: SimpleReceiptDto {
                status: "missing",
                applied_active: None,
                applied_revision: None,
                error: None,
            },
            listener_status: AgyListenerDto {
                status: "not_running",
                mode: None,
                listen: None,
                readiness_ok: false,
            },
            repair: None,
        };
    };
    let (revision, active_id, providers) = match &inspect.store {
        Some(store) => (
            if inspect.pending_migration {
                Some(0)
            } else {
                Some(store.revision)
            },
            if inspect.pending_migration || store.active_id.is_empty() {
                None
            } else {
                Some(store.active_id.clone())
            },
            simple_providers(store, inspect.pending_migration),
        ),
        None => (None, None, Vec::new()),
    };
    AntigravitySnapshotDto {
        supported: true,
        configured: inspect.configured,
        pending_migration: inspect.pending_migration,
        baseline: inspect.baseline.clone(),
        revision,
        active_id,
        providers,
        receipt: SimpleReceiptDto {
            status: inspect.receipt.status,
            applied_active: inspect.receipt.applied_active.clone(),
            applied_revision: inspect.receipt.applied_revision,
            error: inspect.receipt.error.clone(),
        },
        listener_status: AgyListenerDto {
            status: inspect.listener_status.status,
            mode: inspect.listener_status.mode,
            listen: inspect.listener_status.listen.clone(),
            readiness_ok: inspect.listener_status.readiness_ok,
        },
        repair: inspect.repair.as_ref().map(agy_repair),
    }
}

pub(crate) fn grok_snapshot(
    supported: bool,
    inspect: Option<&GrokUiInspect>,
    override_repair: Option<&Repair>,
) -> GrokSnapshotDto {
    if !supported {
        return GrokSnapshotDto {
            supported: false,
            configured: false,
            pending_migration: false,
            baseline: None,
            revision: None,
            active_id: None,
            providers: Vec::new(),
            receipt: SimpleReceiptDto {
                status: "missing",
                applied_active: None,
                applied_revision: None,
                error: None,
            },
            listener_status: GrokListenerDto {
                status: "not_running",
                mode: None,
                listen: None,
                readiness_ok: false,
            },
            repair: None,
        };
    }
    if let Some(repair) = override_repair {
        return GrokSnapshotDto {
            supported: true,
            configured: false,
            pending_migration: false,
            baseline: None,
            revision: None,
            active_id: None,
            providers: Vec::new(),
            receipt: SimpleReceiptDto {
                status: "unconfirmed",
                applied_active: None,
                applied_revision: None,
                error: None,
            },
            listener_status: GrokListenerDto {
                status: "unknown",
                mode: None,
                listen: None,
                readiness_ok: false,
            },
            repair: Some(RepairDto::from(repair)),
        };
    }
    let Some(inspect) = inspect else {
        return GrokSnapshotDto {
            supported: true,
            configured: false,
            pending_migration: false,
            baseline: Some("absent".to_string()),
            revision: None,
            active_id: None,
            providers: Vec::new(),
            receipt: SimpleReceiptDto {
                status: "missing",
                applied_active: None,
                applied_revision: None,
                error: None,
            },
            listener_status: GrokListenerDto {
                status: "not_running",
                mode: None,
                listen: None,
                readiness_ok: false,
            },
            repair: None,
        };
    };
    let (revision, active_id, providers) = match &inspect.store {
        Some(store) => (
            if inspect.pending_migration {
                Some(0)
            } else {
                Some(store.revision)
            },
            if inspect.pending_migration || store.active_id.is_empty() {
                None
            } else {
                Some(store.active_id.clone())
            },
            simple_providers(store, inspect.pending_migration),
        ),
        None => (None, None, Vec::new()),
    };
    GrokSnapshotDto {
        supported: true,
        configured: inspect.configured,
        pending_migration: inspect.pending_migration,
        baseline: inspect.baseline.clone(),
        revision,
        active_id,
        providers,
        receipt: SimpleReceiptDto {
            status: inspect.receipt.status,
            applied_active: inspect.receipt.applied_active.clone(),
            applied_revision: inspect.receipt.applied_revision,
            error: inspect.receipt.error.clone(),
        },
        listener_status: GrokListenerDto {
            status: inspect.listener_status.status,
            mode: inspect.listener_status.mode,
            listen: inspect.listener_status.listen.clone(),
            readiness_ok: inspect.listener_status.readiness_ok,
        },
        repair: inspect.repair.as_ref().map(grok_repair),
    }
}

pub(crate) fn snapshot(
    classified: &Classified,
    settings: Settings,
    env: Option<&Map<String, Value>>,
    proxy: ProxyDto,
    codex: CodexSnapshotDto,
    antigravity: AntigravitySnapshotDto,
    grok: GrokSnapshotDto,
) -> SnapshotDto {
    let receipt = match &classified.receipt {
        ReceiptView::Present(receipt) => ReceiptDto {
            status: "present",
            applied_active: receipt.applied.active_profile.clone(),
            applied_revision: Some(receipt.applied.revision),
        },
        other => ReceiptDto {
            status: other.code(),
            applied_active: None,
            applied_revision: None,
        },
    };
    let (revision, saved_active, providers, profiles) = match &classified.store {
        Some(StoreView::Present(store, _)) => (
            Some(store.revision),
            store.active.claude.clone(),
            self::providers(store),
            self::profiles(store),
        ),
        _ => (None, None, Vec::new(), Vec::new()),
    };
    let (store_schema, saved_status, model_hints) = match &classified.store {
        Some(StoreView::Present(store, digest)) => (
            Some(store.schema),
            match &classified.receipt {
                ReceiptView::Present(receipt) => Some(
                    match crate::provider_cli::saved_status(receipt, store, digest) {
                        SavedStatus::Applied => "applied",
                        SavedStatus::Refused => "refused",
                        SavedStatus::Unconfirmed => "unconfirmed",
                    },
                ),
                _ => None,
            },
            self::model_hints(env, store),
        ),
        _ => (None, None, Vec::new()),
    };
    SnapshotDto {
        mode: if classified.repair.is_some() {
            "repair"
        } else {
            "ok"
        },
        repair: classified.repair.as_ref().map(RepairDto::from),
        baseline: classified.baseline(),
        revision,
        saved_active,
        providers,
        profiles,
        settings: settings.code(),
        receipt,
        proxy,
        listen: classified
            .config
            .as_ref()
            .map(|config| config.listen.clone()),
        notice: classified.notice.clone(),
        version: crate::runtime::version(),
        store_schema,
        saved_status,
        model_hints,
        codex,
        antigravity,
        grok,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dto_never_names_a_secret_type() {
        let source = include_str!("dto.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        for word in [
            "Secret",
            "Zeroizing",
            "Provider {",
            "&Provider",
            ": Store",
            "Vec<Provider>",
        ] {
            let hits = code
                .lines()
                .filter(|line| line.contains("pub(crate)") && line.contains(word))
                .count();
            assert_eq!(hits, 0, "a DTO field names {word}");
        }
        assert!(
            !code.contains("Secret"),
            "dto.rs must not use the Secret type"
        );
    }
}
