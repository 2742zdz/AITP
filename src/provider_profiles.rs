//! Provider profiles: the opt-in feature switch, and the routes the local
//! proxy builds from the provider store at startup (the active profile's
//! provider, the local secret and the legacy grants), the inbound credential
//! check on the Claude Code main entry and the Claude Desktop guard.
//!
//! A distribution turns the feature on through `run_with`; with it off
//! nothing in this module runs and the kernel behaves exactly as before.
//! Text here takes the program name as a positional argument ([`bin`]).

use crate::brand::BRAND;
use crate::provider_store::{AuthStyle, Store, Template, sha256_bytes};
use crate::upstream_proxy::EgressChoice;
use anyhow::{Result, bail};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Optional kernel features a distribution's entry point turns on
/// (`run_with`). `Features::none()` is the behavior of `run`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    pub(crate) provider_profiles: bool,
}

impl Features {
    /// No optional feature.
    pub const fn none() -> Self {
        Self {
            provider_profiles: false,
        }
    }

    /// Several Claude Code providers and profiles, a local secret in the
    /// Claude settings, and the `provider` / `profile` commands. Only for a
    /// distribution without a Gateway extension.
    pub const fn provider_profiles() -> Self {
        Self {
            provider_profiles: true,
        }
    }
}

static FEATURES: OnceLock<Features> = OnceLock::new();

/// Installs the features once per process; another set is refused.
pub(crate) fn install(features: Features) -> Result<()> {
    install_into(&FEATURES, features)
}

fn install_into(slot: &OnceLock<Features>, features: Features) -> Result<()> {
    if *slot.get_or_init(|| features) != features {
        bail!("this process already runs with other kernel features");
    }
    Ok(())
}

/// Whether provider profiles are on in this process.
pub(crate) fn enabled() -> bool {
    FEATURES
        .get()
        .is_some_and(|features| features.provider_profiles)
}

/// The program name, for profile text (a positional argument, never a
/// named brand placeholder).
pub(crate) fn bin() -> &'static str {
    BRAND.binary_name
}

/// Largest inbound credential accepted (also the stored credential bound).
pub(crate) const MAX_CREDENTIAL_BYTES: usize = 4096;

/// Status of the store the proxy loaded at startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StoreStatus {
    /// Profiles provably never enabled here: requests keep today's behavior.
    Inactive,
    /// No loadable store, but evidence (or no proof) that profiles were on.
    Unknown,
    /// A local secret exists and no profile is selected.
    NoActiveProfile,
    Active,
    /// The store could not be loaded (unreadable, corrupt, future schema).
    Broken(String),
}

impl StoreStatus {
    pub(crate) fn label(&self) -> String {
        match self {
            Self::Inactive => "inactive".to_string(),
            Self::Unknown => "unknown".to_string(),
            Self::NoActiveProfile => "no_active_profile".to_string(),
            Self::Active => "active".to_string(),
            Self::Broken(reason) => format!("broken ({reason})"),
        }
    }
}

/// The upstream of one provider, fixed for a request until its response
/// ends.
pub(crate) struct ProviderRoute {
    pub(crate) provider_id: String,
    pub(crate) name: String,
    pub(crate) base_url: String,
    pub(crate) credential: Zeroizing<String>,
    pub(crate) auth_style: AuthStyle,
    pub(crate) egress: EgressChoice,
}

impl std::fmt::Debug for ProviderRoute {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderRoute")
            .field("provider_id", &self.provider_id)
            .field("base_url", &self.base_url)
            .field("credential", &"[redacted]")
            .field("auth_style", &self.auth_style)
            .finish_non_exhaustive()
    }
}

/// Routes built from one store.
pub(crate) struct ActiveRoutes {
    pub(crate) status: StoreStatus,
    pub(crate) revision: u64,
    pub(crate) active: Option<Arc<ProviderRoute>>,
    secret_sha256: Option<[u8; 32]>,
    /// SHA-256 of a provider's credential → that provider's own route: only
    /// valid, unambiguous legacy grants.
    legacy: HashMap<[u8; 32], Arc<ProviderRoute>>,
}

impl ActiveRoutes {
    pub(crate) fn with_status(status: StoreStatus) -> Self {
        Self {
            status,
            revision: 0,
            active: None,
            secret_sha256: None,
            legacy: HashMap::new(),
        }
    }

    /// Routes of a loaded store. `settings_local_token` tells whether the
    /// Claude settings carry a token with the local-secret prefix (a store
    /// without a secret is then not proof that profiles were never on).
    pub(crate) fn from_store(store: &Store, settings_local_token: bool) -> Result<Self> {
        let route = |id: &str| -> Result<Arc<ProviderRoute>> {
            let provider = store
                .provider(id)
                .ok_or_else(|| anyhow::anyhow!("profile names a missing provider {id}"))?;
            Ok(Arc::new(ProviderRoute {
                provider_id: provider.id.clone(),
                name: provider.name.clone(),
                base_url: provider.base_url.clone(),
                credential: Zeroizing::new(provider.credential.expose().to_string()),
                auth_style: provider.auth_style,
                egress: provider.egress.choice()?,
            }))
        };
        let Some(secret) = store.local_secret.as_ref() else {
            let status = if settings_local_token {
                StoreStatus::Unknown
            } else {
                StoreStatus::Inactive
            };
            return Ok(Self {
                revision: store.revision,
                ..Self::with_status(status)
            });
        };
        let active = match store.active_provider_id() {
            Some(id) => Some(route(id)?),
            None => None,
        };
        let mut legacy = HashMap::new();
        for (digest, provider) in store.unambiguous_grants() {
            legacy.insert(digest, route(provider)?);
        }
        Ok(Self {
            status: if active.is_some() {
                StoreStatus::Active
            } else {
                StoreStatus::NoActiveProfile
            },
            revision: store.revision,
            active,
            secret_sha256: Some(sha256_bytes(secret.expose().as_bytes())),
            legacy,
        })
    }

    pub(crate) fn legacy_len(&self) -> usize {
        self.legacy.len()
    }
}

/// Provider profiles in a running proxy (B1: built once at startup; a
/// switch restarts the proxy).
pub(crate) struct ProfileRuntime {
    pub(crate) routes: ActiveRoutes,
    /// Why Claude Desktop requests that carry the route credential are
    /// refused, if they are.
    pub(crate) desktop_block: Option<String>,
}

/// What the main entry does with a forwarded Claude request.
#[derive(Debug)]
pub(crate) enum MainDecision {
    /// Profiles never enabled: today's behavior.
    Preserve,
    Forward(Arc<ProviderRoute>),
    /// Answered locally, never forwarded.
    Reply {
        status: u16,
        body: Vec<u8>,
        kind: &'static str,
    },
}

fn anthropic_error(error_type: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "error",
        "error": {"type": error_type, "message": message},
    }))
    .unwrap_or_default()
}

fn unavailable(message: String, kind: &'static str) -> MainDecision {
    MainDecision::Reply {
        status: 503,
        body: anthropic_error("api_error", &message),
        kind,
    }
}

fn unauthorized(message: String, kind: &'static str) -> MainDecision {
    MainDecision::Reply {
        status: 401,
        body: anthropic_error("authentication_error", &message),
        kind,
    }
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

fn has_oauth_beta(headers: &[(String, String)]) -> bool {
    header_values(headers, "anthropic-beta")
        .iter()
        .flat_map(|value| value.split(','))
        .any(|token| token.trim() == OAUTH_BETA)
}

pub(crate) const OAUTH_BETA: &str = "oauth-2025-04-20";

fn bearer(value: &str) -> Option<&str> {
    let (scheme, token) = value.trim().split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

impl ProfileRuntime {
    /// The decision for a forwarded path on the main entry
    /// (`api.anthropic.com`). The diagnosis text is chosen after the
    /// authorization decision and never changes it.
    pub(crate) fn decide(&self, headers: &[(String, String)]) -> MainDecision {
        let bin = bin();
        let routes = &self.routes;
        match &routes.status {
            StoreStatus::Inactive => {
                // A proxy started before the store existed must not forward a
                // local secret that settings published meanwhile.
                let prefix = format!("{bin}-local-");
                let carries_secret = header_values(headers, "authorization")
                    .iter()
                    .filter_map(|value| bearer(value))
                    .chain(header_values(headers, "x-api-key"))
                    .any(|token| token.trim().starts_with(&prefix));
                if carries_secret {
                    return unavailable(
                        format!(
                            "{bin} is switching to provider profiles; retry after the proxy restarts (`{bin} restart`)"
                        ),
                        "restart_pending",
                    );
                }
                return MainDecision::Preserve;
            }
            StoreStatus::Unknown => {
                return unavailable(
                    format!(
                        "{bin} cannot confirm the provider configuration yet (providers.json missing or busy); retry, or run `{bin} doctor`"
                    ),
                    "unknown",
                );
            }
            StoreStatus::NoActiveProfile => {
                return unavailable(
                    format!("no Claude profile is selected; run `{bin} profile use <name>`"),
                    "no_active_profile",
                );
            }
            StoreStatus::Broken(reason) => {
                return unavailable(
                    format!("provider store is unreadable ({reason}); run `{bin} doctor`"),
                    "broken",
                );
            }
            StoreStatus::Active => {}
        }
        let authorization = header_values(headers, "authorization");
        let api_keys = header_values(headers, "x-api-key");
        let ambiguous = || {
            unauthorized(
                format!(
                    "{bin}：请求带了重复或冲突的凭证。可能被环境变量 ANTHROPIC_API_KEY、ANTHROPIC_AUTH_TOKEN 或 CLAUDE_CODE_OAUTH_TOKEN 覆盖，请检查启动 Claude Code 的环境后重启。"
                ),
                "ambiguous",
            )
        };
        if authorization.len() > 1
            || api_keys.len() > 1
            || (authorization.len() == 1 && api_keys.len() == 1)
        {
            return ambiguous();
        }
        let generic = |what: &str, kind: &'static str| {
            unauthorized(
                format!(
                    "{bin}：请求带了{what}凭证。可能被环境变量 ANTHROPIC_API_KEY、ANTHROPIC_AUTH_TOKEN 或 CLAUDE_CODE_OAUTH_TOKEN 覆盖，请检查启动 Claude Code 的环境后重启。"
                ),
                kind,
            )
        };
        let (value, from_api_key) = match (authorization.first(), api_keys.first()) {
            (Some(value), None) => match bearer(value) {
                Some(token) => (token, false),
                None => return generic("非 Bearer 的", "scheme"),
            },
            (None, Some(value)) => (*value, true),
            _ => return generic("缺失的", "missing"),
        };
        if value.len() > MAX_CREDENTIAL_BYTES {
            return generic("过长的", "too_long");
        }
        let digest = sha256_bytes(value.as_bytes());
        // The local secret is accepted only as a Bearer token.
        if !from_api_key
            && let Some(secret) = routes.secret_sha256.as_ref()
            && bool::from(secret.ct_eq(&digest))
            && let Some(active) = routes.active.as_ref()
        {
            return MainDecision::Forward(Arc::clone(active));
        }
        if let Some(route) = routes.legacy.get(&digest) {
            return MainDecision::Forward(Arc::clone(route));
        }
        // Unknown credential: a possible cause, by the shape Claude Code
        // 2.1.326 gives each variable.
        let variable = if from_api_key {
            "ANTHROPIC_API_KEY"
        } else if !has_oauth_beta(headers) {
            "ANTHROPIC_AUTH_TOKEN"
        } else {
            return unauthorized(
                format!(
                    "{bin}：本机凭证不符。可能被环境变量 CLAUDE_CODE_OAUTH_TOKEN 覆盖，请检查启动 Claude Code 的环境；否则重启 Claude Code，仍失败再运行 `{bin} init …`。"
                ),
                "unknown",
            );
        };
        let unset = format!("unset {variable} / PowerShell: Remove-Item Env:{variable}");
        unauthorized(
            format!(
                "{bin}：本机凭证不符。Claude Code 的设置可能被环境变量 {variable} 覆盖，请检查启动 Claude Code 的环境（{unset}）后重启 Claude Code。"
            ),
            "unknown",
        )
    }
}

/// Claude Desktop keeps the route it loaded at startup (`config.json`'s
/// Claude projection, sent with Bearer and the global egress). It is
/// refused unless that route is exactly one store provider that the
/// Desktop path can honor (custom, Bearer, inherited egress).
pub(crate) fn desktop_block(
    store: Option<&Store>,
    claude_route: Option<(&str, &str)>,
) -> Option<String> {
    // Computed whenever profiles are on (also never enabled: Desktop would
    // otherwise fall back to another route's key).
    let bin = bin();
    let unmatched = || {
        Some(format!(
            "Claude Desktop uses the route {bin} loaded at start (unmatched), which needs a match the Desktop path cannot honor; select a custom Bearer provider with inherited egress and run `{bin} restart`"
        ))
    };
    let (Some(store), Some((base_url, api_key))) = (store, claude_route) else {
        return unmatched();
    };
    let matches: Vec<_> = store
        .providers
        .iter()
        .filter(|provider| {
            provider.base_url == base_url
                && bool::from(
                    provider
                        .credential
                        .expose()
                        .as_bytes()
                        .ct_eq(api_key.as_bytes()),
                )
        })
        .collect();
    let [provider] = matches.as_slice() else {
        return unmatched();
    };
    let need =
        if provider.template == Template::Official || provider.auth_style != AuthStyle::Bearer {
            "auth"
        } else if !provider.egress.is_inherit() {
            "egress"
        } else {
            return None;
        };
    Some(format!(
        "Claude Desktop uses the route {bin} loaded at start ({}), which needs {need} the Desktop path cannot honor; select a custom Bearer provider with inherited egress and run `{bin} restart`",
        provider.name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_install_once_and_refuse_another_set() {
        let slot = OnceLock::new();
        install_into(&slot, Features::provider_profiles()).unwrap();
        install_into(&slot, Features::provider_profiles()).unwrap();
        assert!(install_into(&slot, Features::none()).is_err());
        assert_eq!(slot.get(), Some(&Features::provider_profiles()));
        assert_eq!(Features::default(), Features::none());
    }

    /// Provider profiles need a distribution without a Gateway extension;
    /// the refusal comes before any global state is installed.
    #[test]
    fn run_with_rejects_combo_before_any_install() {
        let extension = crate::RuntimeContext {
            version: "9.9.9",
            gateway: &crate::gateway_test::TEST_GATEWAY,
        };
        let error = crate::run_with(
            &crate::brand_test::KTEST_BRAND,
            extension,
            Features::provider_profiles(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("without a Gateway extension"),
            "{error}"
        );
        assert!(crate::brand::installed().is_none());
        assert!(!crate::runtime::installed());
        assert!(FEATURES.get().is_none());
        // The valid combinations pass the same check.
        crate::validate_features(&extension, Features::none()).unwrap();
        let plain = crate::RuntimeContext {
            version: "9.9.9",
            gateway: &crate::NoGatewayExtension,
        };
        crate::validate_features(&plain, Features::provider_profiles()).unwrap();
    }
}
