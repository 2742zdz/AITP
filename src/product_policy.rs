//! The product policy: the kernel behaviors a distribution gets, chosen
//! once from the `Features` its entry point installs (`run_with`). A call
//! site asks the product question it depends on (are private files strict?
//! is the health check lenient?), never whether a feature is on.
//!
//! `Features::none()` (the behavior of `run`) gives the first variant of
//! every field; `Features::provider_profiles()` gives the second.

use crate::provider_profiles::{self, Features};

/// The behaviors of this process, see [`policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProductPolicy {
    pub(crate) claude_routing: ClaudeRouting,
    pub(crate) cli: Cli,
    pub(crate) private_files: PrivateFiles,
    pub(crate) route_userinfo: RouteUserinfo,
    pub(crate) health: Health,
    pub(crate) model_env: ModelEnv,
    pub(crate) service_topology: ServiceTopology,
}

/// Where the Claude route and its credential come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaudeRouting {
    /// `config.json` is the only source: Claude settings and the launcher
    /// carry the configured key, the main entry keeps the caller's
    /// credential, a provider change restarts the proxy, and no provider
    /// store file is opened, created or removed.
    Preserve,
    /// The provider store (`providers.json`): the local secret in Claude
    /// settings and the launcher, store recovery and its journal before
    /// `config.json` is read or written, a hot switch of the Claude route,
    /// and providers whose egress follows the system proxy.
    Store,
}

/// The command surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cli {
    /// The commands of every distribution.
    Single,
    /// Also `provider`, `profile`, `rotate-secret` and their help, and `ui`
    /// in a build with the `ui` feature.
    Multi,
}

/// Files that may hold a key: the CA key, `config.json` and Claude settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivateFiles {
    /// Plain reads; 0600 on Unix and the inherited ACL on Windows.
    Compatible,
    /// Read only when this user owns them, written (and backed up) as
    /// private files; Windows builds without private files refuse the
    /// commands that write them.
    Strict,
}

/// User information (`user:pass@`) in a route base URL of `config.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteUserinfo {
    Accept,
    Refuse,
}

/// How `doctor` reads the `/health` answer of the configured base URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Health {
    /// Only a success status passes.
    Strict,
    /// 401, 403 and 404 also pass: the address answers HTTP (a third-party
    /// provider need not serve `/health`).
    Lenient,
}

/// Model choices in the `env` of Claude settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ModelEnv {
    /// Overrides of this setup: `init` removes them, a leftover one is
    /// reported.
    Remove,
    /// The user's own choice, kept and not reported.
    Keep,
}

/// How the background service is organized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceTopology {
    /// One background service per environment (each with its own service
    /// definition, lock and log).
    PerEnvironment,
    /// One background service (the supervisor, `__service`) serving every
    /// registered environment, each on its own listener.
    Single,
}

impl ProductPolicy {
    /// The policy of a feature set.
    pub(crate) const fn of(features: Features) -> Self {
        if features.provider_profiles {
            Self {
                claude_routing: ClaudeRouting::Store,
                cli: Cli::Multi,
                private_files: PrivateFiles::Strict,
                route_userinfo: RouteUserinfo::Refuse,
                health: Health::Lenient,
                model_env: ModelEnv::Keep,
                service_topology: ServiceTopology::Single,
            }
        } else {
            Self {
                claude_routing: ClaudeRouting::Preserve,
                cli: Cli::Single,
                private_files: PrivateFiles::Compatible,
                route_userinfo: RouteUserinfo::Accept,
                health: Health::Strict,
                model_env: ModelEnv::Remove,
                service_topology: ServiceTopology::PerEnvironment,
            }
        }
    }
}

/// The policy of this process: the installed features, or
/// `Features::none()` before (and without) an install.
pub(crate) fn policy() -> ProductPolicy {
    ProductPolicy::of(Features {
        provider_profiles: provider_profiles::enabled(),
        ..Features::none()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_features_every_field_keeps_the_plain_behavior() {
        assert_eq!(
            ProductPolicy::of(Features::none()),
            ProductPolicy {
                claude_routing: ClaudeRouting::Preserve,
                cli: Cli::Single,
                private_files: PrivateFiles::Compatible,
                route_userinfo: RouteUserinfo::Accept,
                health: Health::Strict,
                model_env: ModelEnv::Remove,
                service_topology: ServiceTopology::PerEnvironment,
            }
        );
        assert_eq!(
            ProductPolicy::of(Features::default()),
            ProductPolicy::of(Features::none())
        );
    }

    #[test]
    fn provider_profiles_switch_every_field() {
        assert_eq!(
            ProductPolicy::of(Features::provider_profiles()),
            ProductPolicy {
                claude_routing: ClaudeRouting::Store,
                cli: Cli::Multi,
                private_files: PrivateFiles::Strict,
                route_userinfo: RouteUserinfo::Refuse,
                health: Health::Lenient,
                model_env: ModelEnv::Keep,
                service_topology: ServiceTopology::Single,
            }
        );
    }

    /// Tests never install features: the process policy is the plain one.
    #[test]
    fn the_process_policy_follows_the_installed_features() {
        assert!(!provider_profiles::enabled());
        assert_eq!(policy(), ProductPolicy::of(Features::none()));
    }
}
