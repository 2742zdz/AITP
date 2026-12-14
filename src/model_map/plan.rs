//! One fixed plan per request (spec §4.1, §4.3).
//!
//! The proxy takes one snapshot of the store per request, builds a
//! [`ModelPlan`] from that snapshot's profile, and pins it with the same
//! snapshot's route ([`ModelPlan::pin`]) until the response ends or is
//! cancelled. Nothing in a plan changes after it is built.

use super::body::{is_identity_encoding, read_model};
use super::decide::{Rule, decide};
use super::reject::Rejection;
use super::{MappingProfile, Tier};
use bytes::Bytes;

/// The request kinds the proxy forwards, from the same normalized method and
/// path it forwards by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    /// `POST /v1/messages`.
    Messages,
    /// `POST /v1/messages/count_tokens`.
    CountTokens,
    /// `/v1/models` and `/v1/models/*`: never read, sent to the default
    /// tier's provider.
    Models,
}

/// How a plan's destination was chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Basis {
    /// A trivial profile, or a legacy grant: the body was not read.
    Unmapped,
    /// A model list request: the body was not read.
    Models,
    /// Decided from the body's top-level `model`.
    Model { tier: Tier, rule: Rule },
}

/// The fixed plan of one request: the provider it goes to and the exact body
/// it sends. `Debug` shows the body's length and whether a rename happened,
/// never the body or the model names.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ModelPlan {
    provider: String,
    basis: Basis,
    body: Bytes,
    /// `(requested, sent)` when the name was changed.
    renamed: Option<(String, String)>,
}

impl std::fmt::Debug for ModelPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelPlan")
            .field("provider", &self.provider)
            .field("basis", &self.basis)
            .field("body_len", &self.body.len())
            .field("renamed", &self.renamed.is_some())
            .finish()
    }
}

impl ModelPlan {
    /// A plan that sends the body as it is to `provider` without reading it:
    /// a legacy grant, which never maps.
    pub(crate) fn unmapped(provider: impl Into<String>, body: &Bytes) -> Self {
        Self {
            provider: provider.into(),
            basis: Basis::Unmapped,
            body: body.clone(),
            renamed: None,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn provider(&self) -> &str {
        &self.provider
    }

    pub(crate) fn basis(&self) -> Basis {
        self.basis
    }

    /// The bytes to send. When nothing was renamed this is the request's own
    /// buffer (shared, not copied).
    pub(crate) fn body(&self) -> &Bytes {
        &self.body
    }

    pub(crate) fn renamed(&self) -> Option<(&str, &str)> {
        self.renamed
            .as_ref()
            .map(|(from, to)| (from.as_str(), to.as_str()))
    }

    /// Pins the plan with its provider's route. The caller must look the
    /// route up in the same snapshot the plan's profile came from; this type
    /// cannot check that. `None` when that snapshot has no such provider (a
    /// store the proxy must not use).
    pub(crate) fn pin<R>(self, route: impl FnOnce(&str) -> Option<R>) -> Option<RoutePlan<R>> {
        let route = route(&self.provider)?;
        Some(RoutePlan { route, plan: self })
    }
}

/// A plan and the route (URL, credential, auth style, egress) of its
/// provider, both from one snapshot.
#[derive(Debug)]
pub(crate) struct RoutePlan<R> {
    route: R,
    plan: ModelPlan,
}

impl<R> RoutePlan<R> {
    pub(crate) fn route(&self) -> &R {
        &self.route
    }

    pub(crate) fn plan(&self) -> &ModelPlan {
        &self.plan
    }
}

/// Builds the plan of one request under `profile`.
///
/// A trivial profile and `Models` never read the body. Otherwise the
/// `Content-Encoding` values must all be identity and the body must pass
/// every check in [`read_model`]; any failure is a [`Rejection`], and no
/// provider sees the request.
pub(crate) fn plan<'h>(
    profile: &MappingProfile,
    operation: Operation,
    content_encoding: impl IntoIterator<Item = &'h [u8]>,
    body: &Bytes,
) -> Result<ModelPlan, Rejection> {
    if profile.is_trivial() {
        return Ok(ModelPlan::unmapped(&profile.default.provider, body));
    }
    if operation == Operation::Models {
        return Ok(ModelPlan {
            provider: profile.default.provider.clone(),
            basis: Basis::Models,
            body: body.clone(),
            renamed: None,
        });
    }
    if !is_identity_encoding(content_encoding) {
        return Err(Rejection::ContentEncoding);
    }
    let token = read_model(body)?.ok_or(Rejection::MissingModel)?;
    let requested = token.value.clone().map_err(Rejection::InvalidModel)?;
    let decision = decide(profile, &requested)?;
    let basis = Basis::Model {
        tier: decision.tier,
        rule: decision.rule,
    };
    let provider = decision.provider.to_string();
    let Some(output) = decision.rename else {
        return Ok(ModelPlan {
            provider,
            basis,
            body: body.clone(),
            renamed: None,
        });
    };
    debug_assert_ne!(output, requested);
    let rewritten = token.replaced(&output);
    Ok(ModelPlan {
        provider,
        basis,
        body: Bytes::from(rewritten),
        renamed: Some((requested, output)),
    })
}

/// The model a preview shows for `name` under a saved profile: the same
/// function requests use.
pub(crate) fn preview(profile: &MappingProfile, name: &str) -> Result<Preview, Rejection> {
    let decision = decide(profile, name)?;
    Ok(Preview {
        tier: decision.tier,
        provider: decision.provider.to_string(),
        rule: decision.rule,
        model: decision.output(name).to_string(),
    })
}

/// One row of the page's preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Preview {
    pub(crate) tier: Tier,
    pub(crate) provider: String,
    pub(crate) rule: Rule,
    pub(crate) model: String,
}
