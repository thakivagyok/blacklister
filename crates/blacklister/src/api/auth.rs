//! Authentication and scope checks.
//!
//! [`authenticate`] runs as middleware in front of every protected route: it takes the token
//! from `Authorization: Bearer` (or `X-API-Key` for legacy clients), verifies it and stores
//! the [`Principal`] in the request extensions. Handlers then declare the scope they need
//! with an [`Auth`] extractor, such as `Auth<RequireWrite>`.
//!
//! Failed attempts are charged to the stricter failure bucket (see [`super::ratelimit`]):
//!
//! - a well-formed `blk_` token is charged per client *and key id*, and only that pair's
//!   penalty is checked before the token is verified, so a valid key keeps working from an
//!   address shared with someone who keeps failing;
//! - a legacy or malformed credential is charged per client and refused while the client is
//!   in the penalty box; legacy keys additionally share one global failure budget, because
//!   the legacy `API_KEY` is an arbitrary string that could be guessed from many addresses.

use std::{collections::BTreeSet, marker::PhantomData, net::IpAddr, time::Duration};

use axum::{
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use blacklister_core::{
    domain::ApiKeyId,
    ports::Deps,
    storage::{KeyRepo, Scope},
};
use jiff::Timestamp;

use super::{
    client_ip::ClientIp,
    error::{ApiError, headers},
    ratelimit::{FailureScope, RateState},
    state::AppState,
};
use crate::crypto::apikey::{self, LEGACY_KEY_ID, TokenError};

/// Who is calling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Principal {
    /// Which key authenticated.
    pub(crate) identity: Identity,
    /// Display name of the key.
    pub(crate) name: String,
    /// Granted scopes.
    pub(crate) scopes: BTreeSet<Scope>,
    /// Expiry of the key.
    pub(crate) expires_at: Option<Timestamp>,
}

/// The kind of credential that authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Identity {
    /// A generated `blk_` key.
    Key {
        /// Record id.
        id: ApiKeyId,
        /// Public key id.
        key_id: String,
    },
    /// The imported legacy key.
    Legacy,
}

impl Principal {
    /// The legacy key principal: `checks:run` only.
    fn legacy() -> Self {
        Self {
            identity: Identity::Legacy,
            name: LEGACY_KEY_ID.to_owned(),
            scopes: BTreeSet::from([Scope::ChecksRun]),
            expires_at: None,
        }
    }

    /// Whether the principal may do what `required` grants. `admin` implies `write`, which
    /// implies `read`; any of them implies `checks:run`.
    pub(crate) fn has(&self, required: Scope) -> bool {
        let granted = |scope| self.scopes.contains(&scope);
        match required {
            Scope::Admin => granted(Scope::Admin),
            Scope::Write => granted(Scope::Write) || granted(Scope::Admin),
            Scope::Read => granted(Scope::Read) || granted(Scope::Write) || granted(Scope::Admin),
            Scope::ChecksRun => !self.scopes.is_empty(),
        }
    }

    /// `403` unless the principal has `required`.
    pub(crate) fn require(&self, required: Scope) -> Result<(), ApiError> {
        if self.has(required) {
            Ok(())
        } else {
            Err(ApiError::Forbidden { required })
        }
    }

    /// The record id for audit entries; `None` for the legacy key.
    pub(crate) const fn actor(&self) -> Option<ApiKeyId> {
        match &self.identity {
            Identity::Key { id, .. } => Some(*id),
            Identity::Legacy => None,
        }
    }

    /// The per-key rate limit bucket.
    pub(crate) fn rate_limit_key(&self) -> String {
        match &self.identity {
            Identity::Key { key_id, .. } => key_id.clone(),
            Identity::Legacy => LEGACY_KEY_ID.to_owned(),
        }
    }
}

/// A scope requirement of a handler.
pub(crate) trait Requirement: Send + Sync + 'static {
    /// The scope.
    const SCOPE: Scope;
}

/// Requires `read` (or `write`, `admin`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct RequireRead;
/// Requires `write` (or `admin`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct RequireWrite;
/// Requires `admin`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RequireAdmin;
/// Requires `checks:run` (or any other scope).
#[derive(Debug, Clone, Copy)]
pub(crate) struct RequireChecks;

impl Requirement for RequireRead {
    const SCOPE: Scope = Scope::Read;
}
impl Requirement for RequireWrite {
    const SCOPE: Scope = Scope::Write;
}
impl Requirement for RequireAdmin {
    const SCOPE: Scope = Scope::Admin;
}
impl Requirement for RequireChecks {
    const SCOPE: Scope = Scope::ChecksRun;
}

/// Extractor: the authenticated principal, checked against the requirement `R`.
#[derive(Debug, Clone)]
pub(crate) struct Auth<R: Requirement> {
    principal: Principal,
    requirement: PhantomData<R>,
}

impl<R: Requirement> Auth<R> {
    /// The principal.
    pub(crate) const fn principal(&self) -> &Principal {
        &self.principal
    }
}

impl<R: Requirement, S: Send + Sync> FromRequestParts<S> for Auth<R> {
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let result = parts
            .extensions
            .get::<Principal>()
            .cloned()
            .ok_or_else(|| ApiError::Unauthorized("authentication required".to_owned()))
            .and_then(|principal| {
                principal.require(R::SCOPE)?;
                Ok(Self {
                    principal,
                    requirement: PhantomData,
                })
            });
        std::future::ready(result)
    }
}

/// The presented credential, if any. `Authorization: Bearer` wins over `X-API-Key`.
fn credential(headers: &HeaderMap) -> Result<Option<&str>, ApiError> {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let value = value
            .to_str()
            .map_err(|_| ApiError::Unauthorized("malformed Authorization header".to_owned()))?;
        let (scheme, token) = value.split_once(' ').unwrap_or((value, ""));
        if !scheme.eq_ignore_ascii_case("bearer") || token.trim().is_empty() {
            return Err(ApiError::Unauthorized(
                "expected `Authorization: Bearer <token>`".to_owned(),
            ));
        }
        return Ok(Some(token.trim()));
    }
    if let Some(value) = headers.get(headers::X_API_KEY) {
        let value = value
            .to_str()
            .map_err(|_| ApiError::Unauthorized("malformed X-API-Key header".to_owned()))?;
        if value.trim().is_empty() {
            return Err(ApiError::Unauthorized("empty X-API-Key header".to_owned()));
        }
        return Ok(Some(value.trim()));
    }
    Ok(None)
}

/// Why a credential did not authenticate. Clients only ever see "invalid credentials".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rejected {
    Malformed(TokenError),
    UnknownKey,
    WrongSecret,
    UnknownPepper,
    Inactive,
    NoLegacyKey,
    LegacyDisabled,
}

impl Rejected {
    /// For logs.
    const fn reason(self) -> &'static str {
        match self {
            Self::Malformed(TokenError::Prefix) => "not a token",
            Self::Malformed(TokenError::Malformed) => "malformed token",
            Self::Malformed(TokenError::Checksum) => "token checksum mismatch",
            Self::UnknownKey => "unknown key id",
            Self::WrongSecret => "wrong secret",
            Self::UnknownPepper => "unknown pepper",
            Self::Inactive => "revoked or expired key",
            Self::NoLegacyKey => "no legacy key configured",
            Self::LegacyDisabled => "legacy keys are disabled (legacy.enabled = false)",
        }
    }
}

/// Verifies a credential. `Ok(Err(_))` is a failed authentication; `Err(_)` a storage
/// failure.
async fn verify<D: Deps>(
    state: &AppState<D>,
    token: &str,
) -> Result<Result<Principal, Rejected>, ApiError> {
    let peppers = &state.secrets().peppers;
    if !apikey::has_token_prefix(token) {
        return verify_legacy(state, token).await;
    }
    let parsed = match apikey::parse(token) {
        Ok(parsed) => parsed,
        Err(error) => return Ok(Err(Rejected::Malformed(error))),
    };
    let Some(key) = state.store().find_api_key(parsed.key_id).await? else {
        apikey::dummy_verify(peppers.active().1, parsed.secret);
        return Ok(Err(Rejected::UnknownKey));
    };
    let Some(pepper) = peppers.get(&key.pepper_id) else {
        apikey::dummy_verify(peppers.active().1, parsed.secret);
        tracing::error!(
            key_id = %key.key_id,
            pepper_id = %key.pepper_id,
            "API key was hashed with a pepper that is not configured"
        );
        return Ok(Err(Rejected::UnknownPepper));
    };
    if !apikey::verify(pepper, parsed.secret, &key.hash) {
        return Ok(Err(Rejected::WrongSecret));
    }
    if !key.is_active(state.now()) {
        return Ok(Err(Rejected::Inactive));
    }
    Ok(Ok(Principal {
        identity: Identity::Key {
            id: key.id,
            key_id: key.key_id,
        },
        name: key.name,
        scopes: key.scopes,
        expires_at: key.expires_at,
    }))
}

/// Verifies a raw legacy key (no `blk_` prefix). Always rejected while the legacy
/// compatibility is disabled.
///
/// The key imported by `blacklister import-legacy` (an API key record with key id
/// [`LEGACY_KEY_ID`], hashed like generated keys) is authoritative: if it exists, the token
/// must match its hash and the record must be active, so revoking it through the API works.
/// Without a record, the raw key configured in [`ApiSecrets::legacy_key`] is compared in
/// constant time. Either way the principal gets `checks:run` only.
///
/// [`ApiSecrets::legacy_key`]: super::state::ApiSecrets::legacy_key
async fn verify_legacy<D: Deps>(
    state: &AppState<D>,
    token: &str,
) -> Result<Result<Principal, Rejected>, ApiError> {
    if !state.config().legacy.enabled {
        return Ok(Err(Rejected::LegacyDisabled));
    }
    let peppers = &state.secrets().peppers;
    if let Some(key) = state.store().find_api_key(LEGACY_KEY_ID).await? {
        let Some(pepper) = peppers.get(&key.pepper_id) else {
            apikey::dummy_verify(peppers.active().1, token);
            tracing::error!(
                pepper_id = %key.pepper_id,
                "the legacy key was hashed with a pepper that is not configured"
            );
            return Ok(Err(Rejected::UnknownPepper));
        };
        if !apikey::verify(pepper, token, &key.hash) {
            return Ok(Err(Rejected::WrongSecret));
        }
        if !key.is_active(state.now()) {
            return Ok(Err(Rejected::Inactive));
        }
        return Ok(Ok(Principal::legacy()));
    }
    Ok(match &state.secrets().legacy_key {
        Some(legacy) if apikey::verify_legacy(legacy, token.as_bytes()) => Ok(Principal::legacy()),
        Some(_) => Err(Rejected::WrongSecret),
        None => Err(Rejected::NoLegacyKey),
    })
}

/// How a presented credential is accounted for by the failure buckets.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CredentialKind {
    /// A syntactically valid `blk_` token (checksum included) naming this key id.
    Token(String),
    /// A raw legacy key (no `blk_` prefix).
    Legacy,
    /// Anything else: a malformed `blk_` token or an unusable header.
    Malformed,
}

impl CredentialKind {
    fn of(token: &str) -> Self {
        if !apikey::has_token_prefix(token) {
            return Self::Legacy;
        }
        apikey::parse(token).map_or(Self::Malformed, |parsed| {
            Self::Token(parsed.key_id.to_owned())
        })
    }

    /// Who a failure is charged to.
    fn scope(&self, ip: IpAddr) -> FailureScope {
        match self {
            Self::Token(key_id) => FailureScope::Key(ip, key_id.clone()),
            Self::Legacy | Self::Malformed => FailureScope::Client(ip),
        }
    }
}

/// Middleware: authenticates the request (see the module documentation).
pub(crate) async fn authenticate<D: Deps>(
    State(state): State<AppState<D>>,
    mut request: Request,
    next: Next,
) -> Response {
    let ip = ClientIp::of(&request);
    let (token, kind) = match credential(request.headers()) {
        Ok(Some(token)) => (token.to_owned(), CredentialKind::of(token)),
        Ok(None) => {
            if let Some(wait) = state.limiters().penalty(&FailureScope::Client(ip)) {
                return penalty_response(&state, wait);
            }
            return ApiError::Unauthorized(
                "missing credentials: send `Authorization: Bearer <token>`".to_owned(),
            )
            .into_response();
        }
        Err(error) => {
            if let Some(wait) = state.limiters().penalty(&FailureScope::Client(ip)) {
                return penalty_response(&state, wait);
            }
            return failed(&state, ip, &CredentialKind::Malformed, error);
        }
    };
    let scope = kind.scope(ip);
    if let Some(wait) = state.limiters().penalty(&scope) {
        return penalty_response(&state, wait);
    }
    if kind == CredentialKind::Legacy
        && let Some(wait) = state.limiters().legacy_penalty()
    {
        return legacy_penalty_response(&state, wait);
    }
    match verify(&state, &token).await {
        Ok(Ok(principal)) => {
            if let Some(id) = principal.actor() {
                state.key_usage().record(id, state.now());
            }
            tracing::Span::current().record("enduser.id", principal.rate_limit_key());
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Ok(Err(reason)) => {
            tracing::debug!(reason = reason.reason(), %ip, "authentication failed");
            failed(
                &state,
                ip,
                &kind,
                ApiError::Unauthorized("invalid credentials".to_owned()),
            )
        }
        Err(error) => error.into_response(),
    }
}

/// Charges a failed attempt and answers `401`, or `429` once a failure budget is gone.
fn failed<D: Deps>(
    state: &AppState<D>,
    ip: IpAddr,
    kind: &CredentialKind,
    error: ApiError,
) -> Response {
    let limiters = state.limiters();
    let penalty = limiters.charge_auth_failure(&kind.scope(ip));
    let legacy_penalty = (*kind == CredentialKind::Legacy)
        .then(|| limiters.charge_legacy_failure())
        .flatten();
    match (penalty, legacy_penalty) {
        (Some(wait), _) => penalty_response(state, wait),
        (None, Some(wait)) => legacy_penalty_response(state, wait),
        (None, None) => error.into_response(),
    }
}

fn penalty_response<D: Deps>(state: &AppState<D>, wait: Duration) -> Response {
    super::ratelimit::limited_response(&RateState {
        policy: "auth",
        quota: state.limiters().config().auth_failures,
        remaining: 0,
        reset: wait,
    })
}

fn legacy_penalty_response<D: Deps>(state: &AppState<D>, wait: Duration) -> Response {
    super::ratelimit::limited_response(&RateState {
        policy: "legacy-auth",
        quota: state.limiters().config().legacy_failures,
        remaining: 0,
        reset: wait,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(scopes: &[Scope]) -> Principal {
        Principal {
            identity: Identity::Key {
                id: ApiKeyId::generate(),
                key_id: "abcdefgh".to_owned(),
            },
            name: "t".to_owned(),
            scopes: scopes.iter().copied().collect(),
            expires_at: None,
        }
    }

    #[test]
    fn scopes_imply_each_other() {
        let admin = principal(&[Scope::Admin]);
        assert!(admin.has(Scope::Read) && admin.has(Scope::Write) && admin.has(Scope::Admin));
        let write = principal(&[Scope::Write]);
        assert!(write.has(Scope::Read) && write.has(Scope::Write) && !write.has(Scope::Admin));
        let read = principal(&[Scope::Read]);
        assert!(read.has(Scope::Read) && !read.has(Scope::Write));
        assert!(read.has(Scope::ChecksRun));
        let legacy = Principal::legacy();
        assert!(legacy.has(Scope::ChecksRun) && !legacy.has(Scope::Read));
        assert_eq!(legacy.actor(), None);
        assert_eq!(legacy.rate_limit_key(), "legacy");
        assert!(!principal(&[]).has(Scope::ChecksRun));
    }

    #[test]
    fn credentials_are_taken_from_bearer_or_x_api_key() {
        let mut headers = HeaderMap::new();
        assert_eq!(credential(&headers).unwrap(), None);
        headers.insert(headers::X_API_KEY, "legacy-key".parse().unwrap());
        assert_eq!(credential(&headers).unwrap(), Some("legacy-key"));
        headers.insert(header::AUTHORIZATION, "Bearer blk_x".parse().unwrap());
        assert_eq!(credential(&headers).unwrap(), Some("blk_x"));
        headers.insert(header::AUTHORIZATION, "bearer  blk_y ".parse().unwrap());
        assert_eq!(credential(&headers).unwrap(), Some("blk_y"));
        headers.insert(header::AUTHORIZATION, "Basic dXNlcg==".parse().unwrap());
        assert!(credential(&headers).is_err());
        headers.insert(header::AUTHORIZATION, "Bearer".parse().unwrap());
        assert!(credential(&headers).is_err());
    }
}
