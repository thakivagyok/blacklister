//! `/api/v1/channels`: notification channels (email, Slack, Standard Webhooks).
//!
//! Secret material (the Slack webhook URL and the `whsec_` signing secrets of a webhook) is
//! sealed with the channel id as associated data before it reaches storage, and is never
//! returned: responses show `"***"` in its place.
//!
//! A generic webhook URL is stored as configuration, but it may still carry credentials
//! (`https://user:token@host/...`) or a token in its query, so responses and audit entries
//! show it redacted: scheme, host, port and path, with any user info and the whole query
//! replaced by `***` ([`redact_url`]). Delivery uses the stored URL.

use std::net::IpAddr;

use axum::{Json, extract::State, http::StatusCode, response::Response};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use blacklister_core::{
    domain::{ChannelId, NotificationFilter, is_global},
    ports::{DeliveryOutcome, Deps},
    storage::{
        Channel, ChannelConfig, ChannelKind as DomainChannelKind, ChannelPatch, ChannelRepo,
        NewChannel, SecretEnvelope,
    },
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{audit, created};
use crate::api::{
    auth::{Auth, RequireAdmin, RequireRead},
    error::{ApiError, FieldError, Problem},
    extract::{ApiJson, ApiPath, ApiQuery, Patch},
    pagination::PageBody,
    schemas::{AttemptOutcome, ChannelKind, EventType, Severity},
    state::AppState,
};

/// Shown instead of a secret that is set.
const MASK: &str = "***";

/// A webhook URL for display: scheme, host, port and path; user info, query and fragment
/// replaced by [`MASK`]. A URL that does not parse is masked entirely.
///
/// `https://user:token@hooks.example.com/hook?key=abc` becomes
/// `https://***@hooks.example.com/hook?***`.
pub(crate) fn redact_url(url: &str) -> String {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return MASK.to_owned();
    };
    let Some(host) = parsed.host_str() else {
        return MASK.to_owned();
    };
    let mut out = format!("{}://", parsed.scheme());
    if !parsed.username().is_empty() || parsed.password().is_some() {
        out.push_str(MASK);
        out.push('@');
    }
    out.push_str(host);
    if let Some(port) = parsed.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str(parsed.path());
    if parsed.query().is_some() {
        out.push('?');
        out.push_str(MASK);
    }
    if parsed.fragment().is_some() {
        out.push('#');
        out.push_str(MASK);
    }
    out
}

/// Whether `url` looks like the output of [`redact_url`] (masked user info or query), which
/// a client must not send back as the new URL.
fn is_redacted(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|parsed| {
        parsed.username() == MASK || parsed.query() == Some(MASK) || parsed.fragment() == Some(MASK)
    })
}
/// Longest display name.
const MAX_NAME_LEN: usize = 100;
/// Most email recipients.
const MAX_RECIPIENTS: usize = 50;
/// Longest email address.
const MAX_ADDRESS_LEN: usize = 254;
/// Longest subject prefix.
const MAX_SUBJECT_PREFIX_LEN: usize = 100;
/// Longest URL.
const MAX_URL_LEN: usize = 2048;
/// Most webhook signing secrets (several during a rotation).
const MAX_SIGNING_SECRETS: usize = 5;
/// Shortest decoded signing secret, in bytes (Standard Webhooks).
const MIN_SECRET_BYTES: usize = 24;
/// Longest decoded signing secret, in bytes (Standard Webhooks).
const MAX_SECRET_BYTES: usize = 64;
/// Most labels in a filter.
const MAX_LABELS: usize = 32;
/// Longest label.
const MAX_LABEL_LEN: usize = 64;

/// The channel routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .routes(routes!(list_channels, create_channel))
        .routes(routes!(get_channel, update_channel, delete_channel))
        .routes(routes!(test_channel))
}

/// Which events a channel wants. Empty lists mean "no restriction"; severity and labels
/// only apply to listing events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ChannelFilterDto {
    /// Minimum severity of listing events.
    min_severity: Option<Severity>,
    /// Only listing events of addresses carrying at least one of these target labels.
    labels: Vec<String>,
    /// Only these event types.
    event_types: Vec<EventType>,
}

impl From<NotificationFilter> for ChannelFilterDto {
    fn from(filter: NotificationFilter) -> Self {
        Self {
            min_severity: filter.min_severity.map(Into::into),
            labels: filter.labels,
            event_types: filter.event_types.into_iter().map(Into::into).collect(),
        }
    }
}

impl ChannelFilterDto {
    /// Validates the filter; `pointer` is its location in the request body.
    fn validate(self, pointer: &str, errors: &mut Vec<FieldError>) -> NotificationFilter {
        if self.labels.len() > MAX_LABELS {
            errors.push(FieldError::body(
                format!("{pointer}/labels"),
                format!("at most {MAX_LABELS} labels are allowed"),
            ));
        }
        for (index, label) in self.labels.iter().enumerate() {
            let valid = !label.is_empty()
                && label.len() <= MAX_LABEL_LEN
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'));
            if !valid {
                errors.push(FieldError::body(
                    format!("{pointer}/labels/{index}"),
                    format!(
                        "labels are 1 to {MAX_LABEL_LEN} letters, digits, `.`, `_`, `:` or `-`"
                    ),
                ));
            }
        }
        let mut event_types = Vec::with_capacity(self.event_types.len());
        for kind in self.event_types {
            let kind = kind.into();
            if !event_types.contains(&kind) {
                event_types.push(kind);
            }
        }
        NotificationFilter {
            min_severity: self.min_severity.map(Into::into),
            labels: self.labels,
            event_types,
        }
    }
}

/// A notification channel. Kind-specific fields are `null` for other kinds; secrets are
/// never returned (`"***"` when set).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ChannelDto {
    /// Id.
    #[schema(value_type = uuid::Uuid)]
    id: ChannelId,
    /// Display name.
    #[schema(example = "Ops on-call")]
    name: String,
    /// Kind; cannot change after creation.
    kind: ChannelKind,
    /// Email: recipient addresses.
    to: Option<Vec<String>>,
    /// Email: prefix of the subject line.
    subject_prefix: Option<String>,
    /// Webhook: the `https` endpoint, redacted: user info and query (which may carry
    /// credentials) are shown as `***`, as in `https://***@hooks.example.com/hook?***`.
    /// Slack: `"***"` (the incoming webhook URL is a secret).
    #[schema(example = "https://hooks.example.com/blacklister")]
    url: Option<String>,
    /// Webhook: whether the endpoint may resolve to a non-global address.
    allow_internal: Option<bool>,
    /// Webhook: `"***"` when signing secrets are set.
    #[schema(example = "***")]
    secret: Option<String>,
    /// Which events the channel wants.
    filter: ChannelFilterDto,
    /// `true`: one digest per scan. `false`: one notification per event.
    digest: bool,
    /// Disabled channels get no new notifications.
    enabled: bool,
    /// Creation time.
    #[schema(value_type = String, format = DateTime)]
    created_at: Timestamp,
    /// Last modification time.
    #[schema(value_type = String, format = DateTime)]
    updated_at: Timestamp,
}

impl From<Channel> for ChannelDto {
    fn from(channel: Channel) -> Self {
        let secret_set = channel.secret.is_some();
        let masked = || secret_set.then(|| MASK.to_owned());
        let kind = channel.config.kind().into();
        let (to, subject_prefix, url, allow_internal, secret) = match channel.config {
            ChannelConfig::Email { to, subject_prefix } => {
                (Some(to), subject_prefix, None, None, None)
            }
            ChannelConfig::Slack {} => (None, None, masked(), None, None),
            ChannelConfig::Webhook {
                url,
                allow_internal,
            } => (
                None,
                None,
                Some(redact_url(&url)),
                Some(allow_internal),
                masked(),
            ),
        };
        Self {
            id: channel.id,
            name: channel.name,
            kind,
            to,
            subject_prefix,
            url,
            allow_internal,
            secret,
            filter: channel.filter.into(),
            digest: channel.digest,
            enabled: channel.enabled,
            created_at: channel.created_at,
            updated_at: channel.updated_at,
        }
    }
}

/// Filters of `GET /channels`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ChannelQuery {
    /// Only enabled (`true`) or disabled (`false`) channels.
    enabled: Option<bool>,
    /// Only channels of this kind.
    kind: Option<ChannelKind>,
}

/// Lists channels.
///
/// There are few channels, so the listing is not paginated: `next_cursor` is always `null`.
#[utoipa::path(
    get,
    path = "/api/v1/channels",
    tag = "channels",
    params(ChannelQuery),
    security(("bearer" = ["read"])),
    responses(
        (status = 200, description = "Every matching channel, oldest first", body = PageBody<ChannelDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_channels<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiQuery(query): ApiQuery<ChannelQuery>,
) -> Result<Json<PageBody<ChannelDto>>, ApiError> {
    let kind = query.kind.map(DomainChannelKind::from);
    let channels = state.store().list_channels(query.enabled).await?;
    Ok(Json(PageBody {
        items: channels
            .into_iter()
            .filter(|channel| kind.is_none_or(|kind| channel.config.kind() == kind))
            .map(ChannelDto::from)
            .collect(),
        next_cursor: None,
    }))
}

/// A channel to create. Which fields apply depends on `kind`:
///
/// - `email`: `to` (required), `subject_prefix`;
/// - `slack`: `url` (required, the incoming webhook URL; stored encrypted);
/// - `webhook`: `url` (required), `secret` (required: one or more space-separated
///   `whsec_<base64>` signing secrets; stored encrypted), `allow_internal`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateChannel {
    /// Display name (at most 100 characters).
    #[schema(example = "Ops on-call")]
    name: String,
    /// Kind.
    kind: ChannelKind,
    /// Email: recipients (1 to 50 addresses).
    to: Option<Vec<String>>,
    /// Email: prefix of the subject line (at most 100 characters).
    subject_prefix: Option<String>,
    /// Slack or webhook: the `https` URL. A webhook with `allow_internal` may use `http`.
    url: Option<String>,
    /// Webhook: allow the endpoint to be a non-global address, or a plain `http` URL (default
    /// `false`). Delivery still requires the host on the operator's
    /// `notify.allowed_internal_hosts`.
    allow_internal: Option<bool>,
    /// Webhook: signing secret(s), `whsec_` followed by 24 to 64 base64 bytes.
    #[schema(example = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")]
    secret: Option<String>,
    /// Which events the channel wants (default: everything).
    #[serde(default)]
    filter: ChannelFilterDto,
    /// One digest per scan (`true`, default) or one notification per event.
    #[serde(default = "default_true")]
    digest: bool,
    /// Whether the channel gets notifications (default `true`).
    #[serde(default = "default_true")]
    enabled: bool,
}

const fn default_true() -> bool {
    true
}

fn validate_name(name: &str, errors: &mut Vec<FieldError>) -> String {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        errors.push(FieldError::body(
            "/name",
            format!("1 to {MAX_NAME_LEN} characters"),
        ));
    }
    name.to_owned()
}

/// A syntactic check: one `@`, non-empty local part, a dotted domain, no whitespace or
/// control characters.
fn is_email_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    address.len() <= MAX_ADDRESS_LEN
        && !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !address
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';'))
}

fn validate_recipients(to: &[String], errors: &mut Vec<FieldError>) {
    if to.is_empty() || to.len() > MAX_RECIPIENTS {
        errors.push(FieldError::body(
            "/to",
            format!("1 to {MAX_RECIPIENTS} recipients"),
        ));
    }
    for (index, address) in to.iter().enumerate() {
        if !is_email_address(address) {
            errors.push(FieldError::body(
                format!("/to/{index}"),
                "not a valid email address",
            ));
        }
    }
}

fn validate_subject_prefix(prefix: &str, errors: &mut Vec<FieldError>) {
    if prefix.chars().count() > MAX_SUBJECT_PREFIX_LEN || prefix.chars().any(char::is_control) {
        errors.push(FieldError::body(
            "/subject_prefix",
            format!("at most {MAX_SUBJECT_PREFIX_LEN} characters without control characters"),
        ));
    }
}

/// Checks that `url` is an absolute `https` URL, or with `allow_internal` an `http` one.
/// Unless `allow_internal`, literal non-global addresses and `localhost` are rejected here
/// already. Delivery re-checks every resolved address, and lets plain `http` through only to
/// hosts on the operator's `notify.allowed_internal_hosts`.
fn validate_url(url: &str, allow_internal: bool, pointer: &str, errors: &mut Vec<FieldError>) {
    let host = (url.len() <= MAX_URL_LEN
        && !url.chars().any(|c| c.is_whitespace() || c.is_control()))
    .then(|| url.parse::<axum::http::Uri>().ok())
    .flatten()
    .filter(|uri| match uri.scheme_str() {
        Some("https") => true,
        Some("http") => allow_internal,
        _ => false,
    })
    .and_then(|uri| {
        uri.authority()
            .map(|authority| authority.host().to_owned())
            .filter(|host| !host.is_empty())
    });
    let Some(host) = host else {
        errors.push(FieldError::body(
            pointer,
            format!(
                "must be an absolute https URL (http only with `allow_internal`) of at most \
                 {MAX_URL_LEN} characters"
            ),
        ));
        return;
    };
    if is_redacted(url) {
        errors.push(FieldError::body(
            pointer,
            "this is a redacted URL as returned by the API; send the complete URL",
        ));
        return;
    }
    if allow_internal {
        return;
    }
    let internal = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| !is_global(ip));
    if internal {
        errors.push(FieldError::body(
            pointer,
            "the host is not a public address; set `allow_internal` for internal receivers",
        ));
    }
}

/// Validates webhook signing secrets and normalizes the separators to single spaces.
fn validate_signing_secret(secret: &str, errors: &mut Vec<FieldError>) -> String {
    let secrets: Vec<&str> = secret.split_whitespace().collect();
    let valid = (1..=MAX_SIGNING_SECRETS).contains(&secrets.len())
        && secrets.iter().all(|secret| {
            secret
                .strip_prefix("whsec_")
                .and_then(|encoded| BASE64.decode(encoded).ok())
                .is_some_and(|key| (MIN_SECRET_BYTES..=MAX_SECRET_BYTES).contains(&key.len()))
        });
    if !valid {
        errors.push(FieldError::body(
            "/secret",
            format!(
                "1 to {MAX_SIGNING_SECRETS} space-separated `whsec_` secrets of \
                 {MIN_SECRET_BYTES} to {MAX_SECRET_BYTES} base64-encoded bytes"
            ),
        ));
    }
    secrets.join(" ")
}

fn not_applicable(field: &str, kind: DomainChannelKind) -> FieldError {
    let kind = match kind {
        DomainChannelKind::Email => "email",
        DomainChannelKind::Slack => "slack",
        DomainChannelKind::Webhook => "webhook",
    };
    FieldError::body(
        format!("/{field}"),
        format!("not applicable to {kind} channels"),
    )
}

fn required(field: &str) -> FieldError {
    FieldError::body(format!("/{field}"), "required for this kind of channel")
}

/// Seals a secret for a channel.
fn seal<D: Deps>(
    state: &AppState<D>,
    id: ChannelId,
    plaintext: &str,
) -> Result<SecretEnvelope, ApiError> {
    state
        .sealer()
        .seal(id, plaintext.as_bytes())
        .map_err(|error| ApiError::Internal(error.to_string()))
}

impl CreateChannel {
    /// Validates the input into the configuration and the plaintext secret.
    fn validate(&self, errors: &mut Vec<FieldError>) -> Option<(ChannelConfig, Option<String>)> {
        let kind = DomainChannelKind::from(self.kind);
        let given = [
            ("to", self.to.is_some()),
            ("subject_prefix", self.subject_prefix.is_some()),
            ("url", self.url.is_some()),
            ("allow_internal", self.allow_internal.is_some()),
            ("secret", self.secret.is_some()),
        ];
        let allowed: &[&str] = match kind {
            DomainChannelKind::Email => &["to", "subject_prefix"],
            DomainChannelKind::Slack => &["url"],
            DomainChannelKind::Webhook => &["url", "allow_internal", "secret"],
        };
        for (field, present) in given {
            if present && !allowed.contains(&field) {
                errors.push(not_applicable(field, kind));
            }
        }
        match kind {
            DomainChannelKind::Email => {
                let Some(to) = &self.to else {
                    errors.push(required("to"));
                    return None;
                };
                validate_recipients(to, errors);
                if let Some(prefix) = &self.subject_prefix {
                    validate_subject_prefix(prefix, errors);
                }
                Some((
                    ChannelConfig::Email {
                        to: to.clone(),
                        subject_prefix: self.subject_prefix.clone(),
                    },
                    None,
                ))
            }
            DomainChannelKind::Slack => {
                let Some(url) = &self.url else {
                    errors.push(required("url"));
                    return None;
                };
                validate_url(url, false, "/url", errors);
                Some((ChannelConfig::Slack {}, Some(url.clone())))
            }
            DomainChannelKind::Webhook => {
                let allow_internal = self.allow_internal.unwrap_or(false);
                match &self.url {
                    Some(url) => validate_url(url, allow_internal, "/url", errors),
                    None => errors.push(required("url")),
                }
                let secret = if let Some(secret) = &self.secret {
                    validate_signing_secret(secret, errors)
                } else {
                    errors.push(required("secret"));
                    String::new()
                };
                Some((
                    ChannelConfig::Webhook {
                        url: self.url.clone()?,
                        allow_internal,
                    },
                    Some(secret),
                ))
            }
        }
    }
}

/// Creates a channel. Secrets are encrypted before they are stored and never returned.
#[utoipa::path(
    post,
    path = "/api/v1/channels",
    tag = "channels",
    request_body = CreateChannel,
    security(("bearer" = ["admin"])),
    responses(
        (status = 201, description = "Created", body = ChannelDto,
            headers(("Location" = String, description = "URL of the new channel"))),
        (status = 422, description = "Invalid fields", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn create_channel<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireAdmin>,
    ApiJson(input): ApiJson<CreateChannel>,
) -> Result<Response, ApiError> {
    let mut errors = Vec::new();
    let name = validate_name(&input.name, &mut errors);
    let config = input.validate(&mut errors);
    let filter = input.filter.validate("/filter", &mut errors);
    let Some((config, plaintext)) = config.filter(|_| errors.is_empty()) else {
        return Err(ApiError::invalid_fields(errors));
    };
    // The id is the associated data of the envelope, so it is chosen before sealing.
    let id = ChannelId::generate();
    let secret = plaintext
        .map(|plaintext| seal(&state, id, &plaintext))
        .transpose()?;
    let new = NewChannel {
        id,
        name,
        config,
        secret,
        filter,
        digest: input.digest,
        enabled: input.enabled,
    };
    let channel = ChannelDto::from(state.store().create_channel(new, state.now()).await?);
    audit(
        &state,
        auth.principal(),
        "channel.create",
        "channel",
        Some(channel.id.to_string()),
        Some(serde_json::json!({ "after": channel })),
    )
    .await;
    Ok(created(
        &format!("/api/v1/channels/{}", channel.id),
        channel,
    ))
}

/// Returns one channel (secrets masked).
#[utoipa::path(
    get,
    path = "/api/v1/channels/{id}",
    tag = "channels",
    params(("id" = uuid::Uuid, Path, description = "Channel id")),
    security(("bearer" = ["read"])),
    responses(
        (status = 200, description = "The channel", body = ChannelDto),
        (status = 404, description = "No such channel", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn get_channel<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiPath(id): ApiPath<ChannelId>,
) -> Result<Json<ChannelDto>, ApiError> {
    Ok(Json(state.store().get_channel(id).await?.into()))
}

/// A partial update; absent fields are unchanged. The kind cannot change, and fields of
/// other kinds are rejected.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateChannel {
    /// New display name.
    name: Option<String>,
    /// Email: new recipients.
    to: Option<Vec<String>>,
    /// Email: new subject prefix; `null` removes it.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    subject_prefix: Patch<String>,
    /// Slack: new incoming webhook URL (re-encrypted). Webhook: new endpoint, complete (the
    /// redacted form returned by the API is rejected).
    url: Option<String>,
    /// Webhook: new internal-address flag.
    allow_internal: Option<bool>,
    /// Webhook: new signing secret(s) (re-encrypted). It cannot be removed.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    secret: Patch<String>,
    /// New event filter (replaces it).
    filter: Option<ChannelFilterDto>,
    /// New delivery mode.
    digest: Option<bool>,
    /// New enabled flag.
    enabled: Option<bool>,
}

impl UpdateChannel {
    /// Validates the input against the current channel and builds the storage patch.
    fn into_patch<D: Deps>(
        self,
        state: &AppState<D>,
        current: &Channel,
    ) -> Result<ChannelPatch, ApiError> {
        let mut errors = Vec::new();
        let kind = current.config.kind();
        let name = self
            .name
            .as_deref()
            .map(|name| validate_name(name, &mut errors));
        let filter = self
            .filter
            .map(|filter| filter.validate("/filter", &mut errors));
        let given = [
            ("to", self.to.is_some()),
            ("subject_prefix", self.subject_prefix != Patch::Unchanged),
            ("url", self.url.is_some()),
            ("allow_internal", self.allow_internal.is_some()),
            ("secret", self.secret != Patch::Unchanged),
        ];
        let allowed: &[&str] = match kind {
            DomainChannelKind::Email => &["to", "subject_prefix"],
            DomainChannelKind::Slack => &["url"],
            DomainChannelKind::Webhook => &["url", "allow_internal", "secret"],
        };
        for (field, present) in given {
            if present && !allowed.contains(&field) {
                errors.push(not_applicable(field, kind));
            }
        }
        let mut config = None;
        let mut secret = None;
        match &current.config {
            ChannelConfig::Email { to, subject_prefix } => {
                if let Some(to) = &self.to {
                    validate_recipients(to, &mut errors);
                }
                if let Patch::Set(prefix) = &self.subject_prefix {
                    validate_subject_prefix(prefix, &mut errors);
                }
                if self.to.is_some() || self.subject_prefix != Patch::Unchanged {
                    config = Some(ChannelConfig::Email {
                        to: self.to.unwrap_or_else(|| to.clone()),
                        subject_prefix: self
                            .subject_prefix
                            .into_storage()
                            .unwrap_or_else(|| subject_prefix.clone()),
                    });
                }
            }
            ChannelConfig::Slack {} => {
                if let Some(url) = &self.url {
                    validate_url(url, false, "/url", &mut errors);
                    secret = Some(url.clone());
                }
            }
            ChannelConfig::Webhook {
                url,
                allow_internal,
            } => {
                if self.url.is_some() || self.allow_internal.is_some() {
                    let allow_internal = self.allow_internal.unwrap_or(*allow_internal);
                    let url = self.url.unwrap_or_else(|| url.clone());
                    validate_url(&url, allow_internal, "/url", &mut errors);
                    config = Some(ChannelConfig::Webhook {
                        url,
                        allow_internal,
                    });
                }
                match &self.secret {
                    Patch::Unchanged => {}
                    Patch::Clear => errors.push(FieldError::body(
                        "/secret",
                        "a webhook channel needs a signing secret",
                    )),
                    Patch::Set(value) => secret = Some(validate_signing_secret(value, &mut errors)),
                }
            }
        }
        if !errors.is_empty() {
            return Err(ApiError::invalid_fields(errors));
        }
        Ok(ChannelPatch {
            name,
            config,
            secret: secret
                .map(|plaintext| seal(state, current.id, &plaintext).map(Some))
                .transpose()?,
            filter,
            digest: self.digest,
            enabled: self.enabled,
        })
    }
}

/// Updates a channel. A new secret is re-encrypted; omitting it keeps the stored one.
/// Enabling a disabled channel delivers the notifications it kept while disabled.
#[utoipa::path(
    patch,
    path = "/api/v1/channels/{id}",
    tag = "channels",
    params(("id" = uuid::Uuid, Path, description = "Channel id")),
    request_body = UpdateChannel,
    security(("bearer" = ["admin"])),
    responses(
        (status = 200, description = "The updated channel", body = ChannelDto),
        (status = 404, description = "No such channel", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid fields", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn update_channel<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireAdmin>,
    ApiPath(id): ApiPath<ChannelId>,
    ApiJson(input): ApiJson<UpdateChannel>,
) -> Result<Json<ChannelDto>, ApiError> {
    let current = state.store().get_channel(id).await?;
    let patch = input.into_patch(&state, &current)?;
    let secret_changed = patch.secret.is_some();
    let was_enabled = current.enabled;
    let before = ChannelDto::from(current);
    let after = ChannelDto::from(state.store().update_channel(id, patch, state.now()).await?);
    // Notifications queued while the channel was disabled are delivered now, not at the
    // dispatcher's next poll.
    if !was_enabled
        && after.enabled
        && let Ok(engine) = state.engine()
    {
        engine.wake_outbox();
    }
    audit(
        &state,
        auth.principal(),
        "channel.update",
        "channel",
        Some(id.to_string()),
        Some(serde_json::json!({
            "before": before,
            "after": after,
            "secret_changed": secret_changed,
        })),
    )
    .await;
    Ok(Json(after))
}

/// Deletes a channel together with its notifications and their delivery attempts.
#[utoipa::path(
    delete,
    path = "/api/v1/channels/{id}",
    tag = "channels",
    params(("id" = uuid::Uuid, Path, description = "Channel id")),
    security(("bearer" = ["admin"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such channel", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn delete_channel<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireAdmin>,
    ApiPath(id): ApiPath<ChannelId>,
) -> Result<StatusCode, ApiError> {
    let before = ChannelDto::from(state.store().get_channel(id).await?);
    state.store().delete_channel(id).await?;
    audit(
        &state,
        auth.principal(),
        "channel.delete",
        "channel",
        Some(id.to_string()),
        Some(serde_json::json!({ "before": before })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// What the receiver said to a test message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct DeliveryOutcomeDto {
    /// How the attempt ended.
    outcome: AttemptOutcome,
    /// Whether the message was delivered.
    delivered: bool,
    /// HTTP status, for HTTP channels.
    http_status: Option<u16>,
    /// What went wrong, if it failed.
    error: Option<String>,
    /// `Retry-After` hint of the receiver, in seconds.
    retry_after_secs: Option<u64>,
}

impl From<DeliveryOutcome> for DeliveryOutcomeDto {
    fn from(outcome: DeliveryOutcome) -> Self {
        let delivered = outcome.is_delivered();
        let http_status = outcome.http_status();
        let error = outcome.error().map(str::to_owned);
        let (kind, retry_after_secs) = match outcome {
            DeliveryOutcome::Delivered { .. } => (AttemptOutcome::Delivered, None),
            DeliveryOutcome::Retryable { retry_after, .. } => (
                AttemptOutcome::Retryable,
                retry_after.map(|wait| wait.as_secs()),
            ),
            DeliveryOutcome::Permanent { .. } => (AttemptOutcome::Permanent, None),
        };
        Self {
            outcome: kind,
            delivered,
            http_status,
            error,
            retry_after_secs,
        }
    }
}

/// Sends a test message to a channel (enabled or not) right away, bypassing the outbox,
/// and reports what the receiver said.
#[utoipa::path(
    post,
    path = "/api/v1/channels/{id}/test",
    tag = "channels",
    params(("id" = uuid::Uuid, Path, description = "Channel id")),
    security(("bearer" = ["admin"])),
    responses(
        (status = 200, description = "Outcome of the attempt (also when it failed)", body = DeliveryOutcomeDto),
        (status = 404, description = "No such channel", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Engine not running", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn test_channel<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireAdmin>,
    ApiPath(id): ApiPath<ChannelId>,
) -> Result<Json<DeliveryOutcomeDto>, ApiError> {
    let outcome = state.engine()?.test_channel(id).await?;
    Ok(Json(outcome.into()))
}

#[cfg(test)]
mod tests;
