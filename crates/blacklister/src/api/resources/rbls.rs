//! `/api/v1/rbls`: the RBL catalog, zone health and live zone tests.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    num::{NonZeroU8, NonZeroU32},
};

use axum::{Json, extract::State, http::StatusCode, response::Response};
use blacklister_core::{
    domain::{
        CodePattern, Families, HealthOverrides, ListedCode, ProbeResult, RblDefinition,
        RblDefinitionError, RblId, RblZone, RefusalCode, Severity as DomainSeverity,
        default_error_codes,
    },
    engine::{RblCheck, RblTestReport},
    ports::Deps,
    storage::{
        NewRbl, PageRequest, ProbeRecord, Rbl, RblFilter, RblRepo, RblSource as DomainRblSource,
        RblUpdate,
    },
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{RblRefDto, audit, created};
use crate::api::{
    auth::{Auth, RequireAdmin, RequireRead},
    error::{ApiError, FieldError, Problem},
    extract::{ApiJson, ApiPath, ApiQuery, escape_pointer},
    pagination::PageBody,
    schemas::{IpFamily, ProbeKind, RblHealth, RblSource, RefusalReason, Severity},
    state::AppState,
};

/// Longest display name.
const MAX_NAME_LEN: usize = 100;
/// Longest meaning of a return code.
const MAX_MEANING_LEN: usize = 200;
/// Most entries per code table.
const MAX_CODES: usize = 64;
/// Largest confirmation count.
const MAX_CONFIRM: u8 = 10;
/// Largest per-zone query rate.
const MAX_QPS: u32 = 1000;
/// Largest per-zone concurrency.
const MAX_CONCURRENCY: u32 = 256;
/// Probes returned by the health endpoint.
const RECENT_PROBES: u32 = 50;

/// The RBL routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .routes(routes!(list_rbls, create_rbl))
        .routes(routes!(get_rbl, update_rbl, delete_rbl))
        .routes(routes!(get_rbl_health))
        .routes(routes!(test_rbl))
}

/// What a listed return code means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListedCodeDto {
    /// Human-readable meaning, such as `SBL` (at most 200 characters).
    #[schema(example = "SBL (Spamhaus Block List)")]
    meaning: String,
    /// How serious a listing with this code is.
    severity: Severity,
}

/// What an error return code (a refused query) means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RefusalCodeDto {
    /// Machine-readable reason.
    reason: RefusalReason,
    /// Human-readable explanation (at most 200 characters).
    #[schema(example = "query via public resolver")]
    meaning: String,
}

/// Per-zone deviations from the RFC 5782 test-point rules of the health check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors the independent probe switches of the domain"
)]
pub(crate) struct HealthOverridesDto {
    /// Additional answers accepted for the positive test point (codes or blocks in
    /// `127.0.0.0/8`).
    extra_positive_codes: Vec<String>,
    /// The zone has no positive test point.
    skip_positive: bool,
    /// The zone answers for `127.0.0.1`; skip the negative probe.
    skip_negative: bool,
    /// Skip the random wildcard probe.
    skip_wildcard: bool,
    /// Skip the IPv6 test points.
    skip_ipv6: bool,
}

impl From<HealthOverrides> for HealthOverridesDto {
    fn from(overrides: HealthOverrides) -> Self {
        Self {
            extra_positive_codes: overrides
                .extra_positive_codes
                .iter()
                .map(ToString::to_string)
                .collect(),
            skip_positive: overrides.skip_positive,
            skip_negative: overrides.skip_negative,
            skip_wildcard: overrides.skip_wildcard,
            skip_ipv6: overrides.skip_ipv6,
        }
    }
}

/// An RBL catalog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct RblDto {
    /// Id.
    #[schema(value_type = uuid::Uuid)]
    id: RblId,
    /// DNS zone (unique, lowercase, no trailing dot).
    #[schema(example = "zen.spamhaus.org")]
    zone: String,
    /// Display name.
    #[schema(example = "Spamhaus ZEN")]
    name: String,
    /// Address families the zone lists.
    families: Vec<IpFamily>,
    /// Return codes (or `127.0.0.0/8` blocks) that mean "listed".
    listed_codes: BTreeMap<String, ListedCodeDto>,
    /// Return codes that mean "the RBL refused the query"; checked before `listed_codes`.
    error_codes: BTreeMap<String, RefusalCodeDto>,
    /// Return codes that are valid answers but not listings.
    ignored_codes: Vec<String>,
    /// Whether the TXT record is fetched after a positive answer.
    fetch_txt: bool,
    /// Consecutive `listed` observations required before a pair becomes listed.
    confirm_listed: u8,
    /// Consecutive `not_listed` observations required before a listing is cleared.
    confirm_cleared: u8,
    /// Queries per second sent to the zone by scheduled scans.
    max_qps: u32,
    /// In-flight queries to the zone.
    max_concurrency: u32,
    /// Deviations from the standard health test points.
    health_overrides: HealthOverridesDto,
    /// Disabled RBLs are neither scanned nor probed.
    enabled: bool,
    /// Built-in catalog entry or created through the API.
    source: RblSource,
    /// Current health.
    health: RblHealth,
    /// Why the zone is down, if it is.
    health_reason: Option<String>,
    /// When health was last evaluated.
    #[schema(value_type = Option<String>, format = DateTime)]
    health_checked_at: Option<Timestamp>,
    /// Creation time.
    #[schema(value_type = String, format = DateTime)]
    created_at: Timestamp,
    /// Last modification time of the definition or the enabled flag.
    #[schema(value_type = String, format = DateTime)]
    updated_at: Timestamp,
}

fn families_list(families: Families) -> Vec<IpFamily> {
    let mut list = Vec::with_capacity(2);
    if families.ipv4 {
        list.push(IpFamily::V4);
    }
    if families.ipv6 {
        list.push(IpFamily::V6);
    }
    list
}

impl From<Rbl> for RblDto {
    fn from(rbl: Rbl) -> Self {
        let definition = rbl.definition;
        Self {
            id: rbl.id,
            zone: definition.zone.to_string(),
            name: definition.name,
            families: families_list(definition.families),
            listed_codes: definition
                .listed_codes
                .into_iter()
                .map(|(pattern, code)| {
                    (
                        pattern.to_string(),
                        ListedCodeDto {
                            meaning: code.meaning,
                            severity: code.severity.into(),
                        },
                    )
                })
                .collect(),
            error_codes: definition
                .error_codes
                .into_iter()
                .map(|(pattern, code)| {
                    (
                        pattern.to_string(),
                        RefusalCodeDto {
                            reason: code.reason.into(),
                            meaning: code.meaning,
                        },
                    )
                })
                .collect(),
            ignored_codes: definition
                .ignored_codes
                .iter()
                .map(ToString::to_string)
                .collect(),
            fetch_txt: definition.fetch_txt,
            confirm_listed: definition.confirm_listed.get(),
            confirm_cleared: definition.confirm_cleared.get(),
            max_qps: definition.max_qps.get(),
            max_concurrency: definition.max_concurrency.get(),
            health_overrides: definition.health_overrides.into(),
            enabled: rbl.enabled,
            source: rbl.source.into(),
            health: rbl.health.into(),
            health_reason: rbl.health_reason,
            health_checked_at: rbl.health_checked_at,
            created_at: rbl.created_at,
            updated_at: rbl.updated_at,
        }
    }
}

/// Filters of `GET /rbls`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct RblQuery {
    /// Only enabled (`true`) or disabled (`false`) RBLs.
    enabled: Option<bool>,
    /// Only built-in or only custom RBLs.
    source: Option<RblSource>,
}

/// Lists the RBL catalog.
///
/// The catalog is small, so the listing is not paginated: `next_cursor` is always `null`.
#[utoipa::path(
    get,
    path = "/api/v1/rbls",
    tag = "rbls",
    params(RblQuery),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "Every matching RBL, ordered by zone", body = PageBody<RblDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_rbls<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiQuery(query): ApiQuery<RblQuery>,
) -> Result<Json<PageBody<RblDto>>, ApiError> {
    let filter = RblFilter {
        enabled: query.enabled,
        source: query.source.map(DomainRblSource::from),
    };
    let rbls = state.store().list_rbls(&filter).await?;
    Ok(Json(PageBody {
        items: rbls.into_iter().map(RblDto::from).collect(),
        next_cursor: None,
    }))
}

/// An RBL to create. Omitted settings take the defaults shown.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateRbl {
    /// DNS zone; normalized to lowercase without a trailing dot.
    #[schema(example = "bl.example.org")]
    zone: String,
    /// Display name (at most 100 characters).
    #[schema(example = "Example blocklist")]
    name: String,
    /// Address families the zone lists (default `["ipv4"]`).
    families: Option<Vec<IpFamily>>,
    /// Codes meaning "listed", keyed by code or `127.0.0.0/8` block (default: any
    /// `127.0.0.0/8` answer is a `medium` listing).
    listed_codes: Option<BTreeMap<String, ListedCodeDto>>,
    /// Codes meaning "refused", checked before `listed_codes`. The conventional refusal range
    /// `127.255.255.0/24` is always included (as an unspecified refusal unless given here
    /// with another meaning) and cannot be removed: an answer in it is never a listing.
    error_codes: Option<BTreeMap<String, RefusalCodeDto>>,
    /// Codes that are valid non-listing answers (default none).
    ignored_codes: Option<Vec<String>>,
    /// Fetch the TXT record after a positive answer (default `true`).
    fetch_txt: Option<bool>,
    /// Consecutive `listed` observations before listing, 1 to 10 (default 1).
    confirm_listed: Option<u8>,
    /// Consecutive `not_listed` observations before clearing, 1 to 10 (default 2).
    confirm_cleared: Option<u8>,
    /// Queries per second for scheduled scans, 1 to 1000 (default 20).
    max_qps: Option<u32>,
    /// In-flight queries, 1 to 256 (default 8).
    max_concurrency: Option<u32>,
    /// Health check deviations (default none).
    health_overrides: Option<HealthOverridesDto>,
    /// Whether the RBL is scanned (default `true`).
    enabled: Option<bool>,
}

/// A partial update; absent fields are unchanged. Changing any definition field (everything
/// but `enabled`) resets the health to `unknown` until the next probe.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateRbl {
    /// New zone.
    zone: Option<String>,
    /// New display name.
    name: Option<String>,
    /// New address families.
    families: Option<Vec<IpFamily>>,
    /// New listed codes (replaces the table).
    listed_codes: Option<BTreeMap<String, ListedCodeDto>>,
    /// New error codes (replaces the table; `127.255.255.0/24` is always kept).
    error_codes: Option<BTreeMap<String, RefusalCodeDto>>,
    /// New ignored codes (replaces the list).
    ignored_codes: Option<Vec<String>>,
    /// New TXT fetching flag.
    fetch_txt: Option<bool>,
    /// New listing confirmation count (1 to 10).
    confirm_listed: Option<u8>,
    /// New clearing confirmation count (1 to 10).
    confirm_cleared: Option<u8>,
    /// New query rate (1 to 1000).
    max_qps: Option<u32>,
    /// New concurrency (1 to 256).
    max_concurrency: Option<u32>,
    /// New health check deviations (replaces them).
    health_overrides: Option<HealthOverridesDto>,
    /// New enabled flag.
    enabled: Option<bool>,
}

impl From<CreateRbl> for UpdateRbl {
    fn from(input: CreateRbl) -> Self {
        Self {
            zone: Some(input.zone),
            name: Some(input.name),
            families: input.families,
            listed_codes: input.listed_codes,
            error_codes: input.error_codes,
            ignored_codes: input.ignored_codes,
            fetch_txt: input.fetch_txt,
            confirm_listed: input.confirm_listed,
            confirm_cleared: input.confirm_cleared,
            max_qps: input.max_qps,
            max_concurrency: input.max_concurrency,
            health_overrides: input.health_overrides,
            enabled: input.enabled,
        }
    }
}

/// Validated definition fields; `None` leaves a field of the definition unchanged.
#[derive(Debug, Default)]
struct DefinitionChanges {
    zone: Option<RblZone>,
    name: Option<String>,
    families: Option<Families>,
    listed_codes: Option<BTreeMap<CodePattern, ListedCode>>,
    error_codes: Option<BTreeMap<CodePattern, RefusalCode>>,
    ignored_codes: Option<BTreeSet<CodePattern>>,
    fetch_txt: Option<bool>,
    confirm_listed: Option<NonZeroU8>,
    confirm_cleared: Option<NonZeroU8>,
    max_qps: Option<NonZeroU32>,
    max_concurrency: Option<NonZeroU32>,
    health_overrides: Option<HealthOverrides>,
}

impl DefinitionChanges {
    /// Applies the changes; returns whether any field was given.
    fn apply(self, definition: &mut RblDefinition) -> bool {
        let mut changed = false;
        macro_rules! set {
            ($($field:ident),+) => {$(
                if let Some(value) = self.$field {
                    definition.$field = value;
                    changed = true;
                }
            )+};
        }
        set!(
            zone,
            name,
            families,
            listed_codes,
            error_codes,
            ignored_codes,
            fetch_txt,
            confirm_listed,
            confirm_cleared,
            max_qps,
            max_concurrency,
            health_overrides
        );
        changed
    }
}

fn parse_pattern(
    input: &str,
    pointer: String,
    errors: &mut Vec<FieldError>,
) -> Option<CodePattern> {
    input
        .parse::<CodePattern>()
        .map_err(|error| errors.push(FieldError::body(pointer, error.to_string())))
        .ok()
}

fn parse_pattern_list(
    codes: &[String],
    pointer: &str,
    errors: &mut Vec<FieldError>,
) -> BTreeSet<CodePattern> {
    check_table_size(codes.len(), pointer, errors);
    codes
        .iter()
        .enumerate()
        .filter_map(|(index, code)| parse_pattern(code, format!("{pointer}/{index}"), errors))
        .collect()
}

fn check_meaning(meaning: &str, pointer: &str, errors: &mut Vec<FieldError>) {
    if meaning.trim().is_empty() || meaning.chars().count() > MAX_MEANING_LEN {
        errors.push(FieldError::body(
            format!("{pointer}/meaning"),
            format!("1 to {MAX_MEANING_LEN} characters"),
        ));
    }
}

fn check_table_size(len: usize, pointer: &str, errors: &mut Vec<FieldError>) {
    if len > MAX_CODES {
        errors.push(FieldError::body(
            pointer,
            format!("at most {MAX_CODES} entries"),
        ));
    }
}

fn bounded_u8(
    value: u8,
    max: u8,
    pointer: &str,
    errors: &mut Vec<FieldError>,
) -> Option<NonZeroU8> {
    let parsed = NonZeroU8::new(value).filter(|value| value.get() <= max);
    if parsed.is_none() {
        errors.push(FieldError::body(
            pointer,
            format!("must be between 1 and {max}"),
        ));
    }
    parsed
}

fn bounded_u32(
    value: u32,
    max: u32,
    pointer: &str,
    errors: &mut Vec<FieldError>,
) -> Option<NonZeroU32> {
    let parsed = NonZeroU32::new(value).filter(|value| value.get() <= max);
    if parsed.is_none() {
        errors.push(FieldError::body(
            pointer,
            format!("must be between 1 and {max}"),
        ));
    }
    parsed
}

impl UpdateRbl {
    /// Validates the definition fields; problems are appended to `errors`.
    fn definition_changes(self, errors: &mut Vec<FieldError>) -> DefinitionChanges {
        let zone = self.zone.and_then(|zone| {
            RblZone::new(&zone)
                .map_err(|error| errors.push(FieldError::body("/zone", error.to_string())))
                .ok()
        });
        let name = self.name.and_then(|name| {
            let name = name.trim().to_owned();
            if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
                errors.push(FieldError::body(
                    "/name",
                    format!("1 to {MAX_NAME_LEN} characters"),
                ));
                None
            } else {
                Some(name)
            }
        });
        let families = self.families.map(|families| Families {
            ipv4: families.contains(&IpFamily::V4),
            ipv6: families.contains(&IpFamily::V6),
        });
        let listed_codes = self.listed_codes.map(|table| {
            check_table_size(table.len(), "/listed_codes", errors);
            table
                .into_iter()
                .filter_map(|(key, code)| {
                    let pointer = format!("/listed_codes/{}", escape_pointer(&key));
                    check_meaning(&code.meaning, &pointer, errors);
                    let pattern = parse_pattern(&key, pointer, errors)?;
                    Some((
                        pattern,
                        ListedCode::new(code.meaning, DomainSeverity::from(code.severity)),
                    ))
                })
                .collect()
        });
        let error_codes = self.error_codes.map(|table| {
            check_table_size(table.len(), "/error_codes", errors);
            let mut codes: BTreeMap<CodePattern, RefusalCode> = table
                .into_iter()
                .filter_map(|(key, code)| {
                    let pointer = format!("/error_codes/{}", escape_pointer(&key));
                    check_meaning(&code.meaning, &pointer, errors);
                    let pattern = parse_pattern(&key, pointer, errors)?;
                    Some((pattern, RefusalCode::new(code.reason.into(), code.meaning)))
                })
                .collect();
            // The conventional refusal range is merged in, never replaced: dropping it would
            // turn a refused query into a listing.
            for (pattern, code) in default_error_codes() {
                codes.entry(pattern).or_insert(code);
            }
            codes
        });
        let ignored_codes = self
            .ignored_codes
            .map(|codes| parse_pattern_list(&codes, "/ignored_codes", errors));
        let confirm_listed = self
            .confirm_listed
            .and_then(|value| bounded_u8(value, MAX_CONFIRM, "/confirm_listed", errors));
        let confirm_cleared = self
            .confirm_cleared
            .and_then(|value| bounded_u8(value, MAX_CONFIRM, "/confirm_cleared", errors));
        let max_qps = self
            .max_qps
            .and_then(|value| bounded_u32(value, MAX_QPS, "/max_qps", errors));
        let max_concurrency = self
            .max_concurrency
            .and_then(|value| bounded_u32(value, MAX_CONCURRENCY, "/max_concurrency", errors));
        let health_overrides = self.health_overrides.map(|overrides| HealthOverrides {
            extra_positive_codes: parse_pattern_list(
                &overrides.extra_positive_codes,
                "/health_overrides/extra_positive_codes",
                errors,
            ),
            skip_positive: overrides.skip_positive,
            skip_negative: overrides.skip_negative,
            skip_wildcard: overrides.skip_wildcard,
            skip_ipv6: overrides.skip_ipv6,
        });
        DefinitionChanges {
            zone,
            name,
            families,
            listed_codes,
            error_codes,
            ignored_codes,
            fetch_txt: self.fetch_txt,
            confirm_listed,
            confirm_cleared,
            max_qps,
            max_concurrency,
            health_overrides,
        }
    }
}

/// Checks the cross-field invariants of a definition.
fn validate_definition(definition: &RblDefinition) -> Result<(), ApiError> {
    definition.validate().map_err(|error| {
        let pointer = match &error {
            RblDefinitionError::NoListedCodes => "/listed_codes",
            RblDefinitionError::NoFamilies => "/families",
            RblDefinitionError::ListedAndIgnored(_) => "/ignored_codes",
            RblDefinitionError::EmptyName => "/name",
        };
        ApiError::invalid_field(FieldError::body(pointer, error.to_string()))
    })
}

/// Creates a custom RBL. It starts with health `unknown` until the prober checks it.
#[utoipa::path(
    post,
    path = "/api/v1/rbls",
    tag = "rbls",
    request_body = CreateRbl,
    security(("bearer" = ["admin"]), ("api_key" = ["admin"])),
    responses(
        (status = 201, description = "Created", body = RblDto,
            headers(("Location" = String, description = "URL of the new RBL"))),
        (status = 409, description = "An RBL with this zone exists", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid fields", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn create_rbl<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireAdmin>,
    ApiJson(input): ApiJson<CreateRbl>,
) -> Result<Response, ApiError> {
    let input = UpdateRbl::from(input);
    let enabled = input.enabled.unwrap_or(true);
    let mut errors = Vec::new();
    let mut changes = input.definition_changes(&mut errors);
    if !errors.is_empty() {
        return Err(ApiError::invalid_fields(errors));
    }
    let (Some(zone), Some(name)) = (changes.zone.take(), changes.name.take()) else {
        return Err(ApiError::Internal(
            "validated RBL input lacks zone or name".to_owned(),
        ));
    };
    let mut definition = RblDefinition::simple(zone, name, DomainSeverity::Medium);
    state.config().rbl_defaults.apply(&mut definition);
    changes.apply(&mut definition);
    validate_definition(&definition)?;
    let new = NewRbl {
        definition,
        enabled,
        source: DomainRblSource::Custom,
    };
    let rbl = RblDto::from(state.store().create_rbl(new, state.now()).await?);
    audit(
        &state,
        auth.principal(),
        "rbl.create",
        "rbl",
        Some(rbl.id.to_string()),
        Some(serde_json::json!({ "after": rbl })),
    )
    .await;
    Ok(created(&format!("/api/v1/rbls/{}", rbl.id), rbl))
}

/// Returns one RBL.
#[utoipa::path(
    get,
    path = "/api/v1/rbls/{id}",
    tag = "rbls",
    params(("id" = uuid::Uuid, Path, description = "RBL id")),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "The RBL", body = RblDto),
        (status = 404, description = "No such RBL", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn get_rbl<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiPath(id): ApiPath<RblId>,
) -> Result<Json<RblDto>, ApiError> {
    Ok(Json(state.store().get_rbl(id).await?.into()))
}

/// Updates an RBL (built-in entries too).
#[utoipa::path(
    patch,
    path = "/api/v1/rbls/{id}",
    tag = "rbls",
    params(("id" = uuid::Uuid, Path, description = "RBL id")),
    request_body = UpdateRbl,
    security(("bearer" = ["admin"]), ("api_key" = ["admin"])),
    responses(
        (status = 200, description = "The updated RBL", body = RblDto),
        (status = 404, description = "No such RBL", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another RBL has this zone", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid fields", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn update_rbl<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireAdmin>,
    ApiPath(id): ApiPath<RblId>,
    ApiJson(input): ApiJson<UpdateRbl>,
) -> Result<Json<RblDto>, ApiError> {
    let enabled = input.enabled;
    let mut errors = Vec::new();
    let changes = input.definition_changes(&mut errors);
    if !errors.is_empty() {
        return Err(ApiError::invalid_fields(errors));
    }
    let current = state.store().get_rbl(id).await?;
    let mut definition = current.definition.clone();
    let definition = if changes.apply(&mut definition) {
        validate_definition(&definition)?;
        Some(definition)
    } else {
        None
    };
    let before = RblDto::from(current);
    let update = RblUpdate {
        definition,
        enabled,
    };
    let after = RblDto::from(state.store().update_rbl(id, update, state.now()).await?);
    audit(
        &state,
        auth.principal(),
        "rbl.update",
        "rbl",
        Some(id.to_string()),
        Some(serde_json::json!({ "before": before, "after": after })),
    )
    .await;
    Ok(Json(after))
}

/// Deletes a custom RBL with its listing rows and probe history. Events keep their snapshot
/// of the zone. Built-in catalog RBLs cannot be deleted (they would be seeded again); disable
/// them instead.
#[utoipa::path(
    delete,
    path = "/api/v1/rbls/{id}",
    tag = "rbls",
    params(("id" = uuid::Uuid, Path, description = "RBL id")),
    security(("bearer" = ["admin"]), ("api_key" = ["admin"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such RBL", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Built-in RBL (`builtin-rbl`); disable it instead", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn delete_rbl<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireAdmin>,
    ApiPath(id): ApiPath<RblId>,
) -> Result<StatusCode, ApiError> {
    let rbl = state.store().get_rbl(id).await?;
    if rbl.source == DomainRblSource::Builtin {
        return Err(ApiError::BuiltinRbl);
    }
    let before = RblDto::from(rbl);
    state.store().delete_rbl(id).await?;
    audit(
        &state,
        auth.principal(),
        "rbl.delete",
        "rbl",
        Some(id.to_string()),
        Some(serde_json::json!({ "before": before })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// One stored health probe.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub(crate) struct ProbeRecordDto {
    /// What the probe checks.
    kind: ProbeKind,
    /// The address looked up in the zone.
    #[schema(value_type = String, example = "127.0.0.2")]
    ip: IpAddr,
    /// What the resolver returned (`result` is `answers`, `nx_domain`, `no_data`,
    /// `serv_fail`, `refused`, `timeout` or `transport`).
    #[schema(value_type = Object)]
    outcome: serde_json::Value,
    /// Whether the probe passed.
    passed: bool,
    /// Failure description, if it did not.
    detail: Option<String>,
    /// Lookup time in milliseconds.
    duration_ms: u64,
    /// When the probe ran.
    #[schema(value_type = String, format = DateTime)]
    at: Timestamp,
}

impl From<ProbeRecord> for ProbeRecordDto {
    fn from(record: ProbeRecord) -> Self {
        Self {
            kind: record.probe.kind.into(),
            ip: record.probe.ip,
            outcome: serde_json::to_value(&record.outcome).unwrap_or(serde_json::Value::Null),
            passed: record.passed,
            detail: record.detail,
            duration_ms: record.duration_ms,
            at: record.at,
        }
    }
}

/// Health of an RBL zone with its recent probes.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub(crate) struct RblHealthDto {
    /// The RBL.
    rbl: RblRefDto,
    /// Current health.
    status: RblHealth,
    /// Why the zone is down, if it is.
    reason: Option<String>,
    /// When health was last evaluated.
    #[schema(value_type = Option<String>, format = DateTime)]
    checked_at: Option<Timestamp>,
    /// The 50 most recent probes, newest first (kept for seven days).
    recent_probes: Vec<ProbeRecordDto>,
}

/// Returns the stored health of an RBL and its most recent probes.
#[utoipa::path(
    get,
    path = "/api/v1/rbls/{id}/health",
    tag = "rbls",
    params(("id" = uuid::Uuid, Path, description = "RBL id")),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "Health and recent probes", body = RblHealthDto),
        (status = 404, description = "No such RBL", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn get_rbl_health<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiPath(id): ApiPath<RblId>,
) -> Result<Json<RblHealthDto>, ApiError> {
    let rbl = state.store().get_rbl(id).await?;
    let probes = state
        .store()
        .list_probes(id, &PageRequest::first(RECENT_PROBES))
        .await?;
    Ok(Json(RblHealthDto {
        rbl: RblRefDto {
            id: rbl.id,
            zone: rbl.definition.zone.to_string(),
            name: rbl.definition.name,
        },
        status: rbl.health.into(),
        reason: rbl.health_reason,
        checked_at: rbl.health_checked_at,
        recent_probes: probes.items.into_iter().map(Into::into).collect(),
    }))
}

/// Input of an RBL test.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestRbl {
    /// Also look this address up in the zone.
    #[schema(example = "198.51.100.7")]
    ip: Option<String>,
}

/// A probe sent during a test and its raw result.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub(crate) struct ProbeResultDto {
    /// What the probe checks.
    kind: ProbeKind,
    /// The address looked up in the zone.
    #[schema(value_type = String, example = "127.0.0.2")]
    ip: IpAddr,
    /// What the resolver returned.
    #[schema(value_type = Object)]
    outcome: serde_json::Value,
}

impl From<ProbeResult> for ProbeResultDto {
    fn from(result: ProbeResult) -> Self {
        Self {
            kind: result.probe.kind.into(),
            ip: result.probe.ip,
            outcome: serde_json::to_value(&result.outcome).unwrap_or(serde_json::Value::Null),
        }
    }
}

/// The lookup of one address during a test.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub(crate) struct RblCheckDto {
    /// The classified answer (`status` is `listed`, `not_listed` or `error`).
    #[schema(value_type = Object)]
    observation: serde_json::Value,
    /// Severity, if listed.
    severity: Option<Severity>,
    /// Meanings of the listed codes.
    meanings: Vec<String>,
    /// Lookup time in milliseconds.
    duration_ms: u64,
}

impl From<RblCheck> for RblCheckDto {
    fn from(check: RblCheck) -> Self {
        Self {
            observation: serde_json::to_value(&check.observation)
                .unwrap_or(serde_json::Value::Null),
            severity: check.severity.map(Into::into),
            meanings: check.meanings,
            duration_ms: check.duration_ms,
        }
    }
}

/// The result of a live RBL test. The stored health is not changed.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub(crate) struct RblTestReportDto {
    /// The tested RBL.
    rbl: RblRefDto,
    /// Health derived from the probes.
    status: RblHealth,
    /// Why the zone would be down, if it would.
    reason: Option<String>,
    /// The failed probes and why they failed.
    #[schema(value_type = Vec<Object>)]
    failures: Vec<serde_json::Value>,
    /// Every probe and its raw result.
    probes: Vec<ProbeResultDto>,
    /// The lookup of the requested address, if one was given.
    check: Option<RblCheckDto>,
}

impl From<RblTestReport> for RblTestReportDto {
    fn from(report: RblTestReport) -> Self {
        Self {
            reason: report.health.reason(),
            rbl: report.rbl.into(),
            status: report.health.status.into(),
            failures: report
                .health
                .failures
                .iter()
                .filter_map(|failure| serde_json::to_value(failure).ok())
                .collect(),
            probes: report.probes.into_iter().map(Into::into).collect(),
            check: report.check.map(Into::into),
        }
    }
}

/// Probes the test points of an RBL now (enabled or not) and optionally looks an address
/// up. Uses the on-demand query budget and changes no stored state.
#[utoipa::path(
    post,
    path = "/api/v1/rbls/{id}/test",
    tag = "rbls",
    params(("id" = uuid::Uuid, Path, description = "RBL id")),
    request_body = TestRbl,
    security(("bearer" = ["admin"]), ("api_key" = ["admin"])),
    responses(
        (status = 200, description = "Test report", body = RblTestReportDto),
        (status = 404, description = "No such RBL", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid address", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "On-demand budget exhausted or engine not running", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn test_rbl<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireAdmin>,
    ApiPath(id): ApiPath<RblId>,
    ApiJson(input): ApiJson<TestRbl>,
) -> Result<Json<RblTestReportDto>, ApiError> {
    let ip = input
        .ip
        .map(|ip| {
            ip.trim()
                .parse::<IpAddr>()
                .map_err(|_| ApiError::invalid_field(FieldError::body("/ip", "not an IP address")))
        })
        .transpose()?;
    let report = state.engine()?.test_rbl(id, ip).await?;
    Ok(Json(report.into()))
}

#[cfg(test)]
mod tests;
