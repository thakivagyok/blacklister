//! The `OpenAPI` 3.1 document.
//!
//! Paths are collected by `utoipa_axum`'s `OpenApiRouter` from the same `routes!`
//! registrations that build the axum router, so a route cannot exist without being
//! documented. This module adds what is shared: info, tags, security schemes, the problem
//! schema and the error responses every authenticated operation can return.

use utoipa::{
    Modify, OpenApi,
    openapi::{
        self, Content, Ref, RefOr, ResponseBuilder,
        path::{Operation, PathItem},
        security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme},
    },
};

use super::error::{FieldError, PROBLEM_JSON, Problem};

/// Name of the bearer security scheme.
pub(crate) const BEARER: &str = "bearer";
/// Name of the `X-API-Key` security scheme.
pub(crate) const API_KEY: &str = "api_key";

/// Base document; paths are added by the router.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "blacklister",
        description = "Monitors IP addresses and networks against DNS blocklists (RBLs). \
            Errors are RFC 9457 problem documents (`application/problem+json`). Listings \
            are cursor-paginated (`limit`, `cursor`, `Link: rel=\"next\"`). Requests are \
            rate limited per client address and per key (IETF `RateLimit` headers).",
        license(name = "MIT", identifier = "MIT"),
    ),
    modifiers(&SharedComponents),
    components(schemas(Problem, FieldError)),
    tags(
        (name = "targets", description = "Monitored addresses and networks"),
        (name = "checks", description = "On-demand lookups that never change stored state"),
        (name = "listings", description = "Current listing state"),
        (name = "events", description = "Recorded transitions"),
        (name = "scans", description = "Scan runs and live progress"),
        (name = "rbls", description = "The RBL catalog and zone health"),
        (name = "channels", description = "Notification channels"),
        (name = "notifications", description = "The notification outbox"),
        (name = "api-keys", description = "API keys (admin)"),
        (name = "account", description = "The calling key"),
        (name = "stats", description = "Aggregate numbers"),
        (name = "audit", description = "Audit trail of administrative changes (admin)"),
        (name = "ops", description = "Unauthenticated health endpoints"),
        (name = "legacy", description = "Endpoints of the previous implementation, kept for \
            one release with `Deprecation` and `Sunset` headers"),
    ),
)]
pub(crate) struct ApiDoc;

/// Shared response names in `components.responses`.
const SHARED_RESPONSES: [(&str, &str, &str); 4] = [
    ("401", "Unauthorized", "Missing or invalid credentials"),
    ("403", "Forbidden", "The key lacks the required scope"),
    (
        "429",
        "RateLimited",
        "Rate limit exceeded (see `Retry-After` and `RateLimit`)",
    ),
    ("500", "InternalError", "Unexpected error"),
];

/// Adds security schemes and shared problem responses.
struct SharedComponents;

impl Modify for SharedComponents {
    fn modify(&self, openapi: &mut openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            BEARER,
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("blk_<key_id>_<secret>_<checksum>")
                    .description(Some(
                        "API key as bearer token. Scopes: `read`, `write`, `admin` \
                         (`admin` implies `write` implies `read`).",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            API_KEY,
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                "X-API-Key",
                "The same API key in the legacy header; also accepts the imported legacy key \
                 (`checks:run` only).",
            ))),
        );
        for (_, name, description) in SHARED_RESPONSES {
            components
                .responses
                .insert(name.to_owned(), RefOr::T(problem_response(description)));
        }
    }
}

/// A response documented as a problem document.
pub(crate) fn problem_response(description: &str) -> openapi::Response {
    ResponseBuilder::new()
        .description(description)
        .content(
            PROBLEM_JSON,
            Content::new(Some(Ref::from_schema_name("Problem"))),
        )
        .build()
}

fn operations_mut(item: &mut PathItem) -> impl Iterator<Item = &mut Operation> {
    [
        item.get.as_mut(),
        item.put.as_mut(),
        item.post.as_mut(),
        item.delete.as_mut(),
        item.patch.as_mut(),
        item.head.as_mut(),
        item.options.as_mut(),
        item.trace.as_mut(),
    ]
    .into_iter()
    .flatten()
}

/// Final touches once all paths are known: every operation that requires authentication
/// documents the shared `401`/`403`/`429`/`500` responses.
pub(crate) fn finalize(mut document: openapi::OpenApi) -> openapi::OpenApi {
    for item in document.paths.paths.values_mut() {
        for operation in operations_mut(item) {
            let secured = operation
                .security
                .as_ref()
                .is_some_and(|security| !security.is_empty());
            for (status, name, _) in SHARED_RESPONSES {
                if (secured || status == "500")
                    && !operation.responses.responses.contains_key(status)
                {
                    operation
                        .responses
                        .responses
                        .insert(status.to_owned(), RefOr::Ref(Ref::from_response_name(name)));
                }
            }
        }
    }
    document
}
