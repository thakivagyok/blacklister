//! Errors of the HTTP API as RFC 9457 `application/problem+json` documents.
//!
//! Every error a handler, extractor or middleware produces is an [`ApiError`]. Its response
//! is a [`Problem`] with a stable `type` URI (`urn:blacklister:problem:<slug>`), a `title`
//! that only depends on the type, the HTTP `status`, a human readable `detail` and, for
//! validation failures, an `errors` list pointing at the offending fields.

use std::time::Duration;

use axum::{
    Json,
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use blacklister_core::{
    domain::ScanRunId,
    engine::EngineError,
    storage::{Scope, StoreError},
};
use serde::Serialize;
use utoipa::ToSchema;

/// Media type of problem documents.
pub(crate) const PROBLEM_JSON: &str = "application/problem+json";

/// Prefix of every problem type URI.
pub(crate) const PROBLEM_TYPE_PREFIX: &str = "urn:blacklister:problem:";

/// One invalid input field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct FieldError {
    /// JSON Pointer (RFC 6901) into the request body, such as `/targets/3/cidr`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pointer: Option<String>,
    /// Name of the offending query or path parameter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) parameter: Option<String>,
    /// What is wrong with it.
    pub(crate) detail: String,
}

impl FieldError {
    /// An error of a request body field.
    pub(crate) fn body(pointer: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            pointer: Some(pointer.into()),
            parameter: None,
            detail: detail.into(),
        }
    }

    /// An error of a query or path parameter.
    pub(crate) fn parameter(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            pointer: None,
            parameter: Some(name.into()),
            detail: detail.into(),
        }
    }
}

/// An RFC 9457 problem document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct Problem {
    /// Stable URI identifying the problem type.
    #[serde(rename = "type")]
    #[schema(example = "urn:blacklister:problem:not-found")]
    pub(crate) kind: String,
    /// Short summary of the problem type; the same for every occurrence.
    pub(crate) title: String,
    /// The HTTP status code.
    #[schema(example = 404)]
    pub(crate) status: u16,
    /// Explanation specific to this occurrence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
    /// Invalid fields, for validation problems.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) errors: Vec<FieldError>,
    /// Seconds to wait before retrying, for rate limiting, saturation and `not-leader`
    /// problems (also sent as `Retry-After`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) retry_after: Option<u64>,
    /// The running scan, for `scan-already-running`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<uuid::Uuid>)]
    pub(crate) scan_id: Option<ScanRunId>,
    /// The scope that would have been required, for `forbidden`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) required_scope: Option<String>,
}

/// The catalog of problem types. The slug is part of the public contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProblemType {
    /// The request is malformed (undecodable JSON, query or path).
    BadRequest,
    /// The request is well-formed but some fields are invalid.
    ValidationFailed,
    /// Missing or invalid credentials.
    Unauthorized,
    /// The credentials lack the required scope.
    Forbidden,
    /// The addressed resource does not exist.
    NotFound,
    /// No route matches the path.
    RouteNotFound,
    /// The route exists but not for this method.
    MethodNotAllowed,
    /// A uniqueness or state precondition failed.
    Conflict,
    /// A scan is already running.
    ScanAlreadyRunning,
    /// The scan is not running (on this replica).
    ScanNotRunning,
    /// Built-in catalog RBLs cannot be deleted, only disabled.
    BuiltinRbl,
    /// The request body is too large.
    PayloadTooLarge,
    /// The request body has the wrong media type.
    UnsupportedMediaType,
    /// Too many requests.
    RateLimited,
    /// The on-demand check budget is exhausted.
    ChecksSaturated,
    /// This replica is not the leader.
    NotLeader,
    /// The service cannot handle the request right now.
    Unavailable,
    /// The request took too long.
    Timeout,
    /// An unexpected error.
    Internal,
}

impl ProblemType {
    /// Every problem type.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 19] = [
        Self::BadRequest,
        Self::ValidationFailed,
        Self::Unauthorized,
        Self::Forbidden,
        Self::NotFound,
        Self::RouteNotFound,
        Self::MethodNotAllowed,
        Self::Conflict,
        Self::ScanAlreadyRunning,
        Self::ScanNotRunning,
        Self::BuiltinRbl,
        Self::PayloadTooLarge,
        Self::UnsupportedMediaType,
        Self::RateLimited,
        Self::ChecksSaturated,
        Self::NotLeader,
        Self::Unavailable,
        Self::Timeout,
        Self::Internal,
    ];

    /// The stable slug.
    pub(crate) const fn slug(self) -> &'static str {
        match self {
            Self::BadRequest => "bad-request",
            Self::ValidationFailed => "validation-failed",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not-found",
            Self::RouteNotFound => "route-not-found",
            Self::MethodNotAllowed => "method-not-allowed",
            Self::Conflict => "conflict",
            Self::ScanAlreadyRunning => "scan-already-running",
            Self::ScanNotRunning => "scan-not-running",
            Self::BuiltinRbl => "builtin-rbl",
            Self::PayloadTooLarge => "payload-too-large",
            Self::UnsupportedMediaType => "unsupported-media-type",
            Self::RateLimited => "rate-limited",
            Self::ChecksSaturated => "checks-saturated",
            Self::NotLeader => "not-leader",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::Internal => "internal",
        }
    }

    /// The title, identical for every occurrence of the type.
    pub(crate) const fn title(self) -> &'static str {
        match self {
            Self::BadRequest => "Malformed request",
            Self::ValidationFailed => "Invalid request",
            Self::Unauthorized => "Authentication required",
            Self::Forbidden => "Insufficient scope",
            Self::NotFound => "Resource not found",
            Self::RouteNotFound => "No such endpoint",
            Self::MethodNotAllowed => "Method not allowed",
            Self::Conflict => "Conflict",
            Self::ScanAlreadyRunning => "A scan is already running",
            Self::ScanNotRunning => "Scan is not running",
            Self::BuiltinRbl => "Built-in RBL",
            Self::PayloadTooLarge => "Request body too large",
            Self::UnsupportedMediaType => "Unsupported media type",
            Self::RateLimited => "Too many requests",
            Self::ChecksSaturated => "On-demand check capacity exhausted",
            Self::NotLeader => "Not the leader replica",
            Self::Unavailable => "Service unavailable",
            Self::Timeout => "Request timed out",
            Self::Internal => "Internal server error",
        }
    }

    /// The HTTP status.
    pub(crate) const fn status(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::ValidationFailed => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound | Self::RouteNotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::Conflict | Self::ScanAlreadyRunning | Self::ScanNotRunning | Self::BuiltinRbl => {
                StatusCode::CONFLICT
            }
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::ChecksSaturated | Self::NotLeader | Self::Unavailable | Self::Timeout => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// The type URI.
    pub(crate) fn uri(self) -> String {
        format!("{PROBLEM_TYPE_PREFIX}{}", self.slug())
    }

    /// A problem of this type without detail.
    pub(crate) fn problem(self) -> Problem {
        Problem {
            kind: self.uri(),
            title: self.title().to_owned(),
            status: self.status().as_u16(),
            detail: None,
            errors: Vec::new(),
            retry_after: None,
            scan_id: None,
            required_scope: None,
        }
    }
}

/// Every error the API returns.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ApiError {
    /// Undecodable input.
    #[error("{detail}")]
    BadRequest {
        /// What could not be decoded.
        detail: String,
        /// The offending fields, if known.
        errors: Vec<FieldError>,
    },
    /// Invalid fields.
    #[error("{detail}")]
    Validation {
        /// Summary.
        detail: String,
        /// The offending fields.
        errors: Vec<FieldError>,
    },
    /// Missing or invalid credentials.
    #[error("{0}")]
    Unauthorized(String),
    /// The principal lacks a scope.
    #[error("this operation requires the `{}` scope", required.as_str())]
    Forbidden {
        /// The scope that grants access.
        required: Scope,
    },
    /// An addressed resource does not exist.
    #[error("{entity} `{id}` not found")]
    NotFound {
        /// Kind of resource.
        entity: &'static str,
        /// The id.
        id: String,
    },
    /// No route matches.
    #[error("no endpoint at {0}")]
    RouteNotFound(String),
    /// Wrong method for the route.
    #[error("method not allowed")]
    MethodNotAllowed,
    /// A precondition failed.
    #[error("{0}")]
    Conflict(String),
    /// A scan is in progress.
    #[error("scan {0} is already running")]
    ScanAlreadyRunning(ScanRunId),
    /// The scan is not running here.
    #[error("{0}")]
    ScanNotRunning(String),
    /// A built-in catalog RBL cannot be deleted.
    #[error("built-in RBLs cannot be deleted; disable it instead")]
    BuiltinRbl,
    /// The body exceeds the limit.
    #[error("the request body exceeds the limit")]
    PayloadTooLarge,
    /// The body has the wrong media type.
    #[error("{0}")]
    UnsupportedMediaType(String),
    /// A rate limit is exhausted.
    #[error("rate limit exceeded; retry in {} s", retry_after_secs(*retry_after))]
    RateLimited {
        /// When to retry.
        retry_after: Duration,
    },
    /// The on-demand budget is exhausted.
    #[error("on-demand check capacity exhausted; retry in {} s", retry_after_secs(*retry_after))]
    ChecksSaturated {
        /// When to retry.
        retry_after: Duration,
    },
    /// Not the leader.
    #[error("scans run on the leader replica; this replica is a follower")]
    NotLeader,
    /// Temporarily unavailable.
    #[error("{0}")]
    Unavailable(String),
    /// The handler took too long.
    #[error("the request took too long")]
    Timeout,
    /// Unexpected; details are logged, not returned.
    #[error("internal error")]
    Internal(String),
}

/// `Retry-After` of a `not-leader` answer: the leader lease renew interval, the soonest a
/// leadership change can be noticed. A load balancer that spreads retries over the replicas
/// will usually reach the leader sooner.
pub(crate) const NOT_LEADER_RETRY_AFTER: Duration = Duration::from_secs(10);

/// `Retry-After` seconds: rounded up, at least 1.
pub(crate) fn retry_after_secs(wait: Duration) -> u64 {
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    secs.max(1)
}

impl ApiError {
    /// A validation error with one field.
    pub(crate) fn invalid_field(error: FieldError) -> Self {
        Self::Validation {
            detail: error.detail.clone(),
            errors: vec![error],
        }
    }

    /// A validation error with several fields.
    pub(crate) fn invalid_fields(errors: Vec<FieldError>) -> Self {
        let detail = match errors.as_slice() {
            [single] => single.detail.clone(),
            _ => format!("{} fields are invalid", errors.len()),
        };
        Self::Validation { detail, errors }
    }

    /// A malformed request without field information.
    pub(crate) fn bad_request(detail: impl Into<String>) -> Self {
        Self::BadRequest {
            detail: detail.into(),
            errors: Vec::new(),
        }
    }

    /// The problem type of this error.
    pub(crate) const fn problem_type(&self) -> ProblemType {
        match self {
            Self::BadRequest { .. } => ProblemType::BadRequest,
            Self::Validation { .. } => ProblemType::ValidationFailed,
            Self::Unauthorized(_) => ProblemType::Unauthorized,
            Self::Forbidden { .. } => ProblemType::Forbidden,
            Self::NotFound { .. } => ProblemType::NotFound,
            Self::RouteNotFound(_) => ProblemType::RouteNotFound,
            Self::MethodNotAllowed => ProblemType::MethodNotAllowed,
            Self::Conflict(_) => ProblemType::Conflict,
            Self::ScanAlreadyRunning(_) => ProblemType::ScanAlreadyRunning,
            Self::ScanNotRunning(_) => ProblemType::ScanNotRunning,
            Self::BuiltinRbl => ProblemType::BuiltinRbl,
            Self::PayloadTooLarge => ProblemType::PayloadTooLarge,
            Self::UnsupportedMediaType(_) => ProblemType::UnsupportedMediaType,
            Self::RateLimited { .. } => ProblemType::RateLimited,
            Self::ChecksSaturated { .. } => ProblemType::ChecksSaturated,
            Self::NotLeader => ProblemType::NotLeader,
            Self::Unavailable(_) => ProblemType::Unavailable,
            Self::Timeout => ProblemType::Timeout,
            Self::Internal(_) => ProblemType::Internal,
        }
    }

    /// The problem document of this error.
    pub(crate) fn to_problem(&self) -> Problem {
        let mut problem = self.problem_type().problem();
        problem.detail = Some(match self {
            // Never leak internals; they are logged when the response is built.
            Self::Internal(_) => "an unexpected error occurred".to_owned(),
            other => other.to_string(),
        });
        match self {
            Self::BadRequest { errors, .. } | Self::Validation { errors, .. } => {
                problem.errors.clone_from(errors);
            }
            Self::RateLimited { retry_after } | Self::ChecksSaturated { retry_after } => {
                problem.retry_after = Some(retry_after_secs(*retry_after));
            }
            Self::NotLeader => {
                problem.retry_after = Some(retry_after_secs(NOT_LEADER_RETRY_AFTER));
            }
            Self::ScanAlreadyRunning(id) => problem.scan_id = Some(*id),
            Self::Forbidden { required } => {
                problem.required_scope = Some(required.as_str().to_owned());
            }
            _ => {}
        }
        problem
    }
}

/// Renders a problem with the right status and media type.
pub(crate) fn problem_response(problem: &Problem) -> Response {
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = (status, Json(problem)).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));
    if let Some(retry_after) = problem.retry_after {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
    }
    response
}

/// `WWW-Authenticate` challenge of 401 responses.
const WWW_AUTHENTICATE_CHALLENGE: &str = r#"Bearer realm="blacklister""#;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::Internal(detail) = &self {
            tracing::error!(error = %detail, "request failed with an internal error");
        }
        let mut response = problem_response(&self.to_problem());
        if matches!(self, Self::Unauthorized(_)) {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(WWW_AUTHENTICATE_CHALLENGE),
            );
        }
        response
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound { entity, id } => Self::NotFound { entity, id },
            StoreError::Conflict(detail) => Self::Conflict(detail),
            StoreError::AlreadyRunning { run_id } => Self::ScanAlreadyRunning(run_id),
            StoreError::Validation(detail) => {
                if detail.contains("cursor") {
                    Self::BadRequest {
                        errors: vec![FieldError::parameter("cursor", detail.clone())],
                        detail,
                    }
                } else {
                    Self::bad_request(detail)
                }
            }
            StoreError::Fenced { .. } => Self::NotLeader,
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<EngineError> for ApiError {
    fn from(error: EngineError) -> Self {
        match error {
            EngineError::NotLeader => Self::NotLeader,
            EngineError::AlreadyRunning { run_id } => Self::ScanAlreadyRunning(run_id),
            EngineError::ScanNotRunning(id) => {
                Self::ScanNotRunning(format!("scan {id} is not running on this replica"))
            }
            EngineError::Saturated { retry_after } => Self::ChecksSaturated { retry_after },
            EngineError::Invalid(detail) => Self::Validation {
                detail,
                errors: Vec::new(),
            },
            EngineError::NotFound { entity, id } => Self::NotFound { entity, id },
            EngineError::ShuttingDown => {
                Self::Unavailable("the service is shutting down".to_owned())
            }
            EngineError::Store(store) => store.into(),
            other => Self::Internal(other.to_string()),
        }
    }
}

/// Header names used across the API.
pub(crate) mod headers {
    use super::HeaderName;

    /// Legacy API key header.
    pub(crate) const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");
    /// IETF rate limit policy header.
    pub(crate) const RATELIMIT_POLICY: HeaderName = HeaderName::from_static("ratelimit-policy");
    /// IETF rate limit state header.
    pub(crate) const RATELIMIT: HeaderName = HeaderName::from_static("ratelimit");
    /// RFC 9745 deprecation header.
    pub(crate) const DEPRECATION: HeaderName = HeaderName::from_static("deprecation");
    /// RFC 8594 sunset header.
    pub(crate) const SUNSET: HeaderName = HeaderName::from_static("sunset");
    /// Request id header.
    pub(crate) const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problem_types_are_unique_and_stable() {
        let mut slugs: Vec<&str> = ProblemType::ALL.iter().map(|t| t.slug()).collect();
        slugs.sort_unstable();
        slugs.dedup();
        assert_eq!(slugs.len(), ProblemType::ALL.len());
        assert_eq!(
            ProblemType::NotFound.uri(),
            "urn:blacklister:problem:not-found"
        );
    }

    #[test]
    fn retry_after_rounds_up() {
        assert_eq!(retry_after_secs(Duration::ZERO), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1001)), 2);
        assert_eq!(retry_after_secs(Duration::from_secs(3)), 3);
    }

    #[test]
    fn internal_errors_do_not_leak() {
        let problem = ApiError::Internal("password=hunter2".to_owned()).to_problem();
        assert_eq!(problem.status, 500);
        assert!(!problem.detail.unwrap_or_default().contains("hunter2"));
    }

    #[test]
    fn store_errors_map_to_statuses() {
        let cases = [
            (StoreError::not_found("target", "x"), 404),
            (StoreError::Conflict("dup".to_owned()), 409),
            (
                StoreError::AlreadyRunning {
                    run_id: ScanRunId::generate(),
                },
                409,
            ),
            (StoreError::Validation("invalid cursor".to_owned()), 400),
            (StoreError::Backend("down".to_owned()), 500),
        ];
        for (error, status) in cases {
            assert_eq!(ApiError::from(error).to_problem().status, status);
        }
    }

    #[test]
    fn engine_errors_map_to_statuses() {
        let cases = [
            (EngineError::NotLeader, 503),
            (
                EngineError::Saturated {
                    retry_after: Duration::from_secs(2),
                },
                503,
            ),
            (EngineError::Invalid("too many".to_owned()), 422),
            (EngineError::ShuttingDown, 503),
            (EngineError::ScanNotRunning(ScanRunId::generate()), 409),
        ];
        for (error, status) in cases {
            assert_eq!(ApiError::from(error).to_problem().status, status);
        }
    }

    #[test]
    fn not_leader_tells_when_to_retry() {
        let response = ApiError::from(EngineError::NotLeader).into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "10");
        let problem = ApiError::NotLeader.to_problem();
        assert_eq!(problem.retry_after, Some(10));
        assert_eq!(problem.kind, "urn:blacklister:problem:not-leader");
    }
}
