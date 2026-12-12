//! Extractors that reject with problem documents instead of axum's plain-text rejections.

use axum::{
    extract::{
        FromRequest, FromRequestParts, Json, Path, Query, Request,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{StatusCode, request::Parts},
};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};

use super::error::{ApiError, FieldError};

/// JSON request body. Rejections become `bad-request` (syntax), `validation-failed` (shape,
/// with a JSON Pointer when serde reports a path), `unsupported-media-type` or
/// `payload-too-large` problems.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ApiJson<T>(pub(crate) T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(json_rejection(&rejection)),
        }
    }
}

fn json_rejection(rejection: &JsonRejection) -> ApiError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return ApiError::PayloadTooLarge;
    }
    match rejection {
        JsonRejection::MissingJsonContentType(_) => ApiError::UnsupportedMediaType(
            "expected a request body with `Content-Type: application/json`".to_owned(),
        ),
        JsonRejection::JsonDataError(error) => {
            let text = error.body_text();
            let (path, detail) = split_serde_path(strip_axum_prefix(&text));
            let pointer = path.map_or_else(|| "/".to_owned(), |path| json_pointer(&path));
            ApiError::invalid_field(FieldError::body(pointer, detail))
        }
        JsonRejection::JsonSyntaxError(error) => {
            ApiError::bad_request(strip_axum_prefix(&error.body_text()).to_owned())
        }
        other => ApiError::bad_request(other.body_text()),
    }
}

/// Query string. A field that does not parse is a `bad-request` problem naming the
/// parameter.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ApiQuery<T>(pub(crate) T);

impl<T, S> FromRequestParts<S> for ApiQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(rejection) => Err(query_rejection(&rejection)),
        }
    }
}

fn query_rejection(rejection: &QueryRejection) -> ApiError {
    let text = rejection.body_text();
    let (parameter, detail) = split_serde_path(strip_axum_prefix(&text));
    let detail = detail.to_owned();
    ApiError::BadRequest {
        errors: vec![match parameter {
            Some(name) => FieldError::parameter(name, detail.clone()),
            None => FieldError {
                pointer: None,
                parameter: None,
                detail: detail.clone(),
            },
        }],
        detail: format!("invalid query string: {detail}"),
    }
}

/// Path parameters. A segment that does not parse (such as a malformed id) is a
/// `bad-request` problem naming the parameter.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ApiPath<T>(pub(crate) T);

impl<T, S> FromRequestParts<S> for ApiPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(rejection) => Err(path_rejection(&rejection)),
        }
    }
}

fn path_rejection(rejection: &PathRejection) -> ApiError {
    use axum::extract::path::ErrorKind;

    let PathRejection::FailedToDeserializePathParams(error) = rejection else {
        return ApiError::Internal(rejection.body_text());
    };
    let detail = strip_axum_prefix(&rejection.body_text()).to_owned();
    let parameter = match error.kind() {
        ErrorKind::ParseErrorAtKey { key, .. }
        | ErrorKind::InvalidUtf8InPathParam { key }
        | ErrorKind::DeserializeError { key, .. } => Some(key.clone()),
        _ => None,
    };
    ApiError::BadRequest {
        errors: parameter.map_or_else(Vec::new, |name| {
            vec![FieldError::parameter(name, detail.clone())]
        }),
        detail,
    }
}

/// Removes axum's `"Failed to deserialize ...: "` prefix.
fn strip_axum_prefix(text: &str) -> &str {
    text.split_once(": ").map_or(text, |(_, rest)| rest)
}

/// Splits `"a.b[2].c: message"` (the `serde_path_to_error` format axum uses) into the path
/// and the message. Returns `None` for the path if the text has no recognizable path.
fn split_serde_path(text: &str) -> (Option<String>, &str) {
    if let Some((path, message)) = text.split_once(": ")
        && !path.is_empty()
        && path != "."
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '[' | ']' | '-'))
    {
        return (Some(path.to_owned()), message);
    }
    (None, text)
}

/// Converts a `serde_path_to_error` path such as `targets[3].cidr` into the JSON Pointer
/// `/targets/3/cidr`.
fn json_pointer(path: &str) -> String {
    let mut pointer = String::new();
    for part in path.split('.') {
        let mut rest = part;
        if let Some(index) = rest.find('[') {
            let (name, indexes) = rest.split_at(index);
            if !name.is_empty() {
                pointer.push('/');
                pointer.push_str(&escape_pointer(name));
            }
            rest = indexes;
            for index in rest.split('[').filter(|s| !s.is_empty()) {
                pointer.push('/');
                pointer.push_str(index.trim_end_matches(']'));
            }
        } else {
            pointer.push('/');
            pointer.push_str(&escape_pointer(rest));
        }
    }
    pointer
}

/// A field of a partial update: absent (unchanged), explicitly `null` (cleared) or a value.
///
/// Use with `#[serde(default)]`; in the `OpenAPI` schema it is a nullable value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Patch<T> {
    /// The field was absent: leave the value unchanged.
    #[default]
    Unchanged,
    /// The field was `null`: clear the value.
    Clear,
    /// The field had a value.
    Set(T),
}

impl<T> Patch<T> {
    /// The value, if one was given.
    pub(crate) const fn value(&self) -> Option<&T> {
        match self {
            Self::Set(value) => Some(value),
            Self::Unchanged | Self::Clear => None,
        }
    }

    /// The `Option<Option<T>>` shape of the storage patch types (`None` unchanged,
    /// `Some(None)` cleared).
    #[expect(
        clippy::option_option,
        reason = "the storage patch types encode absent / null / value this way"
    )]
    pub(crate) fn into_storage(self) -> Option<Option<T>> {
        match self {
            Self::Unchanged => None,
            Self::Clear => Some(None),
            Self::Set(value) => Some(Some(value)),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Patch<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match Option::<T>::deserialize(deserializer)? {
            Some(value) => Self::Set(value),
            None => Self::Clear,
        })
    }
}

/// RFC 6901 escaping of one reference token.
pub(crate) fn escape_pointer(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_paths_become_json_pointers() {
        assert_eq!(json_pointer("cidr"), "/cidr");
        assert_eq!(json_pointer("targets[3].cidr"), "/targets/3/cidr");
        assert_eq!(json_pointer("a[1][2].b"), "/a/1/2/b");
        assert_eq!(escape_pointer("a/b~c"), "a~1b~0c");
    }

    #[test]
    fn paths_are_split_from_messages() {
        assert_eq!(
            split_serde_path("limit: invalid digit found in string"),
            (Some("limit".to_owned()), "invalid digit found in string")
        );
        assert_eq!(
            split_serde_path("missing field `cidr` at line 1 column 2"),
            (None, "missing field `cidr` at line 1 column 2")
        );
        assert_eq!(
            split_serde_path("unknown variant `x`, expected one of `a`, `b`"),
            (None, "unknown variant `x`, expected one of `a`, `b`")
        );
    }
}
