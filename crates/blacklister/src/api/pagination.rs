//! Cursor pagination: `limit` and opaque `cursor` query parameters, `{items, next_cursor}`
//! bodies and an RFC 8288 `Link: <...>; rel="next"` header.

use axum::{
    Json,
    http::{HeaderValue, Uri, header},
    response::{IntoResponse, Response},
};
use blacklister_core::storage::{Cursor, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page, PageRequest};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::error::{ApiError, FieldError};

/// The pagination query parameters.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct PageParams {
    /// Maximum number of items (1 to 500, default 50).
    #[param(minimum = 1, maximum = 500)]
    pub(crate) limit: Option<u32>,
    /// The `next_cursor` of the previous page.
    pub(crate) cursor: Option<String>,
}

impl PageParams {
    /// Validates the parameters into a storage page request.
    pub(crate) fn to_request(&self) -> Result<PageRequest, ApiError> {
        let limit = self.limit.unwrap_or(DEFAULT_PAGE_LIMIT);
        if !(1..=MAX_PAGE_LIMIT).contains(&limit) {
            return Err(ApiError::BadRequest {
                detail: format!("limit must be between 1 and {MAX_PAGE_LIMIT}"),
                errors: vec![FieldError::parameter(
                    "limit",
                    format!("must be between 1 and {MAX_PAGE_LIMIT}"),
                )],
            });
        }
        let cursor = match self.cursor.as_deref() {
            None | Some("") => None,
            Some(token) => Some(Cursor::from_token(token)),
        };
        Ok(PageRequest::new(limit, cursor))
    }
}

/// One page of a listing.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct PageBody<T> {
    /// The items, in the listing's order.
    pub(crate) items: Vec<T>,
    /// Pass as `cursor` to get the next page; `null` on the last page.
    pub(crate) next_cursor: Option<String>,
}

/// A page response: JSON body plus `Link` header to the next page.
#[derive(Debug)]
pub(crate) struct Paginated<T> {
    page: Page<T>,
    uri: Uri,
}

impl<T> Paginated<T> {
    /// A page of items answering the request for `uri`.
    pub(crate) const fn new(page: Page<T>, uri: Uri) -> Self {
        Self { page, uri }
    }
}

impl<T: Serialize> IntoResponse for Paginated<T> {
    fn into_response(self) -> Response {
        let next_cursor = self.page.next_cursor.map(|c| c.as_str().to_owned());
        let link = next_cursor
            .as_deref()
            .map(|cursor| next_link(&self.uri, cursor));
        let mut response = Json(PageBody {
            items: self.page.items,
            next_cursor,
        })
        .into_response();
        if let Some(link) = link
            && let Ok(value) = HeaderValue::from_str(&link)
        {
            response.headers_mut().insert(header::LINK, value);
        }
        response
    }
}

/// `<path?query-with-new-cursor>; rel="next"`: the request URI with its `cursor` parameter
/// replaced, so filters and `limit` carry over.
fn next_link(uri: &Uri, cursor: &str) -> String {
    let mut pairs: Vec<&str> = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with("cursor=") && *pair != "cursor")
        .collect();
    let cursor_pair = format!("cursor={}", percent_encode(cursor));
    pairs.push(&cursor_pair);
    format!("<{}?{}>; rel=\"next\"", uri.path(), pairs.join("&"))
}

/// Percent-encodes everything outside the RFC 3986 unreserved set.
pub(crate) fn percent_encode(value: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_links_keep_filters_and_replace_the_cursor() {
        let uri: Uri = "/api/v1/targets?label=web&cursor=old&limit=2"
            .parse()
            .unwrap();
        assert_eq!(
            next_link(&uri, "abc_-1"),
            "</api/v1/targets?label=web&limit=2&cursor=abc_-1>; rel=\"next\""
        );
        let uri: Uri = "/api/v1/events".parse().unwrap();
        assert_eq!(
            next_link(&uri, "a+b/c="),
            "</api/v1/events?cursor=a%2Bb%2Fc%3D>; rel=\"next\""
        );
    }

    #[test]
    fn limits_are_validated() {
        assert_eq!(PageParams::default().to_request().unwrap().limit(), 50);
        let params = PageParams {
            limit: Some(0),
            cursor: None,
        };
        assert!(params.to_request().is_err());
        let params = PageParams {
            limit: Some(501),
            cursor: None,
        };
        assert!(params.to_request().is_err());
        let params = PageParams {
            limit: Some(500),
            cursor: Some(String::new()),
        };
        let request = params.to_request().unwrap();
        assert_eq!((request.limit(), request.cursor), (500, None));
    }
}
