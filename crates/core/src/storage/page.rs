//! Cursor pagination.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::error::StoreError;

/// Page size used when the client does not ask for one.
pub const DEFAULT_PAGE_LIMIT: u32 = 50;
/// Largest page size a client can ask for.
pub const MAX_PAGE_LIMIT: u32 = 500;

/// An opaque position in a listing.
///
/// Clients treat it as a token. Backends encode whatever keyset they need (usually the sort
/// key and id of the last row) with [`Cursor::encode`]; a cursor is only meaningful for the
/// listing, filter and sort order that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Cursor(String);

impl Cursor {
    /// Wraps a token received from a client.
    pub fn from_token(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    /// The token to hand to clients.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Encodes a backend-defined keyset as URL-safe base64 of its JSON form.
    pub fn encode<T: Serialize>(keyset: &T) -> Result<Self, StoreError> {
        let json = serde_json::to_vec(keyset).map_err(StoreError::backend)?;
        Ok(Self(URL_SAFE_NO_PAD.encode(json)))
    }

    /// Decodes a keyset. A token that does not decode is a client error
    /// ([`StoreError::Validation`]).
    ///
    /// ```
    /// use blacklister_core::storage::Cursor;
    ///
    /// let cursor = Cursor::encode(&("2026-12-12T00:00:00Z", 42)).unwrap();
    /// let (ts, n): (String, u32) = cursor.decode().unwrap();
    /// assert_eq!((ts.as_str(), n), ("2026-12-12T00:00:00Z", 42));
    /// assert!(Cursor::from_token("garbage!").decode::<(String, u32)>().is_err());
    /// ```
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T, StoreError> {
        let invalid = || StoreError::Validation("invalid cursor".to_owned());
        let bytes = URL_SAFE_NO_PAD.decode(&self.0).map_err(|_| invalid())?;
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }
}

/// Which page of a listing to return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRequest {
    /// Maximum number of items, between 1 and [`MAX_PAGE_LIMIT`].
    limit: u32,
    /// Where to continue; `None` for the first page.
    pub cursor: Option<Cursor>,
}

impl PageRequest {
    /// A request for at most `limit` items (clamped to `1..=MAX_PAGE_LIMIT`) after `cursor`.
    pub fn new(limit: u32, cursor: Option<Cursor>) -> Self {
        Self {
            limit: limit.clamp(1, MAX_PAGE_LIMIT),
            cursor,
        }
    }

    /// The first page with at most `limit` items.
    pub fn first(limit: u32) -> Self {
        Self::new(limit, None)
    }

    /// The page after `cursor`, keeping the limit.
    #[must_use]
    pub fn after(&self, cursor: Cursor) -> Self {
        Self {
            limit: self.limit,
            cursor: Some(cursor),
        }
    }

    /// The (already clamped) page size.
    pub const fn limit(&self) -> u32 {
        self.limit
    }
}

impl Default for PageRequest {
    fn default() -> Self {
        Self::first(DEFAULT_PAGE_LIMIT)
    }
}

/// One page of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    /// The items, in the listing's order.
    pub items: Vec<T>,
    /// Cursor of the next page; `None` on the last page.
    pub next_cursor: Option<Cursor>,
}

impl<T> Page<T> {
    /// Converts the items, keeping the cursor.
    pub fn map<U>(self, f: impl FnMut(T) -> U) -> Page<U> {
        Page {
            items: self.items.into_iter().map(f).collect(),
            next_cursor: self.next_cursor,
        }
    }
}

impl<T> Default for Page<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            next_cursor: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_clamped() {
        assert_eq!(PageRequest::new(0, None).limit(), 1);
        assert_eq!(PageRequest::new(10_000, None).limit(), MAX_PAGE_LIMIT);
        assert_eq!(PageRequest::default().limit(), DEFAULT_PAGE_LIMIT);
        let next = PageRequest::first(7).after(Cursor::from_token("x"));
        assert_eq!(
            (next.limit(), next.cursor.unwrap().as_str().to_owned()),
            (7, "x".to_owned())
        );
    }

    #[test]
    fn cursors_are_opaque_and_validated() {
        let cursor = Cursor::encode(&(1u8, "a/b+c")).unwrap();
        assert!(
            cursor
                .as_str()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_eq!(
            cursor.decode::<(u8, String)>().unwrap(),
            (1, "a/b+c".to_owned())
        );
        // Valid base64 of the wrong shape is rejected too.
        assert_eq!(
            cursor.decode::<Vec<String>>(),
            Err(StoreError::Validation("invalid cursor".to_owned()))
        );
        assert!(Cursor::from_token("").decode::<u8>().is_err());
    }

    #[test]
    fn pages_map_items() {
        let page = Page {
            items: vec![1, 2],
            next_cursor: Some(Cursor::from_token("n")),
        };
        let mapped = page.map(|n| n * 10);
        assert_eq!(mapped.items, vec![10, 20]);
        assert!(mapped.next_cursor.is_some());
        assert_eq!(Page::<u8>::default().items, Vec::<u8>::new());
    }
}
