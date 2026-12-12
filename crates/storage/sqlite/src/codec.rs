//! Conversions between domain values and their SQLite column representation.

use std::{
    net::{IpAddr, Ipv6Addr},
    str::FromStr,
    time::Duration,
};

use blacklister_core::{
    domain::{Cidr, canonical_ip},
    storage::{Cursor, LEADER_LEASE, LeaseEpoch, Page, PageRequest, StoreError},
};
use jiff::{Timestamp, fmt::temporal::DateTimePrinter};
use serde::{Serialize, de::DeserializeOwned};
use sqlx::{
    Decode, Encode, Sqlite, SqliteConnection, Type,
    encode::IsNull,
    error::BoxDynError,
    sqlite::{SqliteArgumentsBuffer, SqliteTypeInfo, SqliteValueRef},
};

// ---------------------------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------------------------

/// Prints RFC 3339 UTC timestamps with exactly nine fractional digits.
///
/// A fixed width makes text order equal to time order, so comparisons, `ORDER BY` and indexes
/// work on the text column. (jiff's `Display` omits a zero fraction, and
/// `…:00Z` sorts after `…:00.5Z`.)
const PRINTER: DateTimePrinter = DateTimePrinter::new().precision(Some(9));

/// A timestamp column: fixed-width RFC 3339 UTC text.
///
/// Encoded with [`PRINTER`]; decoded with `jiff-sqlx`, which also accepts any other RFC 3339
/// form (and Julian day numbers) written by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ts(pub(crate) Timestamp);

impl Ts {
    /// The text stored for `timestamp`.
    pub(crate) fn text(timestamp: Timestamp) -> String {
        PRINTER.timestamp_to_string(&timestamp)
    }
}

impl From<Ts> for Timestamp {
    fn from(ts: Ts) -> Self {
        ts.0
    }
}

impl Type<Sqlite> for Ts {
    fn type_info() -> SqliteTypeInfo {
        <str as Type<Sqlite>>::type_info()
    }

    fn compatible(ty: &SqliteTypeInfo) -> bool {
        <str as Type<Sqlite>>::compatible(ty)
    }
}

impl Encode<'_, Sqlite> for Ts {
    fn encode_by_ref(&self, buf: &mut SqliteArgumentsBuffer) -> Result<IsNull, BoxDynError> {
        Encode::<Sqlite>::encode(Self::text(self.0), buf)
    }
}

impl<'r> Decode<'r, Sqlite> for Ts {
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        let decoded = <jiff_sqlx::Timestamp as Decode<'r, Sqlite>>::decode(value)?;
        Ok(Self(decoded.to_jiff()))
    }
}

/// `Option<Timestamp>` to an optional column value.
pub(crate) fn ts_opt(timestamp: Option<Timestamp>) -> Option<Ts> {
    timestamp.map(Ts)
}

/// `Option<Ts>` read from a row to `Option<Timestamp>`.
pub(crate) fn from_ts_opt(ts: Option<Ts>) -> Option<Timestamp> {
    ts.map(Timestamp::from)
}

/// `now + duration`, saturating at the end of time.
pub(crate) fn plus(now: Timestamp, duration: Duration) -> Timestamp {
    now.saturating_add(duration).unwrap_or(Timestamp::MAX)
}

/// `now - duration`, saturating at the beginning of time.
pub(crate) fn minus(now: Timestamp, duration: Duration) -> Timestamp {
    now.saturating_sub(duration).unwrap_or(Timestamp::MIN)
}

// ---------------------------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------------------------

/// An address as `(family, 16 big-endian bytes)`. IPv4 addresses are stored IPv4-mapped;
/// IPv4-mapped IPv6 input is unmapped first, so every address has one representation.
pub(crate) fn ip_key(ip: IpAddr) -> (i64, Vec<u8>) {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => (4, v4.to_ipv6_mapped().octets().to_vec()),
        IpAddr::V6(v6) => (6, v6.octets().to_vec()),
    }
}

/// The inverse of [`ip_key`].
pub(crate) fn ip_from_key(family: i64, bytes: &[u8]) -> Result<IpAddr, StoreError> {
    let octets: [u8; 16] = bytes
        .try_into()
        .map_err(|_| corrupt(format!("address of {} bytes", bytes.len())))?;
    let v6 = Ipv6Addr::from(octets);
    match family {
        4 => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .ok_or_else(|| corrupt(format!("IPv4 address stored as {v6}"))),
        6 => Ok(IpAddr::V6(v6)),
        other => Err(corrupt(format!("address family {other}"))),
    }
}

/// The range columns of a block: `(family, net_start, net_end)`.
pub(crate) fn cidr_range(cidr: Cidr) -> (i64, Vec<u8>, Vec<u8>) {
    let (family, start) = ip_key(cidr.first());
    let (_, end) = ip_key(cidr.last());
    (family, start, end)
}

/// An optional address as optional `(family, bytes)` parameters.
pub(crate) fn ip_key_opt(ip: Option<IpAddr>) -> (Option<i64>, Option<Vec<u8>>) {
    ip.map(ip_key).unzip()
}

// ---------------------------------------------------------------------------------------------
// Text, JSON and integers
// ---------------------------------------------------------------------------------------------

/// The string a unit enum serializes to (`snake_case` names, dotted event types).
pub(crate) fn enum_text<T: Serialize>(value: &T) -> Result<String, StoreError> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        Ok(other) => Err(StoreError::Backend(format!(
            "expected a unit enum, got {other}"
        ))),
        Err(error) => Err(StoreError::backend(error)),
    }
}

/// Parses a unit enum from its serialized string.
pub(crate) fn parse_enum<T: DeserializeOwned>(text: &str) -> Result<T, StoreError> {
    serde_json::from_value(serde_json::Value::String(text.to_owned()))
        .map_err(|error| corrupt(format!("`{text}`: {error}")))
}

/// Serializes a value into a JSON column.
pub(crate) fn to_json<T: Serialize + ?Sized>(value: &T) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(StoreError::backend)
}

/// Deserializes a JSON column.
pub(crate) fn from_json<T: DeserializeOwned>(text: &str) -> Result<T, StoreError> {
    serde_json::from_str(text).map_err(|error| corrupt(format!("JSON column: {error}")))
}

/// Deserializes an optional JSON column.
pub(crate) fn from_json_opt<T: DeserializeOwned>(
    text: Option<&str>,
) -> Result<Option<T>, StoreError> {
    text.map(from_json).transpose()
}

/// Parses a text column with [`FromStr`] (ids, zones, CIDR blocks).
pub(crate) fn parse<T>(text: &str) -> Result<T, StoreError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    text.parse()
        .map_err(|error| corrupt(format!("`{text}`: {error}")))
}

/// Parses an optional text column with [`FromStr`].
pub(crate) fn parse_opt<T>(text: Option<&str>) -> Result<Option<T>, StoreError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    text.map(parse).transpose()
}

/// An unsigned count or counter to an `INTEGER` column.
pub(crate) fn int<T>(value: T) -> Result<i64, StoreError>
where
    T: TryInto<i64> + Copy + std::fmt::Display,
{
    value
        .try_into()
        .map_err(|_| StoreError::Validation(format!("{value} does not fit in a 64-bit integer")))
}

/// An `INTEGER` column to an unsigned Rust integer.
pub(crate) fn uint<T>(value: i64) -> Result<T, StoreError>
where
    i64: TryInto<T>,
{
    value
        .try_into()
        .map_err(|_| corrupt(format!("integer {value} out of range")))
}

/// A value read from the database that does not decode: the schema was bypassed.
pub(crate) fn corrupt(detail: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(format!("corrupt row: {detail}"))
}

/// Renders a driver error. Constraint violations that callers must see as conflicts are
/// mapped where they can occur, with [`is_unique_violation`].
pub(crate) fn db(error: sqlx::Error) -> StoreError {
    StoreError::backend(error)
}

/// Whether `error` is a `UNIQUE` or `PRIMARY KEY` violation.
pub(crate) fn is_unique_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}

// ---------------------------------------------------------------------------------------------
// Fencing and pagination
// ---------------------------------------------------------------------------------------------

/// Rejects a write whose epoch is not the current epoch of the leader lease. Must run on the
/// connection of the write transaction, before any other statement of it.
pub(crate) async fn fence(
    conn: &mut SqliteConnection,
    presented: LeaseEpoch,
) -> Result<(), StoreError> {
    let current = sqlx::query_scalar!("SELECT epoch FROM leases WHERE name = ?1", LEADER_LEASE)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?
        .map(|epoch| uint(epoch).map(LeaseEpoch))
        .transpose()?;
    if current == Some(presented) {
        Ok(())
    } else {
        Err(StoreError::Fenced { presented, current })
    }
}

/// The keyset a page continues after, if any.
pub(crate) fn after<K: DeserializeOwned>(page: &PageRequest) -> Result<Option<K>, StoreError> {
    page.cursor.as_ref().map(Cursor::decode::<K>).transpose()
}

/// The `LIMIT` of a page query: one row more than the page, to learn whether more follow.
pub(crate) fn fetch_limit(page: &PageRequest) -> i64 {
    i64::from(page.limit()) + 1
}

/// Builds a page from up to `limit + 1` rows in listing order. The key of the last item
/// becomes the cursor if more rows follow.
pub(crate) fn into_page<T, K: Serialize>(
    mut items: Vec<T>,
    page: &PageRequest,
    key: impl Fn(&T) -> K,
) -> Result<Page<T>, StoreError> {
    let limit = usize::try_from(page.limit()).unwrap_or(usize::MAX);
    let more = items.len() > limit;
    items.truncate(limit);
    let next_cursor = match items.last() {
        Some(last) if more => Some(Cursor::encode(&key(last))?),
        _ => None,
    };
    Ok(Page { items, next_cursor })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_fixed_width_and_ordered() {
        let whole = Timestamp::from_second(1_800_000_000).unwrap();
        let fraction = whole
            .checked_add(jiff::SignedDuration::from_millis(500))
            .unwrap();
        let (a, b) = (Ts::text(whole), Ts::text(fraction));
        assert_eq!(a, "2027-01-15T08:00:00.000000000Z");
        assert_eq!(a.len(), b.len());
        assert!(a < b);
        assert_eq!(a.parse::<Timestamp>().unwrap(), whole);
    }

    #[test]
    fn addresses_round_trip_and_sort_numerically() {
        let addresses: Vec<IpAddr> = [
            "0.0.0.1",
            "192.0.2.1",
            "255.255.255.255",
            "::",
            "2001:db8::1",
        ]
        .iter()
        .map(|text| text.parse().unwrap())
        .collect();
        let keys: Vec<(i64, Vec<u8>)> = addresses.iter().map(|ip| ip_key(*ip)).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        for (ip, (family, bytes)) in addresses.iter().zip(&keys) {
            assert_eq!(ip_from_key(*family, bytes).unwrap(), *ip);
        }
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(ip_key(mapped), keys[1]);
        assert!(ip_from_key(5, &keys[0].1).is_err());
        assert!(ip_from_key(4, &[0; 4]).is_err());
        assert_eq!(ip_key_opt(None), (None, None));
    }

    #[test]
    fn enums_round_trip_through_text() {
        use blacklister_core::domain::EventType;
        let text = enum_text(&EventType::RblHealthChanged).unwrap();
        assert_eq!(text, "rbl.health_changed");
        assert_eq!(
            parse_enum::<EventType>(&text).unwrap(),
            EventType::RblHealthChanged
        );
        assert!(parse_enum::<EventType>("nope").is_err());
    }
}
