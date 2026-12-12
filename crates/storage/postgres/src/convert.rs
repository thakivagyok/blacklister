//! Conversions between domain values and column values, error mapping, fencing and keyset
//! pagination helpers shared by all repositories.

use std::{net::IpAddr, time::Duration};

use blacklister_core::{
    domain::Severity,
    storage::{Cursor, LEADER_LEASE, LeaseEpoch, Page, PageRequest, StoreError},
};
use ipnet::IpNet;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use serde::{Serialize, de::DeserializeOwned};
use sqlx::PgConnection;

/// Column type of `timestamptz` values (see `sqlx.toml`).
pub(crate) type Ts = jiff_sqlx::Timestamp;

/// Renders a driver error into [`StoreError::Backend`].
pub(crate) fn db(error: sqlx::Error) -> StoreError {
    StoreError::backend(error)
}

/// Whether `error` is a unique violation of the named constraint or index.
pub(crate) fn is_unique_violation(error: &sqlx::Error, constraint: &str) -> bool {
    error
        .as_database_error()
        .is_some_and(|error| error.is_unique_violation() && error.constraint() == Some(constraint))
}

/// A timestamp as a column value.
pub(crate) fn ts(timestamp: Timestamp) -> Ts {
    timestamp.to_sqlx()
}

/// An optional timestamp as a column value.
pub(crate) fn opt_ts(timestamp: Option<Timestamp>) -> Option<Ts> {
    timestamp.map(ts)
}

/// A column value as a timestamp.
pub(crate) fn from_ts(timestamp: Ts) -> Timestamp {
    timestamp.to_jiff()
}

/// An optional column value as a timestamp.
pub(crate) fn from_opt_ts(timestamp: Option<Ts>) -> Option<Timestamp> {
    timestamp.map(from_ts)
}

/// `now + duration`, saturating at the end of time (like the in-memory store).
pub(crate) fn plus(now: Timestamp, duration: Duration) -> Timestamp {
    now.saturating_add(duration).unwrap_or(Timestamp::MAX)
}

/// `now - duration`, saturating at the beginning of time.
pub(crate) fn minus(now: Timestamp, duration: Duration) -> Timestamp {
    now.saturating_sub(duration).unwrap_or(Timestamp::MIN)
}

/// A count or counter as a `bigint`. Values above `i64::MAX` cannot occur in practice and are
/// rejected rather than wrapped.
pub(crate) fn to_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Validation(format!("{value} is out of range")))
}

/// A `bigint` column that holds a non-negative count (enforced by CHECK constraints).
pub(crate) fn to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Backend(format!("negative count {value}")))
}

/// A `bigint` column that holds a `u32`.
pub(crate) fn to_u32(value: i64) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::Backend(format!("{value} does not fit in u32")))
}

/// An optional HTTP status as an `integer` column.
pub(crate) fn http_status(status: Option<u16>) -> Option<i32> {
    status.map(i32::from)
}

/// An `integer` HTTP status column.
pub(crate) fn from_http_status(status: Option<i32>) -> Result<Option<u16>, StoreError> {
    status
        .map(|status| {
            u16::try_from(status)
                .map_err(|_| StoreError::Backend(format!("invalid HTTP status {status}")))
        })
        .transpose()
}

/// A host address as an `inet` value.
pub(crate) fn net(ip: IpAddr) -> IpNet {
    IpNet::from(ip)
}

/// Serializes a value into a `jsonb` document.
pub(crate) fn to_json<T: Serialize>(value: &T) -> Result<serde_json::Value, StoreError> {
    serde_json::to_value(value).map_err(StoreError::backend)
}

/// Deserializes a `jsonb` document.
pub(crate) fn from_json<T: DeserializeOwned>(value: serde_json::Value) -> Result<T, StoreError> {
    serde_json::from_value(value)
        .map_err(|error| StoreError::Backend(format!("malformed stored document: {error}")))
}

/// The name of a unit-variant enum as stored in a `text` column (its serde name).
pub(crate) fn enum_name<T: Serialize>(value: &T) -> Result<String, StoreError> {
    match serde_json::to_value(value).map_err(StoreError::backend)? {
        serde_json::Value::String(name) => Ok(name),
        other => Err(StoreError::Backend(format!("{other} is not an enum name"))),
    }
}

/// Parses a unit-variant enum from a `text` column (by its serde name).
pub(crate) fn parse_enum<T: DeserializeOwned>(name: &str) -> Result<T, StoreError> {
    serde_json::from_value(serde_json::Value::String(name.to_owned()))
        .map_err(|_| StoreError::Backend(format!("unknown stored value `{name}`")))
}

/// The rank of a severity (0 = info .. 4 = critical) as stored in `smallint` columns.
pub(crate) fn severity_rank(severity: Severity) -> i16 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// The severity of a stored rank.
pub(crate) fn severity_from_rank(rank: i16) -> Result<Severity, StoreError> {
    usize::try_from(rank)
        .ok()
        .and_then(|index| Severity::ALL.get(index).copied())
        .ok_or_else(|| StoreError::Backend(format!("invalid severity rank {rank}")))
}

/// An epoch as stored in the `leases.epoch` and `scan_runs.lease_epoch` columns.
pub(crate) fn epoch_value(epoch: LeaseEpoch) -> Result<i64, StoreError> {
    to_i64(epoch.0)
}

/// A stored epoch.
pub(crate) fn epoch_from(value: i64) -> Result<LeaseEpoch, StoreError> {
    to_u64(value).map(LeaseEpoch)
}

/// Rejects a write whose epoch is not the current epoch of the leader lease.
///
/// Runs inside the caller's transaction and locks the lease row `FOR SHARE` until it ends, so
/// a new leader cannot take the lease over (which needs a row lock) while a write fenced under
/// the old epoch is still in flight: once a takeover commits, every later write with the old
/// epoch fails here.
pub(crate) async fn fence(
    conn: &mut PgConnection,
    presented: LeaseEpoch,
) -> Result<(), StoreError> {
    let current = sqlx::query_scalar!(
        "SELECT epoch FROM leases WHERE name = $1 FOR SHARE",
        LEADER_LEASE
    )
    .fetch_optional(conn)
    .await
    .map_err(db)?
    .map(epoch_from)
    .transpose()?;
    if current == Some(presented) {
        Ok(())
    } else {
        Err(StoreError::Fenced { presented, current })
    }
}

/// Decodes the keyset of a page request, if it continues a listing.
pub(crate) fn after<K: DeserializeOwned>(page: &PageRequest) -> Result<Option<K>, StoreError> {
    page.cursor.as_ref().map(Cursor::decode::<K>).transpose()
}

/// Number of rows to fetch for a page: one more than the limit, to learn whether more follow.
pub(crate) fn fetch_limit(page: &PageRequest) -> i64 {
    i64::from(page.limit()) + 1
}

/// Builds a page from up to `limit + 1` rows fetched in listing order: keeps `limit` rows and
/// emits the keyset of the last kept row as the next cursor if a further row was fetched.
pub(crate) fn paginate<T, K: Serialize>(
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
