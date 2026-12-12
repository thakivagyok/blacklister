//! Reading the `NestJS` database (Prisma, SQLite) with runtime-checked sqlx queries.
//!
//! Only `blacklist_history` matters: `blacklist_status` holds the old overall state, which is
//! deliberately not imported.

use std::path::Path;

use sqlx::{
    Connection as _, Row as _,
    sqlite::{SqliteConnectOptions, SqliteConnection},
};

use super::plan::{LegacyData, LegacyRow, LegacyTimestamp};

/// Why the legacy database cannot be read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReadError {
    /// The file is not a database of the `NestJS` version.
    #[error("no `blacklist_history` table: not a database of the `NestJS` version")]
    NotLegacy,
    /// SQLite failed.
    #[error(transparent)]
    Sqlite(#[from] sqlx::Error),
}

/// Transition rows, oldest first. `typeof` tells integer milliseconds (Prisma) from text.
const HISTORY: &str = r#"
SELECT "id", "ipAddress", "rblDomain", "status",
       typeof("checkTimestamp") AS ts_type, CAST("checkTimestamp" AS TEXT) AS ts_text,
       CAST("aRecords" AS TEXT) AS a_records, "txtRecords"
FROM "blacklist_history"
WHERE "status" IN ('listed', 'not_listed')
ORDER BY "checkTimestamp", "id"
"#;

/// Opens the database read-only and reads the transition rows.
pub(crate) async fn read_database(path: &Path) -> Result<LegacyData, ReadError> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false);
    let mut connection = SqliteConnection::connect_with(&options).await?;

    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'blacklist_history'",
    )
    .fetch_one(&mut connection)
    .await?;
    if tables == 0 {
        return Err(ReadError::NotLegacy);
    }

    let error_rows: i64 = sqlx::query_scalar(
        r#"SELECT count(*) FROM "blacklist_history" WHERE "status" NOT IN ('listed', 'not_listed')"#,
    )
    .fetch_one(&mut connection)
    .await?;

    let rows = sqlx::query(HISTORY)
        .fetch_all(&mut connection)
        .await?
        .into_iter()
        .map(|row| {
            let ts_type: String = row.try_get("ts_type")?;
            let ts_text: Option<String> = row.try_get("ts_text")?;
            let ts_text = ts_text.unwrap_or_default();
            let checked_at = match ts_type.as_str() {
                "integer" | "real" => ts_text
                    .split('.')
                    .next()
                    .and_then(|millis| millis.parse().ok())
                    .map_or_else(
                        || LegacyTimestamp::Text(ts_text.clone()),
                        LegacyTimestamp::Millis,
                    ),
                _ => LegacyTimestamp::Text(ts_text),
            };
            Ok(LegacyRow {
                id: row.try_get("id")?,
                ip: row.try_get("ipAddress")?,
                rbl_domain: row.try_get("rblDomain")?,
                status: row.try_get("status")?,
                checked_at,
                a_records: row.try_get("a_records")?,
                txt_records: row.try_get("txtRecords")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    connection.close().await?;

    Ok(LegacyData {
        rows,
        error_rows: u64::try_from(error_rows).unwrap_or(0),
    })
}
