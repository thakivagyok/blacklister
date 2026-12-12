//! The error type of the storage boundary.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::domain::ScanRunId;

/// Monotonic counter of the leader lease. Every acquisition by a new holder increments it.
///
/// Writes of the scan engine and the outbox dispatcher carry the epoch they were started
/// under; a backend rejects them with [`StoreError::Fenced`] once a newer epoch exists, so a
/// replica that lost the lease without noticing cannot corrupt state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseEpoch(pub u64);

impl LeaseEpoch {
    /// The epoch following this one.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for LeaseEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Errors returned by every repository method.
///
/// Backend-specific errors (sqlx, IO) never cross the boundary as types; they are rendered
/// into [`StoreError::Backend`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The addressed row does not exist.
    #[error("{entity} `{id}` not found")]
    NotFound {
        /// Kind of entity, such as `target` or `rbl`.
        entity: &'static str,
        /// The id that was looked up.
        id: String,
    },
    /// A uniqueness or state precondition failed (duplicate CIDR, duplicate zone, finalizing
    /// a run that is not running, reviving a notification that is not dead).
    #[error("conflict: {0}")]
    Conflict(String),
    /// Another scan run is in progress; at most one run may be `running`.
    #[error("scan {run_id} is already running")]
    AlreadyRunning {
        /// The run in progress.
        run_id: ScanRunId,
    },
    /// The presented lease epoch is not the current epoch of the leader lease: this replica
    /// is no longer the leader and must stop writing.
    #[error("stale lease epoch {presented} (current: {current:?})")]
    Fenced {
        /// The epoch the caller presented.
        presented: LeaseEpoch,
        /// The epoch of the leader lease now; `None` if the lease was never acquired.
        current: Option<LeaseEpoch>,
    },
    /// The input is malformed (for example an undecodable cursor).
    #[error("invalid input: {0}")]
    Validation(String),
    /// The backend failed (connection, IO, SQL, serialization).
    #[error("storage backend error: {0}")]
    Backend(String),
}

impl StoreError {
    /// Builds a [`StoreError::NotFound`].
    pub fn not_found(entity: &'static str, id: impl fmt::Display) -> Self {
        Self::NotFound {
            entity,
            id: id.to_string(),
        }
    }

    /// Builds a [`StoreError::Backend`] from any displayable error.
    pub fn backend(error: impl fmt::Display) -> Self {
        Self::Backend(error.to_string())
    }

    /// Whether this is [`StoreError::NotFound`].
    pub const fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound { .. })
    }
}

/// Result alias of the storage boundary.
pub type StoreResult<T> = Result<T, StoreError>;
