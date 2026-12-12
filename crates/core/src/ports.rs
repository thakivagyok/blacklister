//! Outbound ports: the interfaces the engine needs besides storage.
//!
//! Like the storage traits, async methods are declared as `-> impl Future<..> + Send` so that
//! they work on a multi-threaded runtime without `async_trait` or `dyn`; implementations use
//! plain `async fn`.

use std::{future::Future, time::Duration};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    domain::{DnsOutcome, QueryName},
    storage::{Channel, Notification, Store},
};

/// Error of a TXT lookup. It never invalidates a positive A answer: the listing is recorded
/// without TXT.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("TXT lookup failed: {0}")]
pub struct TxtLookupError(pub String);

/// DNS lookups against the configured recursive resolver.
///
/// Implementations do not retry beyond what the resolver library does, do not cache beyond
/// the capped TTLs, and bound every lookup by the configured timeout (reported as
/// [`DnsOutcome::Timeout`]). Rate limiting is the engine's job.
pub trait Resolver: Send + Sync + 'static {
    /// Looks up the A records of `name`. Never fails: every failure mode is a
    /// [`DnsOutcome`].
    fn lookup_a(&self, name: &QueryName) -> impl Future<Output = DnsOutcome> + Send;

    /// Looks up the TXT records of `name`, one string per record (character strings of a
    /// record concatenated). Only called after a positive A answer. An empty list is a valid
    /// result.
    fn lookup_txt(
        &self,
        name: &QueryName,
    ) -> impl Future<Output = Result<Vec<String>, TxtLookupError>> + Send;
}

/// The result of one delivery attempt, checked explicitly by the sender (SMTP reply code,
/// HTTP status). There is no "logged as sent".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DeliveryOutcome {
    /// The receiver accepted the message.
    Delivered {
        /// HTTP status, for HTTP channels.
        http_status: Option<u16>,
    },
    /// A temporary failure (5xx, 429, timeout, network error): retry with backoff.
    Retryable {
        /// What went wrong.
        error: String,
        /// HTTP status, for HTTP channels.
        http_status: Option<u16>,
        /// `Retry-After` hint of the receiver.
        retry_after: Option<Duration>,
    },
    /// A permanent failure (other 4xx, invalid configuration, undecryptable secret): the
    /// notification is dead until revived.
    Permanent {
        /// What went wrong.
        error: String,
        /// HTTP status, for HTTP channels.
        http_status: Option<u16>,
    },
}

impl DeliveryOutcome {
    /// A successful delivery without an HTTP status.
    pub const fn delivered() -> Self {
        Self::Delivered { http_status: None }
    }

    /// A retryable failure without status or hint.
    pub fn retryable(error: impl Into<String>) -> Self {
        Self::Retryable {
            error: error.into(),
            http_status: None,
            retry_after: None,
        }
    }

    /// A permanent failure without status.
    pub fn permanent(error: impl Into<String>) -> Self {
        Self::Permanent {
            error: error.into(),
            http_status: None,
        }
    }

    /// Whether the message was delivered.
    pub const fn is_delivered(&self) -> bool {
        matches!(self, Self::Delivered { .. })
    }

    /// The HTTP status of the attempt, if any.
    pub const fn http_status(&self) -> Option<u16> {
        match self {
            Self::Delivered { http_status }
            | Self::Retryable { http_status, .. }
            | Self::Permanent { http_status, .. } => *http_status,
        }
    }

    /// The error description of a failed attempt.
    pub fn error(&self) -> Option<&str> {
        match self {
            Self::Delivered { .. } => None,
            Self::Retryable { error, .. } | Self::Permanent { error, .. } => Some(error),
        }
    }
}

/// Sends one notification to one channel.
///
/// The implementation picks the transport from [`Channel::config`], decrypts
/// [`Channel::secret`], renders the payload and performs exactly one attempt, bounded by its
/// own timeouts. It never retries; the outbox dispatcher does.
pub trait Notifier: Send + Sync + 'static {
    /// Performs one delivery attempt. [`Notification::id`] is the stable `webhook-id`;
    /// [`Notification::attempts`] is the number of this attempt.
    fn send(
        &self,
        channel: &Channel,
        notification: &Notification,
    ) -> impl Future<Output = DeliveryOutcome> + Send;
}

/// Wall-clock time. Waiting (sleeps, intervals, timeouts) uses `tokio::time`, which tests
/// control separately.
pub trait Clock: Send + Sync + 'static {
    /// The current time.
    fn now(&self) -> Timestamp;
}

/// The real clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// The dependency bundle of the engine and the use cases.
///
/// Components are generic over one `D: Deps` instead of four type parameters. The binary has
/// exactly one implementation (`ProdDeps`, with the `AnyStore` enum as its store); tests use
/// `TestDeps` from the testkit.
pub trait Deps: Send + Sync + 'static {
    /// The storage backend.
    type Store: Store;
    /// The DNS resolver.
    type Resolver: Resolver;
    /// The notification sender.
    type Notifier: Notifier;
    /// The clock.
    type Clock: Clock;

    /// The storage backend.
    fn store(&self) -> &Self::Store;
    /// The DNS resolver.
    fn resolver(&self) -> &Self::Resolver;
    /// The notification sender.
    fn notifier(&self) -> &Self::Notifier;
    /// The clock.
    fn clock(&self) -> &Self::Clock;
}
