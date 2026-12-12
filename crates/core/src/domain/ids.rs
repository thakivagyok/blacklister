//! Identifier newtypes.
//!
//! Every persistent entity has its own `UUIDv7` identifier type, so a target id can never be
//! passed where an RBL id is expected. Version 7 ids sort by creation time, which keeps primary
//! key indexes append-mostly and makes ids usable as pagination tie-breakers.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Error returned when a string is not a valid identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind} `{input}`: expected a UUID")]
pub struct IdParseError {
    /// Name of the identifier type that failed to parse.
    pub kind: &'static str,
    /// The rejected input.
    pub input: String,
}

macro_rules! uuid_id {
    ($(#[$meta:meta])* $name:ident, $kind:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generates a fresh, time-ordered (`UUIDv7`) identifier.
            pub fn generate() -> Self {
                Self(Uuid::now_v7())
            }

            /// Wraps an existing UUID, for example one read from a database row.
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// Returns the underlying UUID.
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.as_hyphenated().fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s)
                    .map(Self)
                    .map_err(|_| IdParseError { kind: $kind, input: s.to_owned() })
            }
        }

        impl From<Uuid> for $name {
            fn from(uuid: Uuid) -> Self {
                Self(uuid)
            }
        }

        impl From<$name> for Uuid {
            fn from(id: $name) -> Self {
                id.0
            }
        }
    };
}

uuid_id!(
    /// Identifies a monitored target (an IP address or CIDR block).
    TargetId,
    "target id"
);
uuid_id!(
    /// Identifies an RBL zone in the catalog.
    RblId,
    "RBL id"
);
uuid_id!(
    /// Identifies one scan run.
    ScanRunId,
    "scan run id"
);
uuid_id!(
    /// Identifies a notification channel.
    ChannelId,
    "channel id"
);
uuid_id!(
    /// Identifies an outbox notification. It doubles as the `webhook-id` header, so it is
    /// stable across delivery retries.
    NotificationId,
    "notification id"
);
uuid_id!(
    /// Identifies an API key record (not the public `key_id` embedded in the token).
    ApiKeyId,
    "API key id"
);
uuid_id!(
    /// Identifies a recorded event (a state transition or health change).
    EventId,
    "event id"
);
uuid_id!(
    /// Identifies an audit log entry.
    AuditId,
    "audit id"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_through_strings_and_json() {
        let id = TargetId::generate();
        assert_eq!(id.to_string().parse::<TargetId>().unwrap(), id);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{id}\""));
        assert_eq!(serde_json::from_str::<TargetId>(&json).unwrap(), id);
    }

    #[test]
    fn generated_ids_are_version_7_and_time_ordered() {
        let first = EventId::generate();
        let second = EventId::generate();
        assert_eq!(first.as_uuid().get_version_num(), 7);
        assert!(first <= second);
    }

    #[test]
    fn invalid_ids_are_rejected_with_context() {
        let err = "nope".parse::<RblId>().unwrap_err();
        assert_eq!(err.kind, "RBL id");
        assert_eq!(err.to_string(), "invalid RBL id `nope`: expected a UUID");
    }
}
