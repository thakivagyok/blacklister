//! `OpenAPI` mirrors of the domain enums used in requests and responses.
//!
//! The domain crate has no `utoipa` dependency, so the API declares its own enums with the
//! same wire names and converts with exhaustive `From` impls in both directions: a new
//! domain variant fails to compile here instead of silently missing from the document.

use blacklister_core::{
    domain::{
        EventSource as DomainEventSource, EventType as DomainEventType, IpFamily as DomainIpFamily,
        ListingStatus as DomainListingStatus, RblHealthStatus as DomainRblHealthStatus,
        ScanStatus as DomainScanStatus, ScanTrigger as DomainScanTrigger,
        Severity as DomainSeverity,
    },
    storage::{
        ChannelKind as DomainChannelKind, ListingSort as DomainListingSort,
        NotificationStatus as DomainNotificationStatus, RblSource as DomainRblSource,
        Scope as DomainScope,
    },
};

macro_rules! mirror_enum {
    (
        $(#[$meta:meta])*
        $name:ident mirrors $domain:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $wire:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash,
            serde::Serialize, serde::Deserialize, utoipa::ToSchema,
        )]
        pub(crate) enum $name {
            $( $(#[$vmeta])* #[serde(rename = $wire)] $variant ),+
        }

        impl From<$domain> for $name {
            fn from(value: $domain) -> Self {
                match value {
                    $( $domain::$variant => Self::$variant ),+
                }
            }
        }

        impl From<$name> for $domain {
            fn from(value: $name) -> Self {
                match value {
                    $( $name::$variant => Self::$variant ),+
                }
            }
        }

        impl $name {
            /// Every value, for tests.
            #[cfg(test)]
            pub(crate) const ALL: &[Self] = &[$( Self::$variant ),+];
        }
    };
}

mirror_enum! {
    /// How serious a listing is.
    Severity mirrors DomainSeverity {
        /// Informational policy lists.
        Info = "info",
        /// Low impact.
        Low = "low",
        /// Noticeable delivery impact.
        Medium = "medium",
        /// Widely used lists.
        High = "high",
        /// Nearly every receiver rejects.
        Critical = "critical",
    }
}

mirror_enum! {
    /// Status of an (IP, RBL) pair.
    ListingStatus mirrors DomainListingStatus {
        /// Never observed successfully.
        Unknown = "unknown",
        /// Listed.
        Listed = "listed",
        /// Not listed.
        NotListed = "not_listed",
    }
}

mirror_enum! {
    /// Health of an RBL zone.
    RblHealth mirrors DomainRblHealthStatus {
        /// Not probed yet.
        Unknown = "unknown",
        /// All probes passed.
        Up = "up",
        /// A probe failed; results of the zone count as errors.
        Down = "down",
    }
}

mirror_enum! {
    /// Lifecycle state of a scan run.
    ScanStatus mirrors DomainScanStatus {
        /// In progress.
        Running = "running",
        /// Finished normally.
        Completed = "completed",
        /// Aborted by an error.
        Failed = "failed",
        /// Cancelled on request.
        Cancelled = "cancelled",
        /// Cut short by shutdown, a crash or loss of leadership.
        Interrupted = "interrupted",
    }
}

mirror_enum! {
    /// What started a scan.
    ScanTrigger mirrors DomainScanTrigger {
        /// Process start.
        Startup = "startup",
        /// The cron schedule.
        Schedule = "schedule",
        /// A missed scheduled scan.
        Catchup = "catchup",
        /// API or CLI request.
        Manual = "manual",
        /// The first scan after an import; never notifies.
        Baseline = "baseline",
    }
}

mirror_enum! {
    /// Kind of a recorded event.
    EventType mirrors DomainEventType {
        /// An address became listed.
        ListingListed = "listing.listed",
        /// A listing was cleared.
        ListingCleared = "listing.cleared",
        /// An RBL went up or down.
        RblHealthChanged = "rbl.health_changed",
        /// A scan failed.
        ScanFailed = "scan.failed",
    }
}

mirror_enum! {
    /// Where an event came from.
    EventSource mirrors DomainEventSource {
        /// A scan or targeted re-check.
        Scan = "scan",
        /// A baseline scan.
        Baseline = "baseline",
        /// Imported from the legacy database.
        Legacy = "legacy",
        /// The RBL health prober.
        Health = "health",
    }
}

mirror_enum! {
    /// Address family.
    IpFamily mirrors DomainIpFamily {
        /// IPv4.
        V4 = "ipv4",
        /// IPv6.
        V6 = "ipv6",
    }
}

mirror_enum! {
    /// Permission of an API key.
    Scope mirrors DomainScope {
        /// Read everything except keys and the audit log.
        Read = "read",
        /// Create and change targets, RBLs, channels and scans.
        Write = "write",
        /// Everything, including keys and the audit log.
        Admin = "admin",
        /// On-demand checks only (the imported legacy key).
        ChecksRun = "checks:run",
    }
}

mirror_enum! {
    /// Kind of a notification channel.
    ChannelKind mirrors DomainChannelKind {
        /// Email over SMTP.
        Email = "email",
        /// Slack incoming webhook.
        Slack = "slack",
        /// Standard Webhooks endpoint.
        Webhook = "webhook",
    }
}

mirror_enum! {
    /// Delivery state of a notification.
    NotificationStatus mirrors DomainNotificationStatus {
        /// Waiting for the next attempt.
        Pending = "pending",
        /// Claimed by a dispatcher.
        Sending = "sending",
        /// Delivered.
        Delivered = "delivered",
        /// Given up; can be retried.
        Dead = "dead",
        /// Recorded but intentionally not sent.
        Suppressed = "suppressed",
    }
}

mirror_enum! {
    /// Where an RBL catalog entry came from.
    RblSource mirrors DomainRblSource {
        /// The built-in catalog.
        Builtin = "builtin",
        /// Created through the API.
        Custom = "custom",
    }
}

mirror_enum! {
    /// Sort order of `GET /listings`.
    ListingSort mirrors DomainListingSort {
        /// By address, then RBL.
        Ip = "ip",
        /// Most recently changed first.
        Recent = "recent",
    }
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::*;

    /// The mirror serializes exactly like the domain value it converts to.
    fn assert_same_wire<M, D>(all: &[M])
    where
        M: Copy + Serialize + Into<D> + From<D> + PartialEq + std::fmt::Debug,
        D: Serialize,
    {
        for &mirror in all {
            let domain: D = mirror.into();
            assert_eq!(
                serde_json::to_value(mirror).unwrap(),
                serde_json::to_value(&domain).unwrap(),
                "{mirror:?}"
            );
            assert_eq!(M::from(domain), mirror);
        }
    }

    #[test]
    fn mirrors_match_the_domain_wire_format() {
        assert_same_wire::<Severity, DomainSeverity>(Severity::ALL);
        assert_same_wire::<ListingStatus, DomainListingStatus>(ListingStatus::ALL);
        assert_same_wire::<RblHealth, DomainRblHealthStatus>(RblHealth::ALL);
        assert_same_wire::<ScanStatus, DomainScanStatus>(ScanStatus::ALL);
        assert_same_wire::<ScanTrigger, DomainScanTrigger>(ScanTrigger::ALL);
        assert_same_wire::<EventType, DomainEventType>(EventType::ALL);
        assert_same_wire::<EventSource, DomainEventSource>(EventSource::ALL);
        assert_same_wire::<IpFamily, DomainIpFamily>(IpFamily::ALL);
        assert_same_wire::<Scope, DomainScope>(Scope::ALL);
        assert_same_wire::<ChannelKind, DomainChannelKind>(ChannelKind::ALL);
        assert_same_wire::<NotificationStatus, DomainNotificationStatus>(NotificationStatus::ALL);
        assert_same_wire::<RblSource, DomainRblSource>(RblSource::ALL);
        assert_same_wire::<ListingSort, DomainListingSort>(ListingSort::ALL);
    }
}
