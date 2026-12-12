//! The scan schedule: a cron expression evaluated in a time zone.

use std::{fmt, str::FromStr, time::Duration};

use croner::Cron;
use jiff::{Timestamp, tz::TimeZone};

/// Reasons a schedule is rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScheduleError {
    /// The cron expression does not parse.
    #[error("invalid cron expression `{expression}`: {reason}")]
    InvalidExpression {
        /// The rejected expression.
        expression: String,
        /// Parser message.
        reason: String,
    },
    /// The time zone is not an IANA time zone name.
    #[error("unknown time zone `{0}`")]
    UnknownTimeZone(String),
    /// The expression parses but never fires.
    #[error("cron expression `{0}` never fires")]
    NeverFires(String),
}

/// When scheduled scans run.
///
/// Parsed once at configuration time, so an invalid pattern is a startup error instead of a
/// crash loop (plan section 1, "broken scheduling").
///
/// ```
/// use blacklister_core::engine::ScanSchedule;
///
/// let schedule = ScanSchedule::parse("0 */6 * * *", "Europe/Budapest").unwrap();
/// let now = "2026-12-12T10:15:00Z".parse().unwrap();
/// // 12:00 local time is 11:00 UTC in winter.
/// assert_eq!(schedule.next_after(now).unwrap().to_string(), "2026-12-12T11:00:00Z");
/// assert_eq!(schedule.last_at_or_before(now).unwrap().to_string(), "2026-12-12T05:00:00Z");
/// assert!(ScanSchedule::parse("every day", "UTC").is_err());
/// ```
#[derive(Debug, Clone)]
pub struct ScanSchedule {
    cron: Cron,
    time_zone: TimeZone,
    expression: String,
}

impl ScanSchedule {
    /// Parses a five-field cron expression (an optional seconds field is accepted) and an
    /// IANA time zone name.
    pub fn parse(expression: &str, time_zone: &str) -> Result<Self, ScheduleError> {
        let cron =
            Cron::from_str(expression).map_err(|error| ScheduleError::InvalidExpression {
                expression: expression.to_owned(),
                reason: error.to_string(),
            })?;
        let time_zone = TimeZone::get(time_zone)
            .map_err(|_| ScheduleError::UnknownTimeZone(time_zone.to_owned()))?;
        let schedule = Self {
            cron,
            time_zone,
            expression: expression.to_owned(),
        };
        if schedule.next_after(Timestamp::now()).is_none() {
            return Err(ScheduleError::NeverFires(expression.to_owned()));
        }
        Ok(schedule)
    }

    /// The cron expression as configured.
    pub fn expression(&self) -> &str {
        &self.expression
    }

    /// The time zone the expression is evaluated in.
    pub const fn time_zone(&self) -> &TimeZone {
        &self.time_zone
    }

    /// The first scheduled time strictly after `after`.
    pub fn next_after(&self, after: Timestamp) -> Option<Timestamp> {
        let zoned = after.to_zoned_datetime(self.time_zone.clone());
        self.cron
            .find_next_occurrence(&zoned, false)
            .ok()
            .map(|next| next.timestamp())
    }

    /// The last scheduled time at or before `at`. A scheduled time later than the last
    /// completed scan means a scan was missed and a catch-up scan is due.
    pub fn last_at_or_before(&self, at: Timestamp) -> Option<Timestamp> {
        let zoned = at.to_zoned_datetime(self.time_zone.clone());
        self.cron
            .find_previous_occurrence(&zoned, true)
            .ok()
            .map(|previous| previous.timestamp())
    }

    /// The gap between the next two scheduled times after `after`: the scan interval used to
    /// derive the pending-change expiry (twice the interval).
    pub fn interval_after(&self, after: Timestamp) -> Option<Duration> {
        let first = self.next_after(after)?;
        let second = self.next_after(first)?;
        Duration::try_from(second.duration_since(first)).ok()
    }
}

impl fmt::Display for ScanSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({})",
            self.expression,
            self.time_zone.iana_name().unwrap_or("fixed offset")
        )
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    #[test]
    fn hourly_schedule_in_utc() {
        let schedule = ScanSchedule::parse("0 * * * *", "UTC").unwrap();
        assert_eq!(
            schedule.next_after(ts("2026-12-12T10:15:00Z")),
            Some(ts("2026-12-12T11:00:00Z"))
        );
        // Strictly after: a scan at 11:00 schedules 12:00 next.
        assert_eq!(
            schedule.next_after(ts("2026-12-12T11:00:00Z")),
            Some(ts("2026-12-12T12:00:00Z"))
        );
        assert_eq!(
            schedule.last_at_or_before(ts("2026-12-12T11:00:00Z")),
            Some(ts("2026-12-12T11:00:00Z"))
        );
        assert_eq!(
            schedule.last_at_or_before(ts("2026-12-12T10:59:59Z")),
            Some(ts("2026-12-12T10:00:00Z"))
        );
        assert_eq!(
            schedule.interval_after(ts("2026-12-12T10:15:00Z")),
            Some(Duration::from_hours(1))
        );
        assert_eq!(schedule.expression(), "0 * * * *");
        assert_eq!(schedule.to_string(), "0 * * * * (UTC)");
    }

    #[test]
    fn time_zone_and_dst_are_respected() {
        let schedule = ScanSchedule::parse("30 2 * * *", "Europe/Budapest").unwrap();
        // Winter: 02:30 CET = 01:30 UTC. Summer: 02:30 CEST = 00:30 UTC.
        assert_eq!(
            schedule.next_after(ts("2026-12-12T00:00:00Z")),
            Some(ts("2026-12-12T01:30:00Z"))
        );
        assert_eq!(
            schedule.next_after(ts("2026-07-01T00:00:00Z")),
            Some(ts("2026-07-01T00:30:00Z"))
        );
        assert_eq!(schedule.time_zone().iana_name(), Some("Europe/Budapest"));
    }

    #[test]
    fn invalid_input_is_rejected() {
        assert_matches!(
            ScanSchedule::parse("not cron", "UTC"),
            Err(ScheduleError::InvalidExpression { .. })
        );
        assert_matches!(
            ScanSchedule::parse("* * * *", "UTC"),
            Err(ScheduleError::InvalidExpression { .. })
        );
        assert_matches!(
            ScanSchedule::parse("0 * * * *", "Mars/Olympus"),
            Err(ScheduleError::UnknownTimeZone(_))
        );
    }
}
