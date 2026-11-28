//! When a scheduled scan runs: every N hours, daily or weekly at a local
//! time. Daylight-saving changes are handled: a time that does not exist
//! (clocks jump forward) moves to the first valid minute after the gap, a
//! time that exists twice (clocks go back) runs once, at the first one.

use chrono::{
    DateTime, Datelike, Days, MappedLocalTime, NaiveDateTime, NaiveTime, TimeDelta, TimeZone,
};
use serde::{Deserialize, Serialize};
use specta::Type;

use super::SchedulerError;

/// Shortest and longest interval of an interval schedule.
pub const MIN_INTERVAL_HOURS: u32 = 1;
pub const MAX_INTERVAL_HOURS: u32 = 24 * 7;

/// How often a schedule runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ScheduleRule {
    /// Every `hours` hours, counted from the previous run.
    Interval { hours: u32 },
    /// Every day at `hour:minute` local time.
    Daily { hour: u8, minute: u8 },
    /// Every week on `weekday` (0 = Monday … 6 = Sunday) at `hour:minute`.
    Weekly { weekday: u8, hour: u8, minute: u8 },
}

impl ScheduleRule {
    pub fn validate(&self) -> Result<(), SchedulerError> {
        let ok = match *self {
            ScheduleRule::Interval { hours } => {
                (MIN_INTERVAL_HOURS..=MAX_INTERVAL_HOURS).contains(&hours)
            }
            ScheduleRule::Daily { hour, minute } => hour < 24 && minute < 60,
            ScheduleRule::Weekly {
                weekday,
                hour,
                minute,
            } => weekday < 7 && hour < 24 && minute < 60,
        };
        if ok {
            Ok(())
        } else {
            Err(SchedulerError::InvalidRule)
        }
    }

    /// The first run strictly after `after`, in time zone `tz`. `None` only
    /// for an invalid rule.
    pub fn next_after<Tz: TimeZone>(&self, tz: &Tz, after: &DateTime<Tz>) -> Option<DateTime<Tz>> {
        let (weekday, hour, minute) = match *self {
            ScheduleRule::Interval { hours } => {
                return after
                    .clone()
                    .checked_add_signed(TimeDelta::hours(i64::from(hours)));
            }
            ScheduleRule::Daily { hour, minute } => (None, hour, minute),
            ScheduleRule::Weekly {
                weekday,
                hour,
                minute,
            } => (Some(weekday), hour, minute),
        };
        let time = NaiveTime::from_hms_opt(u32::from(hour), u32::from(minute), 0)?;
        let today = after.naive_local().date();
        // Today plus a full week covers every weekly slot.
        for offset in 0..=8 {
            let date = today.checked_add_days(Days::new(offset))?;
            if weekday.is_some_and(|w| date.weekday().num_days_from_monday() != u32::from(w)) {
                continue;
            }
            if let Some(run) = resolve(date.and_time(time), |n| tz.from_local_datetime(n))
                && run > *after
            {
                return Some(run);
            }
        }
        None
    }
}

/// Map a local wall-clock time to an instant, stepping over a DST gap.
fn resolve<T>(
    naive: NaiveDateTime,
    lookup: impl Fn(&NaiveDateTime) -> MappedLocalTime<T>,
) -> Option<T> {
    // Gaps are at most a few hours (usually one); step in 15 minutes.
    for step in 0..=16 {
        let candidate = naive.checked_add_signed(TimeDelta::minutes(15 * step))?;
        match lookup(&candidate) {
            MappedLocalTime::Single(t) => return Some(t),
            MappedLocalTime::Ambiguous(first, _) => return Some(first),
            MappedLocalTime::None => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use chrono::{FixedOffset, NaiveDate, Timelike, Weekday};

    use super::*;

    fn tz() -> FixedOffset {
        FixedOffset::east_opt(3600).unwrap()
    }

    fn at(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime<FixedOffset> {
        tz().with_ymd_and_hms(y, m, d, h, min, 0).unwrap()
    }

    #[test]
    fn interval_counts_from_the_previous_run() {
        let rule = ScheduleRule::Interval { hours: 6 };
        assert_eq!(
            rule.next_after(&tz(), &at(2026, 11, 28, 22, 30)),
            Some(at(2026, 11, 29, 4, 30))
        );
    }

    #[test]
    fn daily_runs_today_if_the_time_is_still_ahead() {
        let rule = ScheduleRule::Daily { hour: 2, minute: 0 };
        assert_eq!(
            rule.next_after(&tz(), &at(2026, 11, 28, 1, 59)),
            Some(at(2026, 11, 28, 2, 0))
        );
        // Exactly at the run time → the next day (strictly after).
        assert_eq!(
            rule.next_after(&tz(), &at(2026, 11, 28, 2, 0)),
            Some(at(2026, 11, 29, 2, 0))
        );
    }

    #[test]
    fn weekly_finds_the_next_matching_weekday() {
        // 2026-11-28 is a Saturday.
        assert_eq!(
            NaiveDate::from_ymd_opt(2026, 11, 28).unwrap().weekday(),
            Weekday::Sat
        );
        let monday = ScheduleRule::Weekly {
            weekday: 0,
            hour: 7,
            minute: 30,
        };
        assert_eq!(
            monday.next_after(&tz(), &at(2026, 11, 28, 12, 0)),
            Some(at(2026, 11, 30, 7, 30))
        );
        // Same weekday, time already passed → a week later.
        let saturday = ScheduleRule::Weekly {
            weekday: 5,
            hour: 8,
            minute: 0,
        };
        assert_eq!(
            saturday.next_after(&tz(), &at(2026, 11, 28, 9, 0)),
            Some(at(2026, 12, 5, 8, 0))
        );
    }

    #[test]
    fn dst_gap_moves_to_the_first_valid_time() {
        // Fake zone where 02:00–02:59 does not exist (spring forward).
        let lookup = |n: &NaiveDateTime| {
            if n.hour() == 2 {
                MappedLocalTime::None
            } else {
                MappedLocalTime::Single(*n)
            }
        };
        let naive = NaiveDate::from_ymd_opt(2027, 3, 28)
            .unwrap()
            .and_hms_opt(2, 30, 0)
            .unwrap();
        let resolved = resolve(naive, lookup).unwrap();
        assert_eq!((resolved.hour(), resolved.minute()), (3, 0));
    }

    #[test]
    fn dst_overlap_runs_once_at_the_first_occurrence() {
        let naive = NaiveDate::from_ymd_opt(2026, 10, 25)
            .unwrap()
            .and_hms_opt(2, 30, 0)
            .unwrap();
        let resolved = resolve(naive, |_| MappedLocalTime::Ambiguous("first", "second"));
        assert_eq!(resolved, Some("first"));
    }

    #[test]
    fn validation_rejects_out_of_range_values() {
        assert!(ScheduleRule::Interval { hours: 0 }.validate().is_err());
        assert!(ScheduleRule::Interval { hours: 169 }.validate().is_err());
        assert!(ScheduleRule::Interval { hours: 24 }.validate().is_ok());
        assert!(
            ScheduleRule::Daily {
                hour: 24,
                minute: 0
            }
            .validate()
            .is_err()
        );
        assert!(
            ScheduleRule::Weekly {
                weekday: 7,
                hour: 1,
                minute: 0
            }
            .validate()
            .is_err()
        );
        assert!(
            ScheduleRule::Daily {
                hour: 23,
                minute: 59
            }
            .validate()
            .is_ok()
        );
    }
}
