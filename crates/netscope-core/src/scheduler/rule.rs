//! When a scheduled scan runs: every N hours, daily or weekly at a local
//! time. Daylight-saving changes are handled the RFC 5545 way: a time that
//! does not exist (clocks jump forward) moves forward by the length of the
//! gap, a time that exists twice (clocks go back) runs once, at the first
//! occurrence.

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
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

    /// The first run strictly after `after`, with wall-clock times in time
    /// zone `tz`. `None` only for an invalid rule.
    pub fn next_after(&self, tz: &TimeZone, after: Timestamp) -> Option<Timestamp> {
        let (weekday, hour, minute) = match *self {
            ScheduleRule::Interval { hours } => {
                return after
                    .checked_add(SignedDuration::from_hours(i64::from(hours)))
                    .ok();
            }
            ScheduleRule::Daily { hour, minute } => (None, hour, minute),
            ScheduleRule::Weekly {
                weekday,
                hour,
                minute,
            } => (Some(weekday), hour, minute),
        };
        let hour = i8::try_from(hour).ok()?;
        let minute = i8::try_from(minute).ok()?;
        let mut date: Date = after.to_zoned_datetime(tz.clone()).date();
        // Today plus a full week covers every weekly slot.
        for _ in 0..=8 {
            let matches = weekday.is_none_or(|w| {
                i8::try_from(w).is_ok_and(|w| date.weekday().to_monday_zero_offset() == w)
            });
            if matches
                && let Ok(run) = tz.to_zoned_datetime(date.at(hour, minute, 0, 0))
                && run.timestamp() > after
            {
                return Some(run.timestamp());
            }
            date = date.tomorrow().ok()?;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;

    use super::*;

    /// Central European Time with its real DST rule (last Sunday of March
    /// 02:00 → 03:00, last Sunday of October 03:00 → 02:00), independent
    /// of the time zone database on the test machine.
    fn prague() -> TimeZone {
        TimeZone::posix("CET-1CEST,M3.5.0,M10.5.0/3").unwrap()
    }

    fn at(y: i16, m: i8, d: i8, h: i8, min: i8) -> Timestamp {
        prague()
            .to_zoned_datetime(date(y, m, d).at(h, min, 0, 0))
            .unwrap()
            .timestamp()
    }

    fn next(rule: ScheduleRule, after: Timestamp) -> Option<Timestamp> {
        rule.next_after(&prague(), after)
    }

    #[test]
    fn interval_counts_from_the_previous_run() {
        let rule = ScheduleRule::Interval { hours: 6 };
        assert_eq!(
            next(rule, at(2026, 11, 28, 22, 30)),
            Some(at(2026, 11, 29, 4, 30))
        );
    }

    #[test]
    fn daily_runs_today_if_the_time_is_still_ahead() {
        let rule = ScheduleRule::Daily { hour: 2, minute: 0 };
        assert_eq!(
            next(rule, at(2026, 11, 28, 1, 59)),
            Some(at(2026, 11, 28, 2, 0))
        );
        // Exactly at the run time → the next day (strictly after).
        assert_eq!(
            next(rule, at(2026, 11, 28, 2, 0)),
            Some(at(2026, 11, 29, 2, 0))
        );
    }

    #[test]
    fn weekly_finds_the_next_matching_weekday() {
        // 2026-11-28 is a Saturday.
        assert_eq!(date(2026, 11, 28).weekday().to_monday_zero_offset(), 5);
        let monday = ScheduleRule::Weekly {
            weekday: 0,
            hour: 7,
            minute: 30,
        };
        assert_eq!(
            next(monday, at(2026, 11, 28, 12, 0)),
            Some(at(2026, 11, 30, 7, 30))
        );
        // Same weekday, time already passed → a week later.
        let saturday = ScheduleRule::Weekly {
            weekday: 5,
            hour: 8,
            minute: 0,
        };
        assert_eq!(
            next(saturday, at(2026, 11, 28, 9, 0)),
            Some(at(2026, 12, 5, 8, 0))
        );
    }

    #[test]
    fn dst_gap_moves_forward_by_the_gap() {
        // 2027-03-28: 02:00–02:59 does not exist in Prague.
        let rule = ScheduleRule::Daily {
            hour: 2,
            minute: 30,
        };
        let run = next(rule, at(2027, 3, 27, 12, 0)).unwrap();
        let local = run.to_zoned_datetime(prague());
        assert_eq!((local.hour(), local.minute()), (3, 30));
        assert_eq!(local.date(), date(2027, 3, 28));
        // The day after, the normal time again.
        let after = next(rule, run).unwrap().to_zoned_datetime(prague());
        assert_eq!((after.hour(), after.minute()), (2, 30));
    }

    #[test]
    fn dst_overlap_runs_once_at_the_first_occurrence() {
        // 2026-10-25: 02:00–02:59 happens twice in Prague.
        let rule = ScheduleRule::Daily {
            hour: 2,
            minute: 30,
        };
        let first = next(rule, at(2026, 10, 24, 12, 0)).unwrap();
        // The first 02:30 is still summer time (UTC+2) → 00:30 UTC.
        assert_eq!(first.to_string(), "2026-10-25T00:30:00Z");
        // The repeated 02:30 an hour later does not run again.
        let second = next(rule, first).unwrap();
        assert_eq!(
            second.to_zoned_datetime(prague()).date(),
            date(2026, 10, 26)
        );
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
