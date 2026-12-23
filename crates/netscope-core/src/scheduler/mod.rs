//! Scheduled scans (M5): device discovery, optionally followed by a port
//! scan, repeated by a [`ScheduleRule`]. Runs in the background while the
//! app (or its tray icon) is running.
//!
//! Scheduled scans are limited to local (private) ranges: scanning public
//! addresses needs the user's confirmation at the moment of the scan, which
//! an unattended run cannot give. The scope guard is checked when a
//! schedule is saved **and** again before every run.

pub mod alerts;
pub mod rule;
pub mod runner;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use specta::Type;
use thiserror::Error;

pub use rule::ScheduleRule;
pub use runner::{ScheduleRun, ScheduleSink, Scheduler, SchedulerContext};

use crate::portscan::PortProfile;
use crate::scope::{ScanTarget, ScopeError, ScopeGuard};
use crate::store::Store;
use crate::{CoreError, ErrorPayload};

/// Most schedules a user can have.
pub const MAX_SCHEDULES: usize = 20;
/// Longest schedule name (characters).
pub const MAX_NAME_CHARS: usize = 80;

#[derive(Debug, Error)]
pub enum SchedulerError {
    #[error("the schedule needs a name of at most {MAX_NAME_CHARS} characters")]
    InvalidName,
    #[error("invalid repetition")]
    InvalidRule,
    #[error("scheduled scans are limited to local networks")]
    PublicTarget,
    #[error("schedule {0} does not exist")]
    NotFound(u32),
    #[error("at most {MAX_SCHEDULES} schedules are allowed")]
    TooMany,
}

impl SchedulerError {
    pub fn code(&self) -> &'static str {
        match self {
            SchedulerError::InvalidName => "scheduler.invalid_name",
            SchedulerError::InvalidRule => "scheduler.invalid_rule",
            SchedulerError::PublicTarget => "scheduler.public_target",
            SchedulerError::NotFound(_) => "scheduler.not_found",
            SchedulerError::TooMany => "scheduler.too_many",
        }
    }
}

/// What a schedule scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ScheduleKind {
    /// Device discovery only.
    Discovery,
    /// Device discovery, then a port scan of the devices found.
    DiscoveryAndPorts,
}

impl ScheduleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ScheduleKind::Discovery => "discovery",
            ScheduleKind::DiscoveryAndPorts => "discoveryAndPorts",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "discoveryAndPorts" => ScheduleKind::DiscoveryAndPorts,
            _ => ScheduleKind::Discovery,
        }
    }
}

/// The user-editable part of a schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleSettings {
    pub name: String,
    /// Range like `192.168.1.0/24` (local networks only).
    pub target: String,
    pub kind: ScheduleKind,
    /// Ports for [`ScheduleKind::DiscoveryAndPorts`].
    pub port_profile: PortProfile,
    /// Port scans also ask the known UDP services.
    #[serde(default)]
    pub udp: bool,
    pub rule: ScheduleRule,
    pub enabled: bool,
}

/// Outcome of the last run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ScheduleRunStatus {
    Running,
    Completed,
    Cancelled,
    Failed,
}

impl ScheduleRunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ScheduleRunStatus::Running => "running",
            ScheduleRunStatus::Completed => "completed",
            ScheduleRunStatus::Cancelled => "cancelled",
            ScheduleRunStatus::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "running" => Some(ScheduleRunStatus::Running),
            "completed" => Some(ScheduleRunStatus::Completed),
            "cancelled" => Some(ScheduleRunStatus::Cancelled),
            "failed" => Some(ScheduleRunStatus::Failed),
            _ => None,
        }
    }
}

/// A stored schedule with its run state.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Schedule {
    pub id: u32,
    pub settings: ScheduleSettings,
    /// Unix ms of the next run; `None` when disabled.
    pub next_run_ms: Option<f64>,
    pub last_run_ms: Option<f64>,
    pub last_status: Option<ScheduleRunStatus>,
    /// Newest scan created by the last run.
    pub last_scan_id: Option<u32>,
    pub last_error: Option<ErrorPayload>,
}

/// Reject public (or otherwise out-of-scope) targets for unattended scans.
pub fn check_target(target: &str) -> Result<ScanTarget, CoreError> {
    let parsed = ScanTarget::parse(target)?;
    match ScopeGuard::new().check_scan(&parsed, false) {
        Ok(_) => Ok(parsed),
        Err(ScopeError::RequiresConfirmation(_)) => Err(SchedulerError::PublicTarget.into()),
        Err(err) => Err(err.into()),
    }
}

impl ScheduleSettings {
    /// Normalize (trim) and validate; scope guard included.
    pub fn validated(mut self) -> Result<Self, CoreError> {
        self.name = self.name.trim().to_owned();
        self.target = self.target.trim().to_owned();
        if self.name.is_empty() || self.name.chars().count() > MAX_NAME_CHARS {
            return Err(SchedulerError::InvalidName.into());
        }
        self.rule.validate()?;
        check_target(&self.target)?;
        if self.kind == ScheduleKind::DiscoveryAndPorts {
            self.port_profile.ports()?;
        }
        Ok(self)
    }
}

/// Unix ms of the first run of `rule` after now, in this computer's time
/// zone.
pub fn next_run_ms(rule: &ScheduleRule) -> Option<i64> {
    rule.next_after(&TimeZone::system(), Timestamp::now())
        .map(Timestamp::as_millisecond)
}

/// Unix ms of the first run after now (local time), if enabled.
pub fn next_run_from_now(settings: &ScheduleSettings) -> Option<i64> {
    if !settings.enabled {
        return None;
    }
    next_run_ms(&settings.rule)
}

/// Unix ms as local wall-clock time, formatted with a `strftime` pattern
/// (e.g. `%Y-%m-%d %H:%M`). For the tray and the CLI.
pub fn format_local_ms(ms: f64, pattern: &str) -> Option<String> {
    let timestamp = Timestamp::from_millisecond(ms as i64).ok()?;
    let local = timestamp.to_zoned_datetime(TimeZone::system());
    Some(local.strftime(pattern).to_string())
}

/// Create (`id = None`) or update a schedule. The next run is computed from
/// now, so an edited schedule never runs immediately by surprise.
pub async fn save_schedule(
    store: &Store,
    id: Option<u32>,
    settings: ScheduleSettings,
) -> Result<Schedule, CoreError> {
    let settings = settings.validated()?;
    let next = next_run_from_now(&settings);
    let id = match id {
        Some(id) => {
            if !store.update_schedule(id, &settings, next).await? {
                return Err(SchedulerError::NotFound(id).into());
            }
            id
        }
        None => {
            if store.list_schedules().await?.len() >= MAX_SCHEDULES {
                return Err(SchedulerError::TooMany.into());
            }
            store.insert_schedule(&settings, next).await?
        }
    };
    store
        .schedule(id)
        .await?
        .ok_or_else(|| SchedulerError::NotFound(id).into())
}

/// Turn a schedule on or off (recomputes the next run).
pub async fn set_schedule_enabled(
    store: &Store,
    id: u32,
    enabled: bool,
) -> Result<Schedule, CoreError> {
    let mut schedule = store
        .schedule(id)
        .await?
        .ok_or(SchedulerError::NotFound(id))?;
    schedule.settings.enabled = enabled;
    save_schedule(store, Some(id), schedule.settings).await
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn settings(target: &str) -> ScheduleSettings {
        ScheduleSettings {
            name: "  Home network ".into(),
            target: target.into(),
            kind: ScheduleKind::DiscoveryAndPorts,
            port_profile: PortProfile::Common,
            udp: false,
            rule: ScheduleRule::Daily { hour: 2, minute: 0 },
            enabled: true,
        }
    }

    #[test]
    fn public_targets_are_rejected() {
        let err = settings("8.8.8.0/24").validated().unwrap_err();
        assert_eq!(err.code(), "scheduler.public_target");
        let err = settings("not a range").validated().unwrap_err();
        assert_eq!(err.code(), "scope.invalid_range");
        let err = settings("10.0.0.0/8").validated().unwrap_err();
        assert!(err.code().starts_with("scope."), "{}", err.code());
    }

    #[test]
    fn names_and_ports_are_validated() {
        let ok = settings("192.168.1.0/24").validated().unwrap();
        assert_eq!(ok.name, "Home network");

        let mut empty = settings("192.168.1.0/24");
        empty.name = "   ".into();
        assert_eq!(
            empty.validated().unwrap_err().code(),
            "scheduler.invalid_name"
        );

        let mut ports = settings("192.168.1.0/24");
        ports.port_profile = PortProfile::Custom {
            ports: "abc".into(),
        };
        assert!(ports.validated().is_err());
        // Ports do not matter for discovery-only schedules.
        let mut discovery = settings("192.168.1.0/24");
        discovery.kind = ScheduleKind::Discovery;
        discovery.port_profile = PortProfile::Custom {
            ports: "abc".into(),
        };
        assert!(discovery.validated().is_ok());
    }

    #[test]
    fn formats_local_time_without_zero_padding() {
        // 2026-01-05 12:00 UTC is 5 January in every time zone.
        let text = format_local_ms(1_767_614_400_000.0, "%-d. %-m. %H:%M").unwrap();
        assert!(text.starts_with("5. 1. "), "{text}");
        assert_eq!(text.len(), "5. 1. 12:00".len());
    }

    #[test]
    fn disabled_schedules_have_no_next_run() {
        let mut s = settings("192.168.1.0/24");
        assert!(next_run_from_now(&s).is_some());
        s.enabled = false;
        assert!(next_run_from_now(&s).is_none());
    }

    #[tokio::test]
    async fn saves_updates_and_toggles_schedules() {
        let store = Store::in_memory().await.unwrap();
        let created = save_schedule(&store, None, settings("192.168.1.0/24"))
            .await
            .unwrap();
        assert_eq!(created.settings.name, "Home network");
        assert!(created.next_run_ms.is_some());
        assert!(created.last_status.is_none());

        let mut changed = created.settings.clone();
        changed.rule = ScheduleRule::Interval { hours: 6 };
        let updated = save_schedule(&store, Some(created.id), changed)
            .await
            .unwrap();
        assert_eq!(updated.settings.rule, ScheduleRule::Interval { hours: 6 });

        let off = set_schedule_enabled(&store, created.id, false)
            .await
            .unwrap();
        assert!(!off.settings.enabled);
        assert!(off.next_run_ms.is_none());

        let err = save_schedule(&store, Some(999), settings("192.168.1.0/24"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "scheduler.not_found");
    }
}
