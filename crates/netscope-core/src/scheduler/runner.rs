//! Background loop that runs due schedules, one at a time.

use std::sync::Arc;
use std::time::Duration;

use chrono::Local;
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;

use super::{Schedule, ScheduleKind, ScheduleRunStatus, SchedulerError, check_target};
use crate::discovery::{self, DiscoveryContext, DiscoveryOptions};
use crate::history::{self, ScanDiff};
use crate::ops::OperationRegistry;
use crate::platform::{IcmpProber, NeighborTable};
use crate::portscan::{PortScanOptions, scan_ports};
use crate::security::cve::CveConfig;
use crate::store::{Store, now_ms};
use crate::{CoreError, ErrorPayload};

/// How often the loop checks for due schedules without being woken.
pub const TICK: Duration = Duration::from_secs(30);

/// Everything a scheduled run needs from the outside world.
#[derive(Clone)]
pub struct SchedulerContext {
    pub store: Store,
    pub prober: Arc<dyn IcmpProber>,
    pub neighbors: Arc<dyn NeighborTable>,
    /// Shared with interactive operations: bounds what runs at once and
    /// lets the UI cancel a scheduled run.
    pub ops: Arc<OperationRegistry>,
    /// CVE settings, read at run time (they may change while the app runs).
    /// `None` = no vulnerability lookup.
    pub cve: Arc<dyn Fn() -> Option<CveConfig> + Send + Sync>,
}

/// Result of one run, handed to the [`ScheduleSink`].
#[derive(Debug, Clone)]
pub struct ScheduleRun {
    /// The schedule after the run (next run, last status updated).
    pub schedule: Schedule,
    pub status: ScheduleRunStatus,
    pub discovery_scan_id: Option<u32>,
    pub port_scan_id: Option<u32>,
    /// Changes against the previous scan of the same target.
    pub discovery_diff: Option<ScanDiff>,
    pub port_diff: Option<ScanDiff>,
    pub error: Option<ErrorPayload>,
}

/// Receives run notifications (UI refresh, OS notifications). Implemented
/// by the desktop shell; the engine does not know about Tauri.
pub trait ScheduleSink: Send + Sync {
    fn run_started(&self, schedule: &Schedule);
    fn run_finished(&self, run: &ScheduleRun);
}

pub struct Scheduler {
    ctx: SchedulerContext,
    sink: Arc<dyn ScheduleSink>,
    wake: Notify,
    shutdown: CancellationToken,
    /// Held while a scheduled scan runs: never two at once.
    running: Mutex<()>,
}

/// What one run produced (before it is recorded).
#[derive(Default)]
struct Outcome {
    discovery_scan_id: Option<u32>,
    port_scan_id: Option<u32>,
    discovery_diff: Option<ScanDiff>,
    port_diff: Option<ScanDiff>,
    cancelled: bool,
}

impl Scheduler {
    pub fn new(ctx: SchedulerContext, sink: Arc<dyn ScheduleSink>) -> Arc<Self> {
        Arc::new(Self {
            ctx,
            sink,
            wake: Notify::new(),
            shutdown: CancellationToken::new(),
            running: Mutex::new(()),
        })
    }

    /// Re-check due schedules now (after a schedule was saved).
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Stop the loop (a running scan is cancelled).
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// The loop: run due schedules, then sleep until the next tick, a wake
    /// or shutdown. Returns after [`Scheduler::shutdown`].
    pub async fn run(self: Arc<Self>) {
        loop {
            self.run_due().await;
            tokio::select! {
                () = self.shutdown.cancelled() => break,
                () = tokio::time::sleep(TICK) => {}
                () = self.wake.notified() => {}
            }
        }
    }

    /// Run every schedule that is due now; returns how many ran.
    pub async fn run_due(&self) -> usize {
        let due = match self.ctx.store.due_schedules(now_ms()).await {
            Ok(due) => due,
            Err(err) => {
                tracing::warn!("loading due schedules failed: {err}");
                return 0;
            }
        };
        let mut ran = 0;
        for schedule in due {
            if self.shutdown.is_cancelled() {
                break;
            }
            match self.run_schedule(schedule.id, false).await {
                Ok(Some(_)) => ran += 1,
                Ok(None) => {}
                Err(err) => tracing::warn!("scheduled run {} failed: {err}", schedule.id),
            }
        }
        ran
    }

    /// Run schedule `id`. With `force` it runs even if not due or disabled
    /// ("Run now"); otherwise it is skipped unless still due. `Ok(None)` =
    /// skipped (not due, or too many operations running – retried later).
    pub async fn run_schedule(
        &self,
        id: u32,
        force: bool,
    ) -> Result<Option<ScheduleRun>, CoreError> {
        let _guard = self.running.lock().await;
        let store = &self.ctx.store;
        // Re-read under the lock: another run may have just handled it.
        let schedule = store
            .schedule(id)
            .await?
            .ok_or(SchedulerError::NotFound(id))?;
        let due =
            schedule.settings.enabled && schedule.next_run_ms.is_some_and(|t| t <= now_ms() as f64);
        if !force && !due {
            return Ok(None);
        }
        let Ok(op) = self.ctx.ops.start() else {
            return Ok(None);
        };

        store.mark_schedule_running(id).await?;
        self.sink.run_started(&schedule);

        // A shutdown cancels the running scan too.
        let token = op.token().clone();
        let shutdown = self.shutdown.clone();
        let stop_on_shutdown = {
            let token = token.clone();
            tokio::spawn(async move {
                shutdown.cancelled().await;
                token.cancel();
            })
        };
        let mut outcome = Outcome::default();
        let result = execute(&self.ctx, &schedule, &token, &mut outcome).await;
        stop_on_shutdown.abort();
        drop(op);

        let (status, error) = match result {
            Ok(()) if outcome.cancelled => (ScheduleRunStatus::Cancelled, None),
            Ok(()) => (ScheduleRunStatus::Completed, None),
            Err(err) => (ScheduleRunStatus::Failed, Some(ErrorPayload::from(err))),
        };
        // Count from now, not from the missed slot: a week offline runs once.
        let next = schedule
            .settings
            .rule
            .next_after(&Local, &Local::now())
            .map(|t| t.timestamp_millis());
        let last_scan = outcome.port_scan_id.or(outcome.discovery_scan_id);
        store
            .record_schedule_run(id, status, last_scan, error.as_ref(), next)
            .await?;
        let schedule = store.schedule(id).await?.unwrap_or(schedule);

        let run = ScheduleRun {
            schedule,
            status,
            discovery_scan_id: outcome.discovery_scan_id,
            port_scan_id: outcome.port_scan_id,
            discovery_diff: outcome.discovery_diff,
            port_diff: outcome.port_diff,
            error,
        };
        self.sink.run_finished(&run);
        Ok(Some(run))
    }
}

/// Discovery, then (optionally) a port scan of the devices found. Scans
/// are recorded in `outcome` as they finish, so a later error still
/// reports the earlier ones.
async fn execute(
    ctx: &SchedulerContext,
    schedule: &Schedule,
    cancel: &CancellationToken,
    outcome: &mut Outcome,
) -> Result<(), CoreError> {
    let settings = &schedule.settings;
    // Scope may have been tampered with in the database: check again.
    let target = check_target(&settings.target)?;

    let dctx = DiscoveryContext::for_target(
        ctx.prober.clone(),
        ctx.neighbors.clone(),
        ctx.store.clone(),
        &target,
    )
    .await?;
    let found = discovery::discover(
        &settings.target,
        &DiscoveryOptions::default(),
        false,
        &dctx,
        cancel,
        |_| {},
    )
    .await?;
    outcome.discovery_scan_id = Some(found.scan_id);
    outcome.discovery_diff = history::scan_diff(&ctx.store, found.scan_id, None)
        .await
        .ok();
    if found.cancelled {
        outcome.cancelled = true;
        return Ok(());
    }
    // Without devices a "known hosts only" scan would probe the whole range.
    if settings.kind == ScheduleKind::Discovery || found.hosts.is_empty() {
        return Ok(());
    }

    let options = PortScanOptions {
        profile: settings.port_profile.clone(),
        known_hosts_only: true,
        identify: true,
        ..PortScanOptions::default()
    };
    let cve = (ctx.cve)();
    let ports = scan_ports(
        &settings.target,
        &options,
        false,
        &ctx.store,
        cve.as_ref(),
        cancel,
        |_| {},
    )
    .await?;
    outcome.port_scan_id = Some(ports.scan_id);
    outcome.port_diff = history::scan_diff(&ctx.store, ports.scan_id, None)
        .await
        .ok();
    outcome.cancelled = ports.cancelled;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use super::*;
    use crate::platform::{IcmpProber, NeighborTable};
    use crate::portscan::PortProfile;
    use crate::scheduler::{ScheduleRule, ScheduleSettings};

    /// Records what the scheduler reported.
    #[derive(Default)]
    struct RecordingSink {
        started: StdMutex<Vec<u32>>,
        finished: StdMutex<Vec<(u32, ScheduleRunStatus, Option<String>)>>,
    }

    impl ScheduleSink for RecordingSink {
        fn run_started(&self, schedule: &Schedule) {
            self.started.lock().unwrap().push(schedule.id);
        }
        fn run_finished(&self, run: &ScheduleRun) {
            self.finished.lock().unwrap().push((
                run.schedule.id,
                run.status,
                run.error.as_ref().map(|e| e.code.clone()),
            ));
        }
    }

    fn context(store: Store) -> SchedulerContext {
        let prober: Arc<dyn IcmpProber> = crate::platform::default_prober();
        let neighbors: Arc<dyn NeighborTable> = crate::platform::default_neighbor_table();
        SchedulerContext {
            store,
            prober,
            neighbors,
            ops: OperationRegistry::new(),
            cve: Arc::new(|| None),
        }
    }

    fn settings(target: &str) -> ScheduleSettings {
        ScheduleSettings {
            name: "Test".into(),
            target: target.into(),
            kind: ScheduleKind::Discovery,
            port_profile: PortProfile::Common,
            rule: ScheduleRule::Interval { hours: 1 },
            enabled: true,
        }
    }

    #[tokio::test]
    async fn not_due_schedules_are_skipped() {
        let store = Store::in_memory().await.unwrap();
        let sink = Arc::new(RecordingSink::default());
        let scheduler = Scheduler::new(context(store.clone()), sink.clone());
        let id = store
            .insert_schedule(&settings("192.168.1.0/24"), Some(now_ms() + 3_600_000))
            .await
            .unwrap();
        assert_eq!(scheduler.run_due().await, 0);
        assert!(scheduler.run_schedule(id, false).await.unwrap().is_none());
        assert!(sink.started.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_public_target_in_the_database_fails_without_scanning() {
        // Bypasses `save_schedule` validation, like a hand-edited database.
        let store = Store::in_memory().await.unwrap();
        let sink = Arc::new(RecordingSink::default());
        let scheduler = Scheduler::new(context(store.clone()), sink.clone());
        let id = store
            .insert_schedule(&settings("8.8.8.8"), Some(0))
            .await
            .unwrap();

        assert_eq!(scheduler.run_due().await, 1);
        let finished = sink.finished.lock().unwrap().clone();
        assert_eq!(
            finished,
            vec![(
                id,
                ScheduleRunStatus::Failed,
                Some("scheduler.public_target".to_string())
            )]
        );
        let schedule = store.schedule(id).await.unwrap().unwrap();
        assert_eq!(schedule.last_status, Some(ScheduleRunStatus::Failed));
        // The next attempt is planned (an hour from now), not immediately.
        assert!(schedule.next_run_ms.unwrap() > now_ms() as f64 + 3_000_000.0);
        // Nothing was scanned.
        assert!(store.list_scans(None, 10, None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn too_many_operations_postpone_the_run() {
        let store = Store::in_memory().await.unwrap();
        let ctx = context(store.clone());
        let held: Vec<_> = (0..crate::ops::MAX_CONCURRENT_OPERATIONS)
            .map(|_| ctx.ops.start().unwrap())
            .collect();
        let sink = Arc::new(RecordingSink::default());
        let scheduler = Scheduler::new(ctx, sink.clone());
        let id = store
            .insert_schedule(&settings("192.168.1.0/24"), Some(0))
            .await
            .unwrap();
        assert!(scheduler.run_schedule(id, false).await.unwrap().is_none());
        // Still due for the next tick.
        assert_eq!(store.due_schedules(now_ms()).await.unwrap().len(), 1);
        drop(held);
    }

    #[tokio::test]
    async fn shutdown_ends_the_loop() {
        let store = Store::in_memory().await.unwrap();
        let scheduler = Scheduler::new(context(store), Arc::new(RecordingSink::default()));
        let task = tokio::spawn(scheduler.clone().run());
        scheduler.shutdown();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }
}
