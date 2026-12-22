//! TCP connect scan: a normal `connect()` per address:port, the same as a
//! browser would do. No raw sockets, no administrator rights.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use specta::Type;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;

use crate::diag::DiagError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum PortState {
    /// The connection was accepted.
    Open,
    /// The host answered with a reset (nothing listens).
    Closed,
    /// No answer within the timeout, or the network said unreachable.
    Filtered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectOptions {
    pub concurrency: u32,
    pub rate_per_second: u32,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectResult {
    pub addr: SocketAddr,
    pub state: PortState,
    /// Time until the connection was accepted/refused.
    pub rtt: Duration,
}

/// Map a connect error to a port state.
pub fn classify_error(err: &io::Error) -> PortState {
    match err.kind() {
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => PortState::Closed,
        _ => PortState::Filtered,
    }
}

/// One connect attempt. The connection is closed right away.
pub async fn probe(addr: SocketAddr, timeout: Duration) -> ConnectResult {
    let start = Instant::now();
    let state = match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => PortState::Open,
        Ok(Err(err)) => classify_error(&err),
        Err(_) => PortState::Filtered,
    };
    ConnectResult {
        addr,
        state,
        rtt: start.elapsed(),
    }
}

/// Connect to every address with bounded concurrency and a rate limit.
/// `on_result(result, done)` is called for each finished attempt. Returns
/// `true` when cancelled.
pub async fn connect_scan(
    targets: impl IntoIterator<Item = SocketAddr>,
    options: ConnectOptions,
    cancel: &CancellationToken,
    on_result: impl FnMut(ConnectResult, u64),
) -> Result<bool, DiagError> {
    let timeout = options.timeout;
    paced_scan(
        targets,
        options.concurrency,
        options.rate_per_second,
        cancel,
        move |addr| probe(addr, timeout),
        on_result,
    )
    .await
}

/// Run `work` for every target, at most `concurrency` at a time and
/// started no faster than `rate_per_second`. `on_result(result, done)` is
/// called as each one finishes. Returns `true` when cancelled (unfinished
/// work is aborted). Shared by the TCP and UDP scans.
pub(crate) async fn paced_scan<T, R, Fut>(
    targets: impl IntoIterator<Item = T>,
    concurrency: u32,
    rate_per_second: u32,
    cancel: &CancellationToken,
    work: impl Fn(T) -> Fut,
    mut on_result: impl FnMut(R, u64),
) -> Result<bool, DiagError>
where
    R: Send + 'static,
    Fut: Future<Output = R> + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(concurrency.max(1) as usize));
    let period = Duration::from_secs_f64(1.0 / f64::from(rate_per_second.max(1)));
    let mut ticker = interval(period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut tasks: JoinSet<R> = JoinSet::new();
    let mut done: u64 = 0;
    let mut cancelled = false;
    let mut handle = |result: Result<R, tokio::task::JoinError>| {
        if let Ok(result) = result {
            done += 1;
            on_result(result, done);
        }
    };

    for target in targets {
        while let Some(result) = tasks.try_join_next() {
            handle(result);
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => { cancelled = true; break; }
            _ = ticker.tick() => {}
        }
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => { cancelled = true; break; }
            permit = semaphore.clone().acquire_owned() => {
                permit.map_err(|e| DiagError::Io(e.to_string()))?
            }
        };
        let job = work(target);
        tasks.spawn(async move {
            let _permit = permit;
            job.await
        });
    }

    if cancelled {
        tasks.abort_all();
    }
    while let Some(result) = tasks.join_next().await {
        handle(result);
    }
    Ok(cancelled)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    async fn open_port() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        (addr, task)
    }

    async fn closed_port() -> SocketAddr {
        // Bind and drop: the port is (almost certainly) free afterwards.
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
    }

    fn opts() -> ConnectOptions {
        ConnectOptions {
            concurrency: 16,
            rate_per_second: 1_000,
            timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn classifies_errors() {
        assert_eq!(
            classify_error(&io::ErrorKind::ConnectionRefused.into()),
            PortState::Closed
        );
        assert_eq!(
            classify_error(&io::ErrorKind::TimedOut.into()),
            PortState::Filtered
        );
        assert_eq!(
            classify_error(&io::ErrorKind::HostUnreachable.into()),
            PortState::Filtered
        );
    }

    #[tokio::test]
    async fn finds_open_and_closed_ports() {
        let (open, _server) = open_port().await;
        let closed = closed_port().await;
        let mut results = Vec::new();
        let cancelled = connect_scan([open, closed], opts(), &CancellationToken::new(), |r, _| {
            results.push(r)
        })
        .await
        .unwrap();
        assert!(!cancelled);
        results.sort_by_key(|r| r.addr == closed);
        assert_eq!(results[0].state, PortState::Open);
        assert_eq!(results[1].state, PortState::Closed);
    }

    #[tokio::test]
    async fn reports_progress_for_every_target() {
        let (open, _server) = open_port().await;
        let targets: Vec<SocketAddr> = std::iter::repeat_n(open, 20).collect();
        let mut last = 0;
        connect_scan(targets, opts(), &CancellationToken::new(), |_, done| {
            last = done
        })
        .await
        .unwrap();
        assert_eq!(last, 20);
    }

    #[tokio::test]
    async fn cancellation_stops_early() {
        let (open, _server) = open_port().await;
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut count = 0;
        let targets: Vec<SocketAddr> = std::iter::repeat_n(open, 1_000).collect();
        let cancelled = connect_scan(targets, opts(), &cancel, |_, _| count += 1)
            .await
            .unwrap();
        assert!(cancelled);
        assert!(count < 1_000);
    }
}
