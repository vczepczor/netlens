//! Send a list of probe frames at a fixed rate while a second thread
//! collects the replies; keep listening for `linger` after the last probe.
//!
//! Both loops are blocking (pcap calls) and run on the blocking thread pool;
//! results stream back to the async caller through channels so it can
//! report progress live. Cancellation stops sending at once.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::RawError;
use super::link::Link;

/// What to send and how fast.
#[derive(Debug, Clone)]
pub struct ProbePlan {
    pub frames: Vec<Vec<u8>>,
    pub rate_per_second: u32,
    /// How long to keep listening after the last frame was sent.
    pub linger: Duration,
}

/// Outcome of one exchange; the link is handed back for another round.
pub struct ExchangeResult {
    pub link: Link,
    pub cancelled: bool,
}

/// Run one exchange. `parse` turns a received frame into a result (or
/// ignores it); `on_reply` gets every result, `on_sent(n)` the number of
/// frames sent so far.
pub async fn exchange<T: Send + 'static>(
    link: Link,
    plan: ProbePlan,
    cancel: &CancellationToken,
    parse: impl Fn(&[u8]) -> Option<T> + Send + 'static,
    mut on_reply: impl FnMut(T),
    mut on_sent: impl FnMut(u64),
) -> Result<ExchangeResult, RawError> {
    let Link {
        mut sender,
        mut receiver,
    } = link;
    let stop = Arc::new(AtomicBool::new(false));
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<T>();
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel::<u64>();

    let stop_rx = stop.clone();
    let mut recv_task = tokio::task::spawn_blocking(move || {
        while !stop_rx.load(Ordering::Relaxed) {
            match receiver.recv() {
                Ok(Some(frame)) => {
                    if let Some(result) = parse(&frame) {
                        let _ = reply_tx.send(result);
                    }
                }
                Ok(None) => {}
                Err(err) => return (receiver, Err(err)),
            }
        }
        (receiver, Ok(()))
    });

    let send_cancel = cancel.clone();
    let period = Duration::from_secs_f64(1.0 / f64::from(plan.rate_per_second.max(1)));
    let frames = plan.frames;
    let mut send_task = tokio::task::spawn_blocking(move || {
        let mut next = Instant::now();
        for (i, frame) in frames.iter().enumerate() {
            if send_cancel.is_cancelled() {
                return (sender, Ok(true));
            }
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            }
            if let Err(err) = sender.send(frame) {
                return (sender, Err(err));
            }
            let _ = sent_tx.send(i as u64 + 1);
            next += period;
        }
        (sender, Ok(false))
    });

    // Sending phase: forward replies and progress until all frames are out.
    let (sender, send_result) = loop {
        tokio::select! {
            joined = &mut send_task => {
                break joined.map_err(|e| RawError::Io(format!("send task failed: {e}")))?;
            }
            Some(reply) = reply_rx.recv() => on_reply(reply),
            Some(n) = sent_rx.recv() => on_sent(n),
        }
    };
    while let Ok(n) = sent_rx.try_recv() {
        on_sent(n);
    }
    let cancelled = match send_result {
        Ok(cancelled) => cancelled,
        Err(err) => {
            stop.store(true, Ordering::Relaxed);
            let _ = recv_task.await;
            return Err(err);
        }
    };

    // Linger: late replies (slow hosts) still count, unless cancelled.
    if !cancelled {
        let deadline = tokio::time::sleep(plan.linger);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => break,
                () = cancel.cancelled() => break,
                Some(reply) = reply_rx.recv() => on_reply(reply),
                joined = &mut recv_task => {
                    // The receiver stopped early only on an error.
                    let (_, result) = joined.map_err(|e| RawError::Io(e.to_string()))?;
                    result?;
                    return Err(RawError::Io("receiver stopped".into()));
                }
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    let (receiver, recv_result) = recv_task
        .await
        .map_err(|e| RawError::Io(format!("receive task failed: {e}")))?;
    recv_result?;
    while let Ok(reply) = reply_rx.try_recv() {
        on_reply(reply);
    }
    Ok(ExchangeResult {
        link: Link { sender, receiver },
        cancelled: cancelled || cancel.is_cancelled(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rawnet::mock::MockNetwork;

    fn plan(frames: Vec<Vec<u8>>) -> ProbePlan {
        ProbePlan {
            frames,
            rate_per_second: 10_000,
            linger: Duration::from_millis(100),
        }
    }

    #[tokio::test]
    async fn collects_replies_and_progress() {
        // Echo every frame back with its first byte doubled.
        let net = MockNetwork::new(|frame| vec![vec![frame[0] * 2]]);
        let frames: Vec<Vec<u8>> = (1..=20u8).map(|b| vec![b]).collect();
        let mut replies = Vec::new();
        let mut sent = 0;
        let result = exchange(
            net.link(),
            plan(frames),
            &CancellationToken::new(),
            |f| Some(f[0]),
            |r| replies.push(r),
            |n| sent = n,
        )
        .await
        .unwrap();
        assert!(!result.cancelled);
        assert_eq!(sent, 20);
        replies.sort_unstable();
        assert_eq!(replies, (1..=20u8).map(|b| b * 2).collect::<Vec<_>>());
        assert_eq!(net.sent().len(), 20);
    }

    #[tokio::test]
    async fn ignored_frames_are_not_reported() {
        let net = MockNetwork::new(|frame| vec![frame.to_vec()]);
        let mut replies = 0;
        exchange(
            net.link(),
            plan(vec![vec![1], vec![2], vec![3]]),
            &CancellationToken::new(),
            |f| (f[0] == 2).then_some(()),
            |()| replies += 1,
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(replies, 1);
    }

    #[tokio::test]
    async fn cancellation_stops_sending() {
        let net = MockNetwork::new(|_| vec![]);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let frames: Vec<Vec<u8>> = (0..1_000u16).map(|i| i.to_be_bytes().to_vec()).collect();
        let result = exchange(
            net.link(),
            plan(frames),
            &cancel,
            |_| Some(()),
            |()| {},
            |_| {},
        )
        .await
        .unwrap();
        assert!(result.cancelled);
        assert!(net.sent().is_empty());
    }

    #[tokio::test]
    async fn rate_limit_spaces_the_frames() {
        let net = MockNetwork::new(|_| vec![]);
        let start = Instant::now();
        exchange(
            net.link(),
            ProbePlan {
                frames: vec![vec![0]; 6],
                rate_per_second: 50,
                linger: Duration::ZERO,
            },
            &CancellationToken::new(),
            |_| Some(()),
            |()| {},
            |_| {},
        )
        .await
        .unwrap();
        // 6 frames at 50/s: the last one leaves after ~100 ms.
        assert!(start.elapsed() >= Duration::from_millis(90));
    }
}
