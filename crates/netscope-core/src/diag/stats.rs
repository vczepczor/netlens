//! Latency and packet-loss statistics for a series of probes.

use std::time::Duration;

use serde::Serialize;
use specta::Type;

use super::duration_ms;

/// Summary of a ping run.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct LatencyStats {
    /// Probes sent.
    pub sent: u32,
    /// Probes answered.
    pub received: u32,
    /// Lost probes in percent (0–100).
    pub loss_percent: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// Mean absolute difference between consecutive round-trip times
    /// (a simple jitter estimate, similar to RFC 3550).
    pub jitter_ms: Option<f64>,
}

/// Compute statistics from the number of probes sent and the RTTs of the
/// answered ones, in the order they were received.
pub fn compute(sent: u32, rtts: &[Duration]) -> LatencyStats {
    let received = u32::try_from(rtts.len()).unwrap_or(u32::MAX).min(sent);
    let loss_percent = if sent == 0 {
        0.0
    } else {
        f64::from(sent - received) / f64::from(sent) * 100.0
    };

    let ms: Vec<f64> = rtts.iter().copied().map(duration_ms).collect();
    let min_ms = ms.iter().copied().reduce(f64::min);
    let max_ms = ms.iter().copied().reduce(f64::max);
    let avg_ms = (!ms.is_empty()).then(|| ms.iter().sum::<f64>() / ms.len() as f64);
    let jitter_ms = (ms.len() >= 2).then(|| {
        let diffs: f64 = ms.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        diffs / (ms.len() - 1) as f64
    });

    LatencyStats {
        sent,
        received,
        loss_percent,
        min_ms,
        avg_ms,
        max_ms,
        jitter_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    #[test]
    fn empty_run_has_no_latency() {
        let s = compute(0, &[]);
        assert_eq!(s.loss_percent, 0.0);
        assert_eq!(s.avg_ms, None);
        assert_eq!(s.jitter_ms, None);
    }

    #[test]
    fn all_lost_is_full_loss() {
        let s = compute(4, &[]);
        assert_eq!(s.received, 0);
        assert_eq!(s.loss_percent, 100.0);
        assert_eq!(s.min_ms, None);
    }

    #[test]
    fn computes_min_avg_max_jitter_and_loss() {
        let s = compute(5, &[ms(10), ms(20), ms(15), ms(15)]);
        assert_eq!(s.sent, 5);
        assert_eq!(s.received, 4);
        assert_eq!(s.loss_percent, 20.0);
        assert_eq!(s.min_ms, Some(10.0));
        assert_eq!(s.max_ms, Some(20.0));
        assert_eq!(s.avg_ms, Some(15.0));
        // |20-10| + |15-20| + |15-15| = 15, over 3 gaps
        assert_eq!(s.jitter_ms, Some(5.0));
    }

    #[test]
    fn single_reply_has_no_jitter() {
        let s = compute(1, &[ms(7)]);
        assert_eq!(s.avg_ms, Some(7.0));
        assert_eq!(s.jitter_ms, None);
    }
}
