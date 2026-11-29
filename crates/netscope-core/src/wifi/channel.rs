//! Frequencies, channels and signal strength.

use serde::{Deserialize, Serialize};
use specta::Type;

/// Wi-Fi frequency band.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Type,
)]
#[serde(rename_all = "camelCase")]
pub enum WifiBand {
    /// 2.4 GHz
    Band2,
    /// 5 GHz
    Band5,
    /// 6 GHz (Wi-Fi 6E / 7)
    Band6,
}

/// Band and channel number of a centre frequency in MHz.
pub fn channel_of(frequency_mhz: u32) -> Option<(WifiBand, u16)> {
    let ch = |base: u32| u16::try_from((frequency_mhz - base) / 5).ok();
    match frequency_mhz {
        2484 => Some((WifiBand::Band2, 14)),
        2412..=2472 => Some((WifiBand::Band2, ch(2407)?)),
        // 5935 is channel 2 of the 6 GHz band; the rest start at 5955 (ch 1).
        5935 => Some((WifiBand::Band6, 2)),
        5150..=5895 => Some((WifiBand::Band5, ch(5000)?)),
        5955..=7115 => Some((WifiBand::Band6, ch(5950)?)),
        _ => None,
    }
}

/// Centre frequency in MHz of a channel (inverse of [`channel_of`]), for
/// platforms that report band and channel only (macOS).
pub fn frequency_of(band: WifiBand, channel: u16) -> u32 {
    let ch = u32::from(channel);
    match (band, channel) {
        (WifiBand::Band2, 14) => 2484,
        (WifiBand::Band2, _) => 2407 + 5 * ch,
        (WifiBand::Band5, _) => 5000 + 5 * ch,
        (WifiBand::Band6, 2) => 5935,
        (WifiBand::Band6, _) => 5950 + 5 * ch,
    }
}

/// The usual rough mapping between RSSI and a 0–100 % quality
/// (-100 dBm → 0 %, -50 dBm → 100 %), as Windows shows it.
pub fn quality_from_dbm(dbm: i32) -> u8 {
    u8::try_from((2 * (dbm + 100)).clamp(0, 100)).unwrap_or(0)
}

/// Inverse of [`quality_from_dbm`], for platforms that report quality only.
pub fn dbm_from_quality(quality: u8) -> i32 {
    i32::from(quality.min(100)) / 2 - 100
}

/// The three channels of 2.4 GHz that do not overlap each other.
pub const NON_OVERLAPPING_2G: [u16; 3] = [1, 6, 11];

/// Do two 2.4 GHz channels overlap? (20 MHz wide, 5 MHz apart.)
pub fn overlaps_2g(a: u16, b: u16) -> bool {
    a.abs_diff(b) < 5
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_frequencies_to_channels() {
        assert_eq!(channel_of(2412), Some((WifiBand::Band2, 1)));
        assert_eq!(channel_of(2437), Some((WifiBand::Band2, 6)));
        assert_eq!(channel_of(2484), Some((WifiBand::Band2, 14)));
        assert_eq!(channel_of(5180), Some((WifiBand::Band5, 36)));
        assert_eq!(channel_of(5825), Some((WifiBand::Band5, 165)));
        assert_eq!(channel_of(5955), Some((WifiBand::Band6, 1)));
        assert_eq!(channel_of(6115), Some((WifiBand::Band6, 33)));
        assert_eq!(channel_of(900), None);
    }

    #[test]
    fn frequency_round_trips() {
        for freq in [
            2412, 2437, 2472, 2484, 5180, 5500, 5825, 5935, 5955, 6415, 7115,
        ] {
            let (band, ch) = channel_of(freq).unwrap();
            assert_eq!(frequency_of(band, ch), freq, "{freq}");
        }
    }

    #[test]
    fn converts_signal_strength() {
        assert_eq!(quality_from_dbm(-50), 100);
        assert_eq!(quality_from_dbm(-30), 100);
        assert_eq!(quality_from_dbm(-75), 50);
        assert_eq!(quality_from_dbm(-110), 0);
        assert_eq!(dbm_from_quality(50), -75);
        assert_eq!(dbm_from_quality(100), -50);
    }

    #[test]
    fn overlap_on_2g() {
        assert!(overlaps_2g(1, 3));
        assert!(!overlaps_2g(1, 6));
        assert!(!overlaps_2g(6, 11));
    }
}
