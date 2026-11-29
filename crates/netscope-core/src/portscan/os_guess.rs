//! Coarse operating-system family from the reply to a SYN scan probe.
//!
//! Two signals only, both passive (they come from the SYN-ACK the device
//! sends anyway):
//! * the initial TTL (64 Linux/Unix, 128 Windows, 255 network gear),
//!   inferred from the received TTL minus the hops on the way;
//! * the order of TCP options in the reply.
//!
//! Rules live in `data/os_hints.json` (own table). The result is always
//! **low confidence**: users can change TTLs, and routers or firewalls in
//! between may rewrite both signals.

use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use specta::Type;

use super::rules::Confidence;

static HINTS_JSON: &str = include_str!("../../data/os_hints.json");

/// Operating-system family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum OsFamily {
    Windows,
    Linux,
    /// Linux, macOS, BSD, Android, iOS or embedded systems – TTL 64
    /// without a more specific match.
    UnixLike,
    /// Routers, switches, printers and similar (TTL 255).
    NetworkDevice,
    Unknown,
}

/// The guess for one device, with the evidence it is based on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct OsGuess {
    pub family: OsFamily,
    /// Always `low` – shown so the UI states it.
    pub confidence: Confidence,
    /// Id of the matching rule, if any.
    pub rule: Option<String>,
    /// TTL as received and the inferred initial TTL.
    pub ttl: u8,
    pub initial_ttl: u8,
    pub window: u16,
    /// TCP options of the reply, e.g. `M,S,T,N,W` (M = MSS, S = SACK
    /// permitted, T = timestamps, N = no-op, W = window scale, E = end).
    pub options: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HintRule {
    id: String,
    initial_ttl: u8,
    #[serde(default)]
    options_prefix: Option<String>,
    family: OsFamily,
}

#[derive(Debug, Deserialize)]
struct Hints {
    rules: Vec<HintRule>,
}

static HINTS: LazyLock<Vec<HintRule>> = LazyLock::new(|| {
    serde_json::from_str::<Hints>(HINTS_JSON)
        .map(|h| h.rules)
        .unwrap_or_else(|err| {
            tracing::error!(%err, "os_hints.json is invalid");
            Vec::new()
        })
});

/// The usual initial TTLs; the received TTL is the initial one minus hops.
pub fn initial_ttl(ttl: u8) -> u8 {
    [32u8, 64, 128, 255]
        .into_iter()
        .find(|initial| ttl <= *initial)
        .unwrap_or(255)
}

/// TCP options as letters (see [`OsGuess::options`]); unknown kinds as
/// their number. Stops at malformed lengths.
pub fn option_letters(options: &[u8]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(&kind) = options.get(i) {
        let letter = match kind {
            0 => "E".to_owned(),
            1 => "N".to_owned(),
            2 => "M".to_owned(),
            3 => "W".to_owned(),
            4 => "S".to_owned(),
            8 => "T".to_owned(),
            other => other.to_string(),
        };
        out.push(letter);
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        match options.get(i + 1) {
            Some(&len) if len >= 2 => i += usize::from(len),
            _ => break,
        }
    }
    out.join(",")
}

/// Guess the OS family from a SYN-ACK.
pub fn guess(ttl: u8, window: u16, options: &[u8]) -> OsGuess {
    let initial = initial_ttl(ttl);
    let letters = option_letters(options);
    let rule = HINTS.iter().find(|r| {
        r.initial_ttl == initial
            && r.options_prefix
                .as_deref()
                .is_none_or(|prefix| letters.starts_with(prefix))
    });
    OsGuess {
        family: rule.map_or(OsFamily::Unknown, |r| r.family),
        confidence: Confidence::Low,
        rule: rule.map(|r| r.id.clone()),
        ttl,
        initial_ttl: initial,
        window,
        options: letters,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINUX: &[u8] = &[
        2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 3, 3, 7,
    ];
    const WINDOWS: &[u8] = &[2, 4, 5, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2];

    #[test]
    fn shipped_table_is_valid() {
        let rules: Hints = serde_json::from_str(HINTS_JSON).unwrap();
        assert!(!rules.rules.is_empty());
        assert_eq!(HINTS.len(), rules.rules.len());
    }

    #[test]
    fn infers_initial_ttl() {
        assert_eq!(initial_ttl(64), 64);
        assert_eq!(initial_ttl(57), 64);
        assert_eq!(initial_ttl(120), 128);
        assert_eq!(initial_ttl(250), 255);
        assert_eq!(initial_ttl(30), 32);
    }

    #[test]
    fn renders_option_letters() {
        assert_eq!(option_letters(LINUX), "M,S,T,N,W");
        assert_eq!(option_letters(WINDOWS), "M,N,W,N,N,S");
        assert_eq!(option_letters(&[]), "");
        // Malformed length and an unknown kind do not loop or panic.
        assert_eq!(option_letters(&[2, 0, 5]), "M");
        assert_eq!(option_letters(&[30, 3, 0, 1]), "30,N");
        assert_eq!(option_letters(&[2]), "M");
    }

    #[test]
    fn guesses_families_with_low_confidence() {
        let linux = guess(63, 65_160, LINUX);
        assert_eq!(linux.family, OsFamily::Linux);
        assert_eq!(linux.confidence, Confidence::Low);
        assert_eq!(linux.rule.as_deref(), Some("linux"));
        assert_eq!(guess(128, 65_535, WINDOWS).family, OsFamily::Windows);
        assert_eq!(guess(64, 1024, &[2, 4, 5, 0xb4]).family, OsFamily::UnixLike);
        assert_eq!(
            guess(254, 4128, &[2, 4, 2, 0x18]).family,
            OsFamily::NetworkDevice
        );
        let odd = guess(30, 512, &[]);
        assert_eq!(odd.family, OsFamily::Unknown);
        assert_eq!(odd.rule, None);
    }

    #[test]
    fn serializes_for_the_ui() {
        let json = serde_json::to_value(guess(128, 65_535, WINDOWS)).unwrap();
        assert_eq!(json["family"], "windows");
        assert_eq!(json["initialTtl"], 128);
        assert_eq!(json["options"], "M,N,W,N,N,S");
    }
}
