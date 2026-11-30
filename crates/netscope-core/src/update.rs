//! Automatic updates: the types shown in the UI and the small decisions
//! around them. Downloading, verifying the minisign signature and installing
//! is done by `tauri-plugin-updater` in the desktop shell.

use serde::{Deserialize, Serialize};
use specta::Type;

/// Automatic checks run at most this often (seconds).
pub const AUTO_CHECK_INTERVAL_SECS: i64 = 24 * 60 * 60;

/// Release notes longer than this are cut (characters).
pub const MAX_NOTES_CHARS: usize = 4000;

/// Result of an update check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum UpdateStatus {
    /// Development build: updates are switched off.
    Disabled { current: String },
    /// No newer published release.
    UpToDate { current: String },
    /// A newer release can be installed.
    Available(UpdateInfo),
}

/// A newer release announced by the update server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    /// Version running now.
    pub current: String,
    /// Version of the update.
    pub version: String,
    /// Publish date as Unix milliseconds, when announced.
    pub date_ms: Option<f64>,
    /// Release notes as plain text (see [`sanitize_notes`]).
    pub notes: String,
}

/// Download progress streamed to the UI while installing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(tag = "event", rename_all = "camelCase")]
pub enum UpdateProgress {
    /// Download started; `total` bytes when the server sent the size.
    #[serde(rename_all = "camelCase")]
    Started { total: Option<f64> },
    /// Bytes downloaded so far.
    #[serde(rename_all = "camelCase")]
    Progress { downloaded: f64 },
    /// Download verified; the installer runs and NetScope restarts.
    Installing,
}

/// Whether an automatic check is due: enabled and the last one is at least
/// [`AUTO_CHECK_INTERVAL_SECS`] old. A last check "in the future" (clock
/// moved back) counts as due, so a wrong clock cannot stop checks forever.
pub fn should_auto_check(enabled: bool, last_check_secs: Option<i64>, now_secs: i64) -> bool {
    if !enabled {
        return false;
    }
    match last_check_secs {
        None => true,
        Some(last) if last > now_secs => true,
        Some(last) => now_secs - last >= AUTO_CHECK_INTERVAL_SECS,
    }
}

/// Release notes as safe plain text for the UI: control characters removed
/// (except line breaks and tabs), Windows line ends normalised, trimmed and
/// cut to [`MAX_NOTES_CHARS`]. The UI renders it as text, never as HTML.
pub fn sanitize_notes(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return String::new();
    };
    let cleaned: String = raw
        .replace("\r\n", "\n")
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= MAX_NOTES_CHARS {
        return trimmed.to_owned();
    }
    let mut cut: String = trimmed.chars().take(MAX_NOTES_CHARS).collect();
    cut.truncate(cut.trim_end().len());
    cut.push('…');
    cut
}

/// The updater's HTTPS client (reqwest with `rustls-no-provider`) needs a
/// process-wide rustls provider; NetScope uses `ring` everywhere. Call
/// before checking; "already installed" is fine.
pub fn ensure_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Title and body of the "update available" notification.
pub fn notification_text(language: &str, version: &str) -> (String, String) {
    if language == "cs" {
        (
            "Je dostupná nová verze NetScope".to_owned(),
            format!("Verze {version} je připravená. Nainstaluješ ji v Nastavení → Aktualizace."),
        )
    } else {
        (
            "A new NetScope version is available".to_owned(),
            format!("Version {version} is ready. Install it in Settings → Updates."),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn auto_check_respects_switch_and_interval() {
        assert!(!should_auto_check(false, None, NOW));
        assert!(should_auto_check(true, None, NOW));
        assert!(!should_auto_check(true, Some(NOW - 60), NOW));
        assert!(!should_auto_check(
            true,
            Some(NOW - AUTO_CHECK_INTERVAL_SECS + 1),
            NOW
        ));
        assert!(should_auto_check(
            true,
            Some(NOW - AUTO_CHECK_INTERVAL_SECS),
            NOW
        ));
    }

    #[test]
    fn auto_check_recovers_from_clock_moved_back() {
        assert!(should_auto_check(true, Some(NOW + 3600), NOW));
    }

    #[test]
    fn notes_are_plain_trimmed_text() {
        assert_eq!(sanitize_notes(None), "");
        assert_eq!(
            sanitize_notes(Some("  Fixes\r\n- one\u{0007}\n\t- two  ")),
            "Fixes\n- one\n\t- two"
        );
    }

    #[test]
    fn long_notes_are_cut_on_char_boundary() {
        let long = "ř".repeat(MAX_NOTES_CHARS + 10);
        let notes = sanitize_notes(Some(&long));
        assert_eq!(notes.chars().count(), MAX_NOTES_CHARS + 1);
        assert!(notes.ends_with('…'));
    }

    #[test]
    fn notification_in_both_languages() {
        let (title, body) = notification_text("cs", "0.2.0");
        assert!(title.contains("NetScope"));
        assert!(body.contains("0.2.0"));
        let (title, body) = notification_text("en", "0.2.0");
        assert!(title.starts_with("A new"));
        assert!(body.contains("Settings"));
    }
}
