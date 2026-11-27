//! MAC vendor lookup from the embedded IEEE OUI registry
//! (`data/oui.tsv`, regenerate with `node scripts/update-oui.mjs`).

use std::sync::LazyLock;

use super::host::{is_locally_administered, normalize_mac};

static OUI_DATA: &str = include_str!("../../data/oui.tsv");

/// Sorted `(24-bit prefix, vendor)` pairs, parsed on first use.
static TABLE: LazyLock<Vec<(u32, &'static str)>> = LazyLock::new(|| {
    let mut table: Vec<(u32, &'static str)> = OUI_DATA
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (prefix, vendor) = line.split_once('\t')?;
            Some((u32::from_str_radix(prefix, 16).ok()?, vendor))
        })
        .collect();
    table.sort_unstable_by_key(|(prefix, _)| *prefix);
    table
});

/// Vendor of a normalized MAC (`aa:bb:cc:dd:ee:ff`). Randomized (locally
/// administered) addresses have no vendor.
pub fn vendor(mac: &str) -> Option<&'static str> {
    let mac = normalize_mac(mac)?;
    if is_locally_administered(&mac) {
        return None;
    }
    let hex: String = mac
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(6)
        .collect();
    let prefix = u32::from_str_radix(&hex, 16).ok()?;
    let table = &*TABLE;
    table
        .binary_search_by_key(&prefix, |(p, _)| *p)
        .ok()
        .map(|i| table[i].1)
}

/// Number of entries (for diagnostics/tests).
pub fn len() -> usize {
    TABLE.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_loaded() {
        assert!(len() > 10_000);
    }

    #[test]
    fn finds_well_known_vendors() {
        assert_eq!(vendor("00:50:56:c0:00:02"), Some("VMware, Inc."));
        assert_eq!(vendor("b8:27:eb:12:34:56"), Some("Raspberry Pi Foundation"));
    }

    #[test]
    fn randomized_and_unknown_macs_have_no_vendor() {
        assert_eq!(vendor("da:a1:19:00:00:01"), None);
        assert_eq!(vendor("not a mac"), None);
    }
}
