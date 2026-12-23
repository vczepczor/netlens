//! From an identified product + version to CPE 2.3 names for NVD
//! (`data/cpe_map.json`).

use std::collections::HashMap;
use std::sync::LazyLock;

use serde::Deserialize;

static MAP_JSON: &str = include_str!("../../../data/cpe_map.json");

#[derive(Debug, Deserialize)]
struct RawMap {
    /// Product name as produced by `service_probes.json` → `vendor:product`.
    products: HashMap<String, Vec<String>>,
    /// Products deliberately not mapped, with the reason (documentation and
    /// a completeness test).
    #[serde(default)]
    unmapped: HashMap<String, String>,
}

#[derive(Debug)]
pub struct CpeMap {
    products: HashMap<String, Vec<String>>,
    unmapped: Vec<String>,
}

/// The embedded map, loaded on first use (a test guarantees it is valid).
pub static CPE_MAP: LazyLock<CpeMap> = LazyLock::new(|| {
    CpeMap::from_json(MAP_JSON).unwrap_or_else(|err| {
        tracing::error!(%err, "cpe_map.json is invalid; CVE matching disabled");
        CpeMap {
            products: HashMap::new(),
            unmapped: Vec::new(),
        }
    })
});

fn valid_part(part: &str) -> bool {
    !part.is_empty()
        && part
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_-.".contains(c))
}

/// Split a version string into the CPE `version` and `update` fields:
/// `9.6p1` → (`9.6`, `p1`), `1.3.5e` → (`1.3.5`, `e`),
/// `for_Windows_9.5` → (`9.5`, none), `10.6.12-MariaDB` → (`10.6.12`, none).
pub fn normalize_version(text: &str) -> Option<(String, Option<String>)> {
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let rest = &text[start..];
    let numeric_len = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(rest.len());
    let version = rest[..numeric_len].trim_end_matches('.');
    if version.is_empty() {
        return None;
    }
    let tail = &rest[numeric_len..];
    let update: String = if tail.starts_with(|c: char| c.is_ascii_alphabetic()) {
        tail.chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    } else {
        String::new()
    };
    Some((version.to_owned(), (!update.is_empty()).then_some(update)))
}

impl CpeMap {
    pub fn from_json(json: &str) -> Result<Self, String> {
        let raw: RawMap = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut products = HashMap::new();
        for (product, cpes) in raw.products {
            if cpes.is_empty() {
                return Err(format!("{product}: no CPE"));
            }
            for cpe in &cpes {
                let valid = cpe
                    .split_once(':')
                    .is_some_and(|(vendor, name)| valid_part(vendor) && valid_part(name));
                if !valid {
                    return Err(format!("{product}: invalid vendor:product {cpe:?}"));
                }
            }
            products.insert(product.to_lowercase(), cpes);
        }
        Ok(Self {
            products,
            unmapped: raw.unmapped.into_keys().map(|k| k.to_lowercase()).collect(),
        })
    }

    pub fn is_known(&self, product: &str) -> bool {
        let key = product.to_lowercase();
        self.products.contains_key(&key) || self.unmapped.contains(&key)
    }

    /// CPE 2.3 names for `product` at `version` (empty when not mapped or
    /// the version has no number).
    pub fn cpes(&self, product: &str, version: &str) -> Vec<String> {
        let Some(targets) = self.products.get(&product.to_lowercase()) else {
            return Vec::new();
        };
        let Some((version, update)) = normalize_version(version) else {
            return Vec::new();
        };
        let update = update.as_deref().unwrap_or("*");
        targets
            .iter()
            .map(|vp| format!("cpe:2.3:a:{vp}:{version}:{update}:*:*:*:*:*:*"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_versions() {
        let n = |v: &str| normalize_version(v);
        assert_eq!(n("9.6p1"), Some(("9.6".into(), Some("p1".into()))));
        assert_eq!(n("1.3.5e"), Some(("1.3.5".into(), Some("e".into()))));
        assert_eq!(n("for_Windows_9.5"), Some(("9.5".into(), None)));
        assert_eq!(n("10.6.12-MariaDB"), Some(("10.6.12".into(), None)));
        assert_eq!(n("2.4.58"), Some(("2.4.58".into(), None)));
        assert_eq!(n("2020.81"), Some(("2020.81".into(), None)));
        assert_eq!(n("8.0.36."), Some(("8.0.36".into(), None)));
        assert_eq!(n("beta"), None);
        assert_eq!(n(""), None);
    }

    #[test]
    fn builds_cpe_names() {
        let map = CpeMap::from_json(MAP_JSON).expect("cpe_map.json must be valid");
        assert_eq!(
            map.cpes("OpenSSH", "8.2p1"),
            ["cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"]
        );
        assert_eq!(
            map.cpes("apache httpd", "2.4.58"),
            ["cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"]
        );
        assert!(map.cpes("OpenSSH", "unknown").is_empty());
        assert!(map.cpes("Some Product", "1.0").is_empty());
    }

    #[test]
    fn rejects_invalid_maps() {
        assert!(CpeMap::from_json(r#"{"products":{"x":[]}}"#).is_err());
        assert!(CpeMap::from_json(r#"{"products":{"x":["Vendor:Prod"]}}"#).is_err());
        assert!(CpeMap::from_json(r#"{"products":{"x":["noseparator"]}}"#).is_err());
    }

    /// Every product with a version that the service rules can report is
    /// either mapped to a CPE or listed as deliberately unmapped.
    #[test]
    fn every_versioned_product_is_covered() {
        let map = CpeMap::from_json(MAP_JSON).unwrap();
        let probes: serde_json::Value =
            serde_json::from_str(include_str!("../../../data/service_probes.json")).unwrap();
        let rules = probes["rules"].as_array().unwrap();
        for rule in rules {
            let (Some(product), Some(_version)) =
                (rule["product"].as_str(), rule["version"].as_str())
            else {
                continue;
            };
            if product.contains('$') {
                continue; // product taken from the banner – unknown in advance
            }
            assert!(
                map.is_known(product),
                "add {product:?} to cpe_map.json (products or unmapped)"
            );
        }
        for product in crate::portscan::udp::VERSIONED_PRODUCTS {
            assert!(
                map.is_known(product),
                "add UDP product {product:?} to cpe_map.json"
            );
        }
        assert_eq!(
            map.cpes("ntpd", "4.2.8p15"),
            ["cpe:2.3:a:ntp:ntp:4.2.8:p15:*:*:*:*:*:*"]
        );
    }
}
