//! Parsing and validation of a diagnostic target typed by the user.

use std::fmt;
use std::net::IpAddr;

use super::DiagError;

/// Maximum length of a DNS name (RFC 1035), without the trailing dot.
const MAX_HOSTNAME_LEN: usize = 253;
/// Maximum length of a single label.
const MAX_LABEL_LEN: usize = 63;

/// A single diagnostic target: an IP address or a hostname to resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(IpAddr),
    Host(String),
}

impl Target {
    /// Parse user input. Address ranges (CIDR), URLs and ports are rejected —
    /// diagnostics always target exactly one host.
    pub fn parse(input: &str) -> Result<Self, DiagError> {
        let trimmed = input.trim();
        let invalid = || DiagError::InvalidTarget(trimmed.chars().take(80).collect());

        if trimmed.is_empty() || trimmed.contains('/') {
            return Err(invalid());
        }

        // Allow bracketed IPv6 like "[::1]".
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return Ok(Target::Ip(ip));
        }

        if is_valid_hostname(trimmed) {
            Ok(Target::Host(
                trimmed.trim_end_matches('.').to_ascii_lowercase(),
            ))
        } else {
            Err(invalid())
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Ip(ip) => write!(f, "{ip}"),
            Target::Host(host) => f.write_str(host),
        }
    }
}

/// RFC 1123 hostname check (letters, digits, hyphens; labels 1–63 chars,
/// not starting or ending with a hyphen). A single trailing dot is allowed.
fn is_valid_hostname(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > MAX_HOSTNAME_LEN {
        return false;
    }
    // A purely numeric dotted name (e.g. "300.1.1.1") is a bad IP, not a host.
    if name.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_addresses() {
        assert_eq!(
            Target::parse("192.168.1.1").unwrap(),
            Target::Ip("192.168.1.1".parse().unwrap())
        );
        assert_eq!(
            Target::parse(" ::1 ").unwrap(),
            Target::Ip("::1".parse().unwrap())
        );
        assert_eq!(
            Target::parse("[fe80::1]").unwrap(),
            Target::Ip("fe80::1".parse().unwrap())
        );
    }

    #[test]
    fn parses_and_normalizes_hostnames() {
        assert_eq!(
            Target::parse("Example.COM.").unwrap(),
            Target::Host("example.com".into())
        );
        assert_eq!(
            Target::parse("router").unwrap(),
            Target::Host("router".into())
        );
        assert_eq!(
            Target::parse("my-nas.local").unwrap(),
            Target::Host("my-nas.local".into())
        );
    }

    #[test]
    fn rejects_ranges_urls_and_garbage() {
        for bad in [
            "",
            "   ",
            "192.168.1.0/24",
            "https://example.com",
            "example.com:443",
            "300.1.1.1",
            "-bad.example",
            "bad-.example",
            "a..b",
            "hello world",
            "ex_ample.com",
        ] {
            assert!(Target::parse(bad).is_err(), "{bad:?} should be rejected");
        }
        let long = format!("{}.com", "a".repeat(64));
        assert!(Target::parse(&long).is_err());
    }

    #[test]
    fn displays_like_input() {
        assert_eq!(Target::parse("1.1.1.1").unwrap().to_string(), "1.1.1.1");
        assert_eq!(Target::parse("seznam.cz").unwrap().to_string(), "seznam.cz");
    }
}
