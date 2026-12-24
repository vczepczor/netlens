//! What the server's own banner says about the system it runs on. Used to
//! leave out CVEs that cannot apply (a Linux-only flaw on Windows) and to
//! recognize packages of Linux distributions, which fix vulnerabilities
//! without changing the version number.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use specta::Type;

use crate::portscan::PortService;

/// The only systems where a CVE is exploitable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum CveEnvironment {
    #[default]
    Any,
    Linux,
    /// Linux with musl libc (e.g. Alpine).
    Musl,
    Windows,
}

/// System of a scanned server, as far as its banner tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerPlatform {
    Unknown,
    Windows,
    /// Package of a glibc-based Linux distribution (name for the user).
    LinuxDistribution(&'static str),
    FreeBsd,
}

/// Banner pattern → distribution. All of these use glibc and backport fixes.
static DISTRIBUTIONS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (r"(?i)ubuntu", "Ubuntu"),
        (r"(?i)raspbian", "Raspbian"),
        (r"(?i)debian|[+~]deb\d+", "Debian"),
        (r"(?i)red ?hat|rhel", "Red Hat Enterprise Linux"),
        (r"(?i)centos", "CentOS"),
        (r"(?i)rocky", "Rocky Linux"),
        (r"(?i)almalinux", "AlmaLinux"),
        (r"(?i)oracle linux", "Oracle Linux"),
        (r"(?i)fedora", "Fedora"),
        (r"(?i)suse", "SUSE"),
        (r"(?i)amazon linux", "Amazon Linux"),
    ]
    .into_iter()
    .filter_map(|(pattern, name)| Some((Regex::new(pattern).ok()?, name)))
    .collect()
});

static WINDOWS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)for_windows|\(win(32|64)\)").ok());

impl ServerPlatform {
    pub fn detect(svc: &PortService) -> Self {
        // Only text the service software itself reports; a page title or a
        // host name in a mail greeting proves nothing.
        let ssh = svc.ssh.as_ref().map(|s| s.ident.raw.as_str());
        let ssh_banner = svc.banner.as_deref().filter(|b| b.starts_with("SSH-"));
        let texts = [
            ssh.or(ssh_banner),
            svc.http.as_ref().and_then(|h| h.server.as_deref()),
            svc.service.version.as_deref(),
            // The MariaDB/MySQL greeting carries the package version.
            svc.banner
                .as_deref()
                .filter(|_| svc.service.name.as_deref() == Some("mysql")),
        ];
        let any = |re: &Regex| texts.iter().flatten().any(|t| re.is_match(t));
        if WINDOWS.as_ref().is_some_and(any) {
            return ServerPlatform::Windows;
        }
        if let Some((_, name)) = DISTRIBUTIONS.iter().find(|(re, _)| any(re)) {
            return ServerPlatform::LinuxDistribution(name);
        }
        if texts
            .iter()
            .flatten()
            .any(|t| t.to_ascii_lowercase().contains("freebsd"))
        {
            return ServerPlatform::FreeBsd;
        }
        ServerPlatform::Unknown
    }

    /// The banner proves that a CVE limited to `environment` cannot apply.
    pub fn excludes(&self, environment: CveEnvironment) -> bool {
        match self {
            ServerPlatform::Unknown => false,
            ServerPlatform::Windows => {
                matches!(environment, CveEnvironment::Linux | CveEnvironment::Musl)
            }
            ServerPlatform::LinuxDistribution(_) => {
                matches!(environment, CveEnvironment::Windows | CveEnvironment::Musl)
            }
            ServerPlatform::FreeBsd => environment != CveEnvironment::Any,
        }
    }

    /// System whose packages get security fixes without a new version.
    pub fn backports(&self) -> Option<&'static str> {
        match self {
            ServerPlatform::LinuxDistribution(name) => Some(name),
            ServerPlatform::FreeBsd => Some("FreeBSD"),
            ServerPlatform::Unknown | ServerPlatform::Windows => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::HttpInfo;

    fn ssh(banner: &str) -> PortService {
        let mut svc = PortService::open("192.168.1.2", 22, 1.0);
        svc.banner = Some(banner.to_owned());
        svc
    }

    fn web(server: &str) -> PortService {
        let mut svc = PortService::open("192.168.1.2", 80, 1.0);
        svc.http = Some(HttpInfo {
            status: 200,
            server: Some(server.to_owned()),
            title: Some("Ubuntu Default Page".into()),
        });
        svc
    }

    #[test]
    fn reads_the_platform_from_banners() {
        let distro = ServerPlatform::LinuxDistribution;
        let cases = [
            (
                ssh("SSH-2.0-OpenSSH_for_Windows_9.5"),
                ServerPlatform::Windows,
            ),
            (
                ssh("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"),
                distro("Ubuntu"),
            ),
            (
                ssh("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"),
                distro("Debian"),
            ),
            (
                ssh("SSH-2.0-OpenSSH_9.6 FreeBSD-20240701"),
                ServerPlatform::FreeBsd,
            ),
            (ssh("SSH-2.0-OpenSSH_10.2"), ServerPlatform::Unknown),
            (web("Apache/2.4.58 (Ubuntu)"), distro("Ubuntu")),
            (
                web("Apache/2.4.58 (Win64) OpenSSL/3.1.3"),
                ServerPlatform::Windows,
            ),
            (web("nginx/1.24.0"), ServerPlatform::Unknown),
        ];
        for (svc, expected) in cases {
            assert_eq!(ServerPlatform::detect(&svc), expected, "{svc:?}");
        }
    }

    #[test]
    fn other_banners_do_not_decide() {
        let mut mail = PortService::open("192.168.1.2", 25, 1.0);
        mail.banner = Some("220 ubuntu.example.com ESMTP Exim 4.96".into());
        assert_eq!(ServerPlatform::detect(&mail), ServerPlatform::Unknown);
    }

    #[test]
    fn excludes_only_what_the_banner_disproves() {
        use CveEnvironment::{Any, Linux, Musl, Windows};
        let excluded = |p: &ServerPlatform| {
            [Any, Linux, Musl, Windows].map(|environment| p.excludes(environment))
        };
        assert_eq!(excluded(&ServerPlatform::Unknown), [false; 4]);
        assert_eq!(
            excluded(&ServerPlatform::Windows),
            [false, true, true, false]
        );
        assert_eq!(
            excluded(&ServerPlatform::LinuxDistribution("Debian")),
            [false, false, true, true]
        );
        assert_eq!(
            excluded(&ServerPlatform::FreeBsd),
            [false, true, true, true]
        );
    }
}
