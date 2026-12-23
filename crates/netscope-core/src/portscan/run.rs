//! Port scan orchestrator: scope check → audit → choose hosts → TCP connect
//! scan → identify open ports → save → security checks. Streams progress events.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use specta::Type;
use tokio_util::sync::CancellationToken;

use super::connect::{self, ConnectOptions, PortState};
use super::ftp::{self, FtpInfo};
use super::model::PortService;
use super::os_guess::{self, OsGuess};
use super::ports::PortProfile;
use super::probe::{self, ProbeConfig};
use super::syn::{self, ScanTechnique, SynKey, SynOptions, SynPlan};
use super::udp::{self, UdpInfo, UdpOptions};
use crate::diag::duration_ms;
use crate::history::ScanCoverageRecord;
use crate::portscan::ports::format_port_ranges;
use crate::rawnet::{Link, LinkInfo, RawEnv, open_link};
use crate::scope::diagnostic::check_range;
use crate::scope::{ScanTarget, ScopeDecision, ScopeError, ScopeGuard, scan as limits};
use crate::security::cve::{self, CveConfig};
use crate::security::{self, EvalContext, Finding, Severity};
use crate::store::{ScanCoverage, ScanStatus, Store};
use crate::{CoreError, ErrorPayload, PrivilegeMode};

pub const PORT_SCAN_KIND: &str = "ports";

/// Open ports identified in parallel.
const IDENTIFY_CONCURRENCY: usize = 16;
/// Finding of the opt-in SNMP check; stays open while the check is off.
const SNMP_PUBLIC_RULE_ID: &str = "snmp-default-community";
/// The same for the opt-in anonymous FTP check.
const FTP_ANONYMOUS_RULE_ID: &str = "ftp-anonymous";
/// Addresses named in one audit entry at most.
const MAX_AUDITED_HOSTS: usize = 50;
/// Extra UDP attempts after a timeout (datagrams get lost).
const UDP_RETRIES: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PortScanOptions {
    pub profile: PortProfile,
    /// Only scan addresses found by the last device discovery (if any of
    /// them lie in the range); otherwise every address of the range.
    pub known_hosts_only: bool,
    /// Read banners, try HTTP and TLS on open ports.
    pub identify: bool,
    pub concurrency: u32,
    pub rate_per_second: u32,
    pub timeout_ms: u32,
    /// TCP connect (default) or SYN scan (extended mode).
    #[serde(default)]
    pub technique: ScanTechnique,
    /// Also ask the known UDP services (DNS, NTP, SNMP, …) on every host.
    #[serde(default)]
    pub udp: bool,
}

impl Default for PortScanOptions {
    fn default() -> Self {
        Self {
            profile: PortProfile::Common,
            known_hosts_only: true,
            identify: true,
            concurrency: limits::DEFAULT_PORT_CONCURRENCY,
            rate_per_second: limits::DEFAULT_PORT_RATE_PER_SECOND,
            timeout_ms: limits::DEFAULT_PORT_TIMEOUT_MS,
            technique: ScanTechnique::Connect,
            udp: false,
        }
    }
}

impl PortScanOptions {
    pub fn validate(&self) -> Result<Vec<u16>, ScopeError> {
        check_range("concurrency", self.concurrency, &limits::PORT_CONCURRENCY)?;
        check_range(
            "ratePerSecond",
            self.rate_per_second,
            &limits::PORT_RATE_PER_SECOND,
        )?;
        check_range("timeoutMs", self.timeout_ms, &limits::PORT_TIMEOUT_MS)?;
        self.profile.ports()
    }

    /// UDP ports asked (none unless `udp`).
    pub fn udp_ports(&self) -> Vec<u16> {
        if self.udp {
            udp::udp_ports()
        } else {
            Vec::new()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum PortScanPhase {
    Connect,
    Identify,
    /// Known UDP services are asked.
    Udp,
    Saving,
    /// Security rules are applied to the results.
    Evaluating,
    /// Known vulnerabilities (CVE) are looked up for identified versions.
    Vulnerabilities,
}

#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum PortScanEvent {
    #[serde(rename_all = "camelCase")]
    Started {
        scan_id: u32,
        target: String,
        hosts: u32,
        ports: u32,
    },
    /// SYN scan requested, but these addresses were connect-scanned
    /// (loopback, own address, VPN tunnel or another interface).
    #[serde(rename_all = "camelCase")]
    TechniqueFallback { hosts: u32 },
    #[serde(rename_all = "camelCase")]
    Progress {
        phase: PortScanPhase,
        done: u32,
        total: u32,
    },
    /// An open port was found or identified (replace by ip+port).
    #[serde(rename_all = "camelCase")]
    Port { service: Box<PortService> },
    /// Security checks done (see the Findings screen for details).
    #[serde(rename_all = "camelCase")]
    Findings {
        scan_id: u32,
        /// New or confirmed findings of this scan.
        open_findings: u32,
        highest_severity: Option<Severity>,
    },
    #[serde(rename_all = "camelCase")]
    Finished {
        scan_id: u32,
        open_ports: u32,
        cancelled: bool,
    },
    #[serde(rename_all = "camelCase")]
    Failed { error: ErrorPayload },
}

#[derive(Debug, Clone, PartialEq)]
pub struct PortScanSummary {
    pub scan_id: u32,
    pub services: Vec<PortService>,
    /// Findings of this scan as stored (with ids and status).
    pub findings: Vec<Finding>,
    pub cancelled: bool,
}

/// Addresses to scan: known hosts inside the range when requested and
/// available, otherwise the whole range.
pub async fn select_hosts(
    target: &ScanTarget,
    known_hosts_only: bool,
    store: &Store,
) -> Result<Vec<Ipv4Addr>, CoreError> {
    if known_hosts_only {
        let mut known: Vec<Ipv4Addr> = store
            .last_discovery_ips()
            .await?
            .iter()
            .filter_map(|ip| ip.parse().ok())
            .filter(|ip: &Ipv4Addr| target.contains(IpAddr::V4(*ip)))
            .collect();
        if !known.is_empty() {
            known.sort();
            known.dedup();
            return Ok(known);
        }
    }
    Ok(target.addresses().collect())
}

/// Validate (scope guard + limits), audit a confirmed public scan, then scan.
/// With `cve`, identified software versions are matched against known
/// vulnerabilities (NVD + KEV, offline cache). A SYN scan uses the system's
/// packet capture (see [`scan_ports_with`]).
pub async fn scan_ports(
    target_text: &str,
    options: &PortScanOptions,
    public_confirmed: bool,
    store: &Store,
    cve: Option<&CveConfig>,
    cancel: &CancellationToken,
    emit: impl FnMut(PortScanEvent) + Send,
) -> Result<PortScanSummary, CoreError> {
    scan_ports_with(
        target_text,
        options,
        public_confirmed,
        store,
        cve,
        &RawEnv::system(),
        cancel,
        emit,
    )
    .await
}

/// Everything a SYN scan prepared before the scan is recorded.
struct SynRun {
    plan: SynPlan,
    info: LinkInfo,
    link: Link,
    key: SynKey,
}

/// [`scan_ports`] with an explicit raw-packet environment (tests).
#[allow(clippy::too_many_arguments)]
pub async fn scan_ports_with(
    target_text: &str,
    options: &PortScanOptions,
    public_confirmed: bool,
    store: &Store,
    cve: Option<&CveConfig>,
    raw: &RawEnv,
    cancel: &CancellationToken,
    mut emit: impl FnMut(PortScanEvent) + Send,
) -> Result<PortScanSummary, CoreError> {
    let target = ScanTarget::parse(target_text)?;
    let ports = options.validate()?;
    let decision = ScopeGuard::new().check_scan(&target, public_confirmed)?;

    let hosts = select_hosts(&target, options.known_hosts_only, store).await?;
    let udp_ports = options.udp_ports();
    let probes = hosts.len() as u64 * (ports.len() + udp_ports.len()) as u64;
    if probes > limits::MAX_PORT_PROBES {
        return Err(ScopeError::TooManyProbes {
            probes,
            max: limits::MAX_PORT_PROBES,
        }
        .into());
    }
    if decision == ScopeDecision::PublicConfirmed {
        store
            .audit(
                "confirm_public_port_scan",
                &target.to_string(),
                Some("user confirmed authorization to scan public addresses"),
            )
            .await?;
    }

    // SYN scan: choose the link and open it before anything is recorded,
    // so a missing Npcap fails without a failed scan in the history.
    let mut fallback = 0;
    let syn_run = if options.technique == ScanTechnique::Syn {
        let interfaces = raw.interfaces().await?;
        let plan = syn::plan(&hosts, &interfaces);
        fallback = plan.fallback_hosts.len();
        match plan.link.clone() {
            Some(info) => {
                let key = SynKey::new();
                let filter = syn::capture_filter(&info, key.source_port());
                let link = open_link(raw.opener.clone(), &info, &filter).await?;
                Some(SynRun {
                    plan,
                    info,
                    link,
                    key,
                })
            }
            None => None,
        }
    } else {
        None
    };
    let mode = if syn_run.is_some() {
        PrivilegeMode::Extended
    } else {
        PrivilegeMode::Standard
    };

    let options_json = serde_json::to_string(options).unwrap_or_default();
    let scan_id = store
        .begin_scan(
            PORT_SCAN_KIND,
            &target.to_string(),
            mode.as_str(),
            &options_json,
        )
        .await?;
    emit(PortScanEvent::Started {
        scan_id,
        target: target.to_string(),
        hosts: u32::try_from(hosts.len()).unwrap_or(u32::MAX),
        ports: u32::try_from(ports.len()).unwrap_or(u32::MAX),
    });
    if fallback > 0 {
        emit(PortScanEvent::TechniqueFallback {
            hosts: u32::try_from(fallback).unwrap_or(u32::MAX),
        });
    }

    let phases = match run_phases(&hosts, &ports, options, syn_run, cancel, &mut emit).await {
        Ok((mut services, os_guesses, cancelled)) => {
            let target = target.to_string();
            invasive_checks(store, &target, options, &mut services, cancel, &mut emit)
                .await
                .map(|unchecked| {
                    let cancelled = cancelled || cancel.is_cancelled();
                    (services, os_guesses, unchecked, cancelled)
                })
        }
        Err(err) => Err(err),
    };
    match phases {
        Ok((services, os_guesses, unchecked_rules, cancelled)) => {
            emit(PortScanEvent::Progress {
                phase: PortScanPhase::Saving,
                done: 0,
                total: u32::try_from(services.len()).unwrap_or(u32::MAX),
            });
            for service in &services {
                store.save_service(scan_id, service).await?;
            }
            for (ip, guess) in &os_guesses {
                store.save_os_guess(scan_id, &ip.to_string(), guess).await?;
            }
            emit(PortScanEvent::Progress {
                phase: PortScanPhase::Evaluating,
                done: 0,
                total: 1,
            });
            let mut evaluated = security::evaluate(&services, &EvalContext::now());
            // CVE lookup needs identified versions; it never fails the scan.
            let mut cve_complete = false;
            if let Some(config) = cve
                && options.identify
            {
                let outcome =
                    cve::lookup(&services, store, config, false, cancel, |done, total| {
                        emit(PortScanEvent::Progress {
                            phase: PortScanPhase::Vulnerabilities,
                            done,
                            total,
                        });
                    })
                    .await?;
                evaluated.extend(outcome.findings);
                security::sort_findings(&mut evaluated);
                cve_complete = outcome.complete;
            }
            let host_list: Vec<String> = hosts.iter().map(ToString::to_string).collect();
            // Only a finished scan that identified services may mark missing
            // findings resolved; CVE findings only if every product was checked.
            // UPnP findings come from the router check, never from here.
            let mut keep_rules = crate::upnp_igd::assess::RULE_IDS.to_vec();
            if !cve_complete {
                keep_rules.push(cve::CVE_RULE_ID);
            }
            keep_rules.extend(unchecked_rules);
            let coverage = (!cancelled && options.identify).then_some(ScanCoverage {
                hosts: Some(&host_list),
                ports: Some(&ports),
                udp_ports: Some(&udp_ports),
                keep_rules: &keep_rules,
                only_rules: None,
            });
            let findings = store.save_findings(scan_id, &evaluated, coverage).await?;
            let open: Vec<&Finding> = findings.iter().filter(|f| f.status.is_open()).collect();
            emit(PortScanEvent::Findings {
                scan_id,
                open_findings: u32::try_from(open.len()).unwrap_or(u32::MAX),
                highest_severity: open.iter().map(|f| f.severity).max(),
            });
            let status = if cancelled {
                ScanStatus::Cancelled
            } else {
                // Only a complete scan can tell later what is gone.
                let record = ScanCoverageRecord {
                    hosts: host_list.clone(),
                    ports: format_port_ranges(&ports),
                    udp_ports: format_port_ranges(&udp_ports),
                    findings: options.identify,
                    keep_rules: keep_rules.iter().map(|r| (*r).to_owned()).collect(),
                };
                store.set_scan_coverage(scan_id, &record).await?;
                ScanStatus::Completed
            };
            store.finish_scan(scan_id, status).await?;
            emit(PortScanEvent::Finished {
                scan_id,
                open_ports: u32::try_from(services.len()).unwrap_or(u32::MAX),
                cancelled,
            });
            Ok(PortScanSummary {
                scan_id,
                services,
                findings,
                cancelled,
            })
        }
        Err(err) => {
            let _ = store.finish_scan(scan_id, ScanStatus::Failed).await;
            Err(err)
        }
    }
}

async fn run_phases(
    hosts: &[Ipv4Addr],
    ports: &[u16],
    options: &PortScanOptions,
    syn_run: Option<SynRun>,
    cancel: &CancellationToken,
    emit: &mut (impl FnMut(PortScanEvent) + Send),
) -> Result<(Vec<PortService>, Vec<(Ipv4Addr, OsGuess)>, bool), CoreError> {
    let total = u32::try_from(hosts.len() * ports.len()).unwrap_or(u32::MAX);
    let progress_every = (total / 200).max(1);
    let mut services: Vec<PortService> = Vec::new();
    // First SYN-ACK of every host: passive hints for the OS guess.
    let mut os_guesses: Vec<(Ipv4Addr, OsGuess)> = Vec::new();

    // SYN scan for the hosts on the raw link; the rest is connect-scanned.
    let mut done_before: u32 = 0;
    let mut cancelled = false;
    let connect_hosts: Vec<Ipv4Addr> = match syn_run {
        Some(run) => {
            let raw_probes =
                u32::try_from(run.plan.raw_hosts.len() * ports.len()).unwrap_or(u32::MAX);
            let shared = Mutex::new((&mut services, &mut *emit, &mut os_guesses));
            cancelled = syn::syn_scan(
                run.link,
                &run.info,
                &run.key,
                &run.plan.raw_hosts,
                ports,
                SynOptions {
                    rate_per_second: options.rate_per_second,
                    timeout: Duration::from_millis(u64::from(options.timeout_ms)),
                },
                cancel,
                |hit| {
                    if hit.state != PortState::Open {
                        return;
                    }
                    if let Ok(mut guard) = shared.lock() {
                        let (services, emit, guesses) = &mut *guard;
                        if let IpAddr::V4(ip) = hit.addr.ip()
                            && !guesses.iter().any(|(seen, _)| *seen == ip)
                        {
                            guesses.push((ip, os_guess::guess(hit.ttl, hit.window, &hit.options)));
                        }
                        let service = PortService::open(
                            &hit.addr.ip().to_string(),
                            hit.addr.port(),
                            duration_ms(hit.rtt),
                        );
                        emit(PortScanEvent::Port {
                            service: Box::new(service.clone()),
                        });
                        services.push(service);
                    }
                },
                |done| {
                    let done = u32::try_from(done).unwrap_or(u32::MAX);
                    if (done % progress_every == 0 || done == raw_probes)
                        && let Ok(mut guard) = shared.lock()
                    {
                        (guard.1)(PortScanEvent::Progress {
                            phase: PortScanPhase::Connect,
                            done,
                            total,
                        });
                    }
                },
            )
            .await?;
            done_before = raw_probes;
            run.plan.fallback_hosts
        }
        None => hosts.to_vec(),
    };

    if !cancelled && !connect_hosts.is_empty() {
        cancelled = connect_phase(
            &connect_hosts,
            ports,
            options,
            done_before,
            total,
            progress_every,
            &mut services,
            cancel,
            emit,
        )
        .await?;
    }
    let (mut services, mut cancelled) =
        identify_phase(services, options, cancelled, cancel, emit).await?;
    if options.udp && !cancelled {
        cancelled = udp_phase(hosts, udp::PROBES, options, &mut services, cancel, emit).await?;
        sort_services(&mut services);
    }
    Ok((services, os_guesses, cancelled))
}

/// Ask every known UDP service on every host; only answering services are
/// added (silence proves nothing over UDP).
async fn udp_phase(
    hosts: &[Ipv4Addr],
    probes: &'static [udp::UdpProbe],
    options: &PortScanOptions,
    services: &mut Vec<PortService>,
    cancel: &CancellationToken,
    emit: &mut (impl FnMut(PortScanEvent) + Send),
) -> Result<bool, CoreError> {
    let total = u32::try_from(hosts.len() * probes.len()).unwrap_or(u32::MAX);
    emit(PortScanEvent::Progress {
        phase: PortScanPhase::Udp,
        done: 0,
        total,
    });
    // Port-major order, like the TCP phase.
    let owned_hosts = hosts.to_vec();
    let targets = (0..owned_hosts.len() * probes.len()).filter_map(move |i| {
        let ip = owned_hosts[i % owned_hosts.len()];
        let probe = probes.get(i / owned_hosts.len())?;
        Some((SocketAddr::new(IpAddr::V4(ip), probe.port), probe))
    });
    let udp_options = UdpOptions {
        concurrency: options.concurrency,
        rate_per_second: options.rate_per_second,
        timeout: Duration::from_millis(u64::from(options.timeout_ms)),
        retries: UDP_RETRIES,
    };
    let progress_every = (total / 100).max(1);
    let cancelled = udp::udp_scan(targets, udp_options, cancel, |result, done| {
        if let Some(service) = PortService::from_udp(&result) {
            emit(PortScanEvent::Port {
                service: Box::new(service.clone()),
            });
            services.push(service);
        }
        let done = u32::try_from(done).unwrap_or(u32::MAX);
        if done % progress_every == 0 || done == total {
            emit(PortScanEvent::Progress {
                phase: PortScanPhase::Udp,
                done,
                total,
            });
        }
    })
    .await?;
    Ok(cancelled)
}

/// Run the opt-in invasive checks. Returns the rules whose check is off or
/// did not finish: their findings must stay open.
async fn invasive_checks(
    store: &Store,
    target: &str,
    options: &PortScanOptions,
    services: &mut [PortService],
    cancel: &CancellationToken,
    emit: &mut (impl FnMut(PortScanEvent) + Send),
) -> Result<Vec<&'static str>, CoreError> {
    let mut unchecked = Vec::new();
    if !snmp_public_check(store, target, options, services, cancel, emit).await? {
        unchecked.push(SNMP_PUBLIC_RULE_ID);
    }
    if !ftp_anonymous_check(store, target, options, services, cancel, emit).await? {
        unchecked.push(FTP_ANONYMOUS_RULE_ID);
    }
    Ok(unchecked)
}

/// Record which addresses an invasive check is about to be used on.
async fn audit_invasive_use(
    store: &Store,
    action: &str,
    target: &str,
    addresses: &[String],
) -> Result<(), CoreError> {
    let mut asked = addresses
        .iter()
        .take(MAX_AUDITED_HOSTS)
        .cloned()
        .collect::<Vec<_>>();
    if addresses.len() > MAX_AUDITED_HOSTS {
        asked.push(format!("+{} more", addresses.len() - MAX_AUDITED_HOSTS));
    }
    store.audit(action, target, Some(&asked.join(", "))).await?;
    Ok(())
}

/// Opt-in invasive check: one `anonymous` sign-in on every FTP server that
/// greeted us. The setting is read from the database and the use is audited
/// first, as for [`snmp_public_check`]. Returns `false` when the check is off,
/// did not finish or a server gave no clear answer.
async fn ftp_anonymous_check(
    store: &Store,
    target: &str,
    options: &PortScanOptions,
    services: &mut [PortService],
    cancel: &CancellationToken,
    emit: &mut (impl FnMut(PortScanEvent) + Send),
) -> Result<bool, CoreError> {
    if !options.identify || cancel.is_cancelled() || !store.invasive_checks().await?.ftp_anonymous {
        return Ok(false);
    }
    let servers: Vec<(usize, SocketAddr, bool)> = services
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.protocol == "tcp" && s.service.name.as_deref() == Some("ftp") && s.banner.is_some()
        })
        .filter_map(|(i, s)| {
            let addr = SocketAddr::new(s.ip.parse().ok()?, s.port);
            Some((i, addr, s.starttls.as_ref().is_some_and(|t| t.offered)))
        })
        .collect();
    if servers.is_empty() {
        return Ok(true);
    }
    let asked: Vec<String> = servers.iter().map(|(_, a, _)| a.to_string()).collect();
    audit_invasive_use(store, "invasive_check.ftp_anonymous", target, &asked).await?;

    let timeout = Duration::from_millis(u64::from(options.timeout_ms));
    let mut all_clear = true;
    let cancelled =
        connect::paced_scan(
            servers,
            options.concurrency,
            options.rate_per_second,
            cancel,
            move |(index, addr, tls)| async move {
                (index, ftp::anonymous_login(addr, tls, timeout).await)
            },
            |(index, answer): (usize, Option<bool>), _done| {
                let (Some(anonymous), Some(service)) = (answer, services.get_mut(index)) else {
                    all_clear = false;
                    return;
                };
                service.ftp = Some(FtpInfo { anonymous });
                emit(PortScanEvent::Port {
                    service: Box::new(service.clone()),
                });
            },
        )
        .await?;
    Ok(!cancelled && all_clear)
}

/// Opt-in invasive check: try the default community `public` on devices
/// whose SNMP service already answered. The user's setting is read here,
/// from the database, so no caller can request the check for one scan. The
/// use is audited before anything is sent. Returns `false` when the check is
/// off or did not finish.
async fn snmp_public_check(
    store: &Store,
    target: &str,
    options: &PortScanOptions,
    services: &mut [PortService],
    cancel: &CancellationToken,
    emit: &mut (impl FnMut(PortScanEvent) + Send),
) -> Result<bool, CoreError> {
    if !options.udp || cancel.is_cancelled() || !store.invasive_checks().await?.snmp_public {
        return Ok(false);
    }
    let agents: Vec<(usize, SocketAddr)> = services
        .iter()
        .enumerate()
        .filter(|(_, s)| s.protocol == "udp" && s.service.name.as_deref() == Some("snmp"))
        .filter_map(|(i, s)| Some((i, SocketAddr::new(s.ip.parse().ok()?, s.port))))
        .collect();
    if agents.is_empty() {
        return Ok(true);
    }
    let asked: Vec<String> = agents.iter().map(|(_, a)| a.ip().to_string()).collect();
    audit_invasive_use(store, "invasive_check.snmp_public", target, &asked).await?;

    let timeout = Duration::from_millis(u64::from(options.timeout_ms));
    let cancelled = connect::paced_scan(
        agents,
        options.concurrency,
        options.rate_per_second,
        cancel,
        move |(index, addr)| async move { (index, udp::snmp_public(addr, timeout).await) },
        |(index, answer): (usize, Option<UdpInfo>), _done| {
            let Some(service) = services.get_mut(index) else {
                return;
            };
            let info = service.udp.get_or_insert_default();
            info.snmp_public = Some(answer.is_some());
            if let Some(answer) = answer {
                info.facts.extend(answer.facts);
            }
            emit(PortScanEvent::Port {
                service: Box::new(service.clone()),
            });
        },
    )
    .await?;
    Ok(!cancelled)
}

/// By address, then port, TCP before UDP.
fn sort_services(services: &mut [PortService]) {
    services.sort_by(|a, b| {
        let ip = |s: &PortService| s.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX);
        (ip(a), a.port, &a.protocol).cmp(&(ip(b), b.port, &b.protocol))
    });
}

/// TCP connect scan of `hosts` × `ports`; progress continues after
/// `done_before` probes of an earlier SYN phase.
#[allow(clippy::too_many_arguments)]
async fn connect_phase(
    hosts: &[Ipv4Addr],
    ports: &[u16],
    options: &PortScanOptions,
    done_before: u32,
    total: u32,
    progress_every: u32,
    services: &mut Vec<PortService>,
    cancel: &CancellationToken,
    emit: &mut (impl FnMut(PortScanEvent) + Send),
) -> Result<bool, CoreError> {
    // Port-major order spreads the load over hosts instead of hammering one.
    // Built from an index over owned copies: nested borrowing closures here
    // would make the future fail the `Send` check (higher-ranked lifetimes).
    let (owned_hosts, owned_ports) = (hosts.to_vec(), ports.to_vec());
    let targets = (0..owned_hosts.len() * owned_ports.len()).map(move |i| {
        let ip = owned_hosts[i % owned_hosts.len()];
        let port = owned_ports[i / owned_hosts.len()];
        SocketAddr::new(IpAddr::V4(ip), port)
    });
    let connect_opts = ConnectOptions {
        concurrency: options.concurrency,
        rate_per_second: options.rate_per_second,
        timeout: Duration::from_millis(u64::from(options.timeout_ms)),
    };

    let cancelled = connect::connect_scan(targets, connect_opts, cancel, |result, done| {
        if result.state == PortState::Open {
            let service = PortService::open(
                &result.addr.ip().to_string(),
                result.addr.port(),
                duration_ms(result.rtt),
            );
            emit(PortScanEvent::Port {
                service: Box::new(service.clone()),
            });
            services.push(service);
        }
        let done = done_before.saturating_add(u32::try_from(done).unwrap_or(u32::MAX));
        if done % progress_every == 0 || done == total {
            emit(PortScanEvent::Progress {
                phase: PortScanPhase::Connect,
                done,
                total,
            });
        }
    })
    .await?;
    Ok(cancelled)
}

/// Read banners, HTTP and TLS on the open ports (unless cancelled), then
/// sort the services by address and port.
async fn identify_phase(
    mut services: Vec<PortService>,
    options: &PortScanOptions,
    cancelled: bool,
    cancel: &CancellationToken,
    emit: &mut (impl FnMut(PortScanEvent) + Send),
) -> Result<(Vec<PortService>, bool), CoreError> {
    let mut cancelled = cancelled;
    if options.identify && !cancelled && !services.is_empty() {
        let total = u32::try_from(services.len()).unwrap_or(u32::MAX);
        emit(PortScanEvent::Progress {
            phase: PortScanPhase::Identify,
            done: 0,
            total,
        });
        let config = ProbeConfig::default();
        let inputs: Vec<(usize, SocketAddr)> = services
            .iter()
            .enumerate()
            .filter_map(|(index, s)| Some((index, SocketAddr::new(s.ip.parse().ok()?, s.port))))
            .collect();
        let mut pending = stream::iter(inputs)
            .map(|(index, addr)| {
                let config = config.clone();
                async move { (index, probe::probe(addr, &config).await) }
            })
            .buffer_unordered(IDENTIFY_CONCURRENCY);
        let mut done = 0;
        loop {
            let next = tokio::select! {
                biased;
                () = cancel.cancelled() => { cancelled = true; break; }
                next = pending.next() => next,
            };
            let Some((index, result)) = next else { break };
            if let Some(service) = services.get_mut(index) {
                service.apply(result);
                emit(PortScanEvent::Port {
                    service: Box::new(service.clone()),
                });
            }
            done += 1;
            emit(PortScanEvent::Progress {
                phase: PortScanPhase::Identify,
                done,
                total,
            });
        }
    }

    sort_services(&mut services);
    Ok((services, cancelled || cancel.is_cancelled()))
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::*;
    use crate::portscan::rules::Confidence;

    async fn ssh_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6p1\r\n").await;
            }
        });
        port
    }

    fn options(ports: String) -> PortScanOptions {
        PortScanOptions {
            profile: PortProfile::Custom { ports },
            known_hosts_only: false,
            identify: true,
            concurrency: 32,
            rate_per_second: 1_000,
            timeout_ms: 1_000,
            technique: ScanTechnique::Connect,
            udp: false,
        }
    }

    #[tokio::test]
    async fn scans_identifies_and_saves() {
        let store = Store::in_memory().await.unwrap();
        let port = ssh_server().await;
        let mut events = Vec::new();
        let summary = scan_ports(
            "127.0.0.1",
            &options(port.to_string()),
            false,
            &store,
            None,
            &CancellationToken::new(),
            |e| events.push(e),
        )
        .await
        .unwrap();

        assert_eq!(summary.services.len(), 1);
        let ssh = &summary.services[0];
        assert_eq!(ssh.port, port);
        assert_eq!(ssh.service.product.as_deref(), Some("OpenSSH"));
        assert_eq!(ssh.service.confidence, Confidence::High);
        assert!(matches!(
            events.first(),
            Some(PortScanEvent::Started {
                hosts: 1,
                ports: 1,
                ..
            })
        ));
        assert!(matches!(
            events.last(),
            Some(PortScanEvent::Finished {
                open_ports: 1,
                cancelled: false,
                ..
            })
        ));

        let saved = store.scan_services(summary.scan_id).await.unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].service.version.as_deref(), Some("9.6p1"));
        let last = store.last_scan(PORT_SCAN_KIND).await.unwrap().unwrap();
        assert_eq!(last.status, ScanStatus::Completed);
        // A lone SSH server is not a finding.
        assert!(summary.findings.is_empty());
        assert!(events.iter().any(|e| matches!(
            e,
            PortScanEvent::Findings {
                open_findings: 0,
                highest_severity: None,
                ..
            }
        )));
    }

    /// A DNS server on 127.0.0.1 that answers every query (no records,
    /// recursion not offered).
    async fn dns_server() -> u16 {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let mut answer = buf[..len].to_vec();
                answer[2] |= 0x80; // response
                let _ = socket.send_to(&answer, peer).await;
            }
        });
        port
    }

    fn leaked_probe(port: u16) -> &'static [udp::UdpProbe] {
        let dns = udp::probe_for(53).unwrap();
        let closed = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        Box::leak(Box::new([
            udp::UdpProbe {
                port,
                service: "dns",
                exchanges: dns.exchanges,
            },
            udp::UdpProbe {
                port: closed,
                service: "dns",
                exchanges: dns.exchanges,
            },
        ]))
    }

    #[tokio::test]
    async fn udp_phase_adds_answering_services_only() {
        let port = dns_server().await;
        let probes = leaked_probe(port);
        let options = PortScanOptions {
            udp: true,
            timeout_ms: 300,
            ..options(String::new())
        };
        let mut services = vec![PortService::open("127.0.0.1", port, 1.0)];
        let mut events = Vec::new();
        let cancelled = udp_phase(
            &[Ipv4Addr::LOCALHOST],
            probes,
            &options,
            &mut services,
            &CancellationToken::new(),
            &mut |e| events.push(e),
        )
        .await
        .unwrap();
        assert!(!cancelled);
        sort_services(&mut services);
        let found: Vec<_> = services
            .iter()
            .map(|s| (s.port, s.protocol.as_str()))
            .collect();
        // The TCP service on the same number stays separate, TCP first.
        assert_eq!(found, [(port, "tcp"), (port, "udp")]);
        let dns = &services[1];
        assert_eq!(dns.service.name.as_deref(), Some("dns"));
        assert_eq!(dns.udp.as_ref().unwrap().dns_recursion, Some(false));
        assert!(events.iter().any(|e| matches!(
            e,
            PortScanEvent::Progress {
                phase: PortScanPhase::Udp,
                done: 2,
                total: 2
            }
        )));
    }

    #[tokio::test]
    async fn udp_scan_records_its_coverage() {
        let store = Store::in_memory().await.unwrap();
        let options = PortScanOptions {
            udp: true,
            timeout_ms: 200,
            ..options(String::from("1"))
        };
        assert!(options.validate().is_ok());
        let summary = scan_ports(
            "127.0.0.1",
            &options,
            false,
            &store,
            None,
            &CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();
        let (stored, coverage) = store.scan_meta(summary.scan_id).await.unwrap();
        assert!(stored.contains("\"udp\":true"));
        let coverage: ScanCoverageRecord = serde_json::from_str(&coverage.unwrap()).unwrap();
        assert_eq!(coverage.ports, "1");
        assert_eq!(coverage.udp_ports, format_port_ranges(&udp::udp_ports()));
        assert!(
            summary
                .services
                .iter()
                .all(|s| s.protocol == "udp" || s.port == 1)
        );
    }

    /// SNMP agent on 127.0.0.1 that counts requests; answers if `accepts`.
    async fn snmp_agent(accepts: bool) -> (u16, std::sync::Arc<std::sync::atomic::AtomicU32>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counter = seen.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if accepts {
                    let answer = udp::probe_tests::public_answer(&buf[..len]);
                    let _ = socket.send_to(&answer, peer).await;
                }
            }
        });
        (port, seen)
    }

    /// Run the check against one SNMP service; (ran, service, requests seen).
    async fn check_public(
        store: &Store,
        options: &PortScanOptions,
        accepts: bool,
    ) -> (bool, PortService, u32) {
        let (port, seen) = snmp_agent(accepts).await;
        let mut service = PortService::open("127.0.0.1", port, 1.0);
        service.protocol = "udp".into();
        service.service.name = Some("snmp".into());
        service.udp = Some(UdpInfo::default());
        // Same port over TCP: must not be asked.
        let mut services = vec![PortService::open("127.0.0.1", port, 1.0), service];
        let ran = snmp_public_check(
            store,
            "127.0.0.1",
            options,
            &mut services,
            &CancellationToken::new(),
            &mut |_| {},
        )
        .await
        .unwrap();
        // Late datagrams would still be counted.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let requests = seen.load(std::sync::atomic::Ordering::SeqCst);
        (ran, services.remove(1), requests)
    }

    fn udp_options() -> PortScanOptions {
        PortScanOptions {
            udp: true,
            timeout_ms: 300,
            ..options(String::from("1"))
        }
    }

    #[tokio::test]
    async fn snmp_public_is_never_sent_unless_switched_on() {
        let store = Store::in_memory().await.unwrap();
        let (ran, service, requests) = check_public(&store, &udp_options(), true).await;
        assert!(!ran);
        assert_eq!(requests, 0);
        assert_eq!(service.udp.unwrap().snmp_public, None);
        assert!(store.audit_entries(10).await.unwrap().is_empty());

        // Switched on, but the scan does not include UDP.
        let on = crate::store::InvasiveChecks {
            snmp_public: true,
            ftp_anonymous: false,
        };
        store.set_invasive_checks(on).await.unwrap();
        let tcp_only = PortScanOptions {
            udp: false,
            ..udp_options()
        };
        let (ran, _, requests) = check_public(&store, &tcp_only, true).await;
        assert!(!ran);
        assert_eq!(requests, 0);
    }

    #[tokio::test]
    async fn snmp_public_sends_one_audited_request() {
        let store = Store::in_memory().await.unwrap();
        let on = crate::store::InvasiveChecks {
            snmp_public: true,
            ftp_anonymous: false,
        };
        store.set_invasive_checks(on).await.unwrap();

        let (ran, service, requests) = check_public(&store, &udp_options(), true).await;
        assert!(ran);
        assert_eq!(requests, 1);
        let info = service.udp.unwrap();
        assert_eq!(info.snmp_public, Some(true));
        assert_eq!(info.facts[0].value, "Test switch");
        let audit = &store.audit_entries(1).await.unwrap()[0];
        assert_eq!(audit.action, "invasive_check.snmp_public");
        assert_eq!(audit.details.as_deref(), Some("127.0.0.1"));

        // No answer: one request all the same, never a second try.
        let (ran, service, requests) = check_public(&store, &udp_options(), false).await;
        assert!(ran);
        assert_eq!(requests, 1);
        assert_eq!(service.udp.unwrap().snmp_public, Some(false));
    }

    #[tokio::test]
    async fn snmp_public_finding_survives_scans_without_the_check() {
        let store = Store::in_memory().await.unwrap();
        for enabled in [false, true] {
            store
                .set_invasive_checks(crate::store::InvasiveChecks {
                    snmp_public: enabled,
                    ftp_anonymous: false,
                })
                .await
                .unwrap();
            let summary = scan_ports(
                "127.0.0.1",
                &udp_options(),
                false,
                &store,
                None,
                &CancellationToken::new(),
                |_| {},
            )
            .await
            .unwrap();
            let (_, coverage) = store.scan_meta(summary.scan_id).await.unwrap();
            let coverage: ScanCoverageRecord = serde_json::from_str(&coverage.unwrap()).unwrap();
            let kept = coverage.keep_rules.iter().any(|r| r == SNMP_PUBLIC_RULE_ID);
            assert_eq!(kept, !enabled);
            assert!(
                crate::security::SECURITY_RULES
                    .get(SNMP_PUBLIC_RULE_ID)
                    .is_some()
            );
        }
    }

    /// FTP server that lets `anonymous` in (or gives no clear answer) and
    /// counts the sign-in attempts.
    async fn ftp_server(
        answer: &'static str,
    ) -> (u16, std::sync::Arc<std::sync::atomic::AtomicU32>) {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counter = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let _ = s.write_all(b"220 Test FTP\r\n").await;
                    let mut s = BufReader::new(s);
                    let mut line = String::new();
                    while s.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                        let reply = if line.starts_with("USER") {
                            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            answer
                        } else {
                            "500 no\r\n"
                        };
                        let _ = s.get_mut().write_all(reply.as_bytes()).await;
                        line.clear();
                    }
                });
            }
        });
        (port, seen)
    }

    #[tokio::test]
    async fn anonymous_ftp_is_tried_once_and_only_when_switched_on() {
        let attempts =
            |seen: &std::sync::atomic::AtomicU32| seen.swap(0, std::sync::atomic::Ordering::SeqCst);
        let store = Store::in_memory().await.unwrap();
        let (port, seen) = ftp_server("230 welcome\r\n").await;
        let scan = async |port: u16| {
            scan_ports(
                "127.0.0.1",
                &options(port.to_string()),
                false,
                &store,
                None,
                &CancellationToken::new(),
                |_| {},
            )
            .await
            .unwrap()
        };
        let found = |summary: &PortScanSummary| {
            summary
                .findings
                .iter()
                .any(|f| f.rule_id == FTP_ANONYMOUS_RULE_ID)
        };

        // Off by default: identified as FTP, but no sign-in.
        let summary = scan(port).await;
        assert_eq!(summary.services[0].service.name.as_deref(), Some("ftp"));
        assert_eq!(summary.services[0].ftp, None);
        assert_eq!(attempts(&seen), 0);
        assert!(store.audit_entries(10).await.unwrap().is_empty());

        let on = crate::store::InvasiveChecks {
            snmp_public: false,
            ftp_anonymous: true,
        };
        store.set_invasive_checks(on).await.unwrap();
        let summary = scan(port).await;
        assert_eq!(summary.services[0].ftp, Some(FtpInfo { anonymous: true }));
        assert_eq!(attempts(&seen), 1);
        assert!(found(&summary));
        let audit = &store.audit_entries(1).await.unwrap()[0];
        assert_eq!(audit.action, "invasive_check.ftp_anonymous");
        assert_eq!(audit.details, Some(format!("127.0.0.1:{port}")));

        // Without identified services nothing is tried either.
        let blind = PortScanOptions {
            identify: false,
            ..options(port.to_string())
        };
        let mut services = summary.services.clone();
        let cancel = CancellationToken::new();
        let ran =
            ftp_anonymous_check(&store, "x", &blind, &mut services, &cancel, &mut |_| {}).await;
        assert!(!ran.unwrap());
        assert_eq!(attempts(&seen), 0);

        // Switched off again: the finding stays open.
        store
            .set_invasive_checks(crate::store::InvasiveChecks::default())
            .await
            .unwrap();
        scan(port).await;
        assert_eq!(attempts(&seen), 0);
        let open = store.findings(false).await.unwrap();
        assert!(open.iter().any(|f| f.rule_id == FTP_ANONYMOUS_RULE_ID));
    }

    #[tokio::test]
    async fn unclear_anonymous_ftp_answer_keeps_the_finding() {
        let store = Store::in_memory().await.unwrap();
        let on = crate::store::InvasiveChecks {
            snmp_public: false,
            ftp_anonymous: true,
        };
        store.set_invasive_checks(on).await.unwrap();
        for (answer, clear) in [("421 busy\r\n", false), ("530 no\r\n", true)] {
            let (port, _) = ftp_server(answer).await;
            let mut service = PortService::open("127.0.0.1", port, 1.0);
            service.service.name = Some("ftp".into());
            service.banner = Some("220 Test FTP".into());
            let mut services = [service];
            let unchecked = invasive_checks(
                &store,
                "127.0.0.1",
                &options(port.to_string()),
                &mut services,
                &CancellationToken::new(),
                &mut |_| {},
            )
            .await
            .unwrap();
            assert_eq!(unchecked.contains(&FTP_ANONYMOUS_RULE_ID), !clear);
            assert_eq!(
                services[0].ftp,
                clear.then_some(FtpInfo { anonymous: false })
            );
        }
    }

    #[test]
    fn udp_probes_count_against_the_probe_limit() {
        let mut options = PortScanOptions::default();
        assert!(options.udp_ports().is_empty());
        options.udp = true;
        assert_eq!(options.udp_ports(), udp::udp_ports());
    }

    /// Server that greets like a Telnet daemon (IAC option negotiation).
    async fn telnet_like_server() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(&[0xff, 0xfd, 0x18, 0xff, 0xfd, 0x20]).await;
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn evaluates_findings_and_resolves_them_on_rescan() {
        let store = Store::in_memory().await.unwrap();
        let (port, server) = telnet_like_server().await;
        let cancel = CancellationToken::new();
        let opts = options(port.to_string());

        let summary = scan_ports("127.0.0.1", &opts, false, &store, None, &cancel, |_| {})
            .await
            .unwrap();
        let telnet: Vec<_> = summary
            .findings
            .iter()
            .filter(|f| f.rule_id == "telnet-open")
            .collect();
        assert_eq!(telnet.len(), 1, "{:?}", summary.findings);
        assert_eq!(telnet[0].port, Some(port));
        assert_eq!(telnet[0].status, crate::security::FindingStatus::New);
        assert_eq!(
            store.scan_findings(summary.scan_id).await.unwrap().len(),
            summary.findings.len()
        );

        // The service goes away; a complete re-scan of that port resolves it.
        server.abort();
        let _ = server.await;
        let rescan = scan_ports("127.0.0.1", &opts, false, &store, None, &cancel, |_| {})
            .await
            .unwrap();
        assert!(rescan.services.is_empty());
        assert!(store.findings(false).await.unwrap().is_empty());
        let all = store.findings(true).await.unwrap();
        assert!(
            all.iter()
                .all(|f| f.status == crate::security::FindingStatus::Resolved)
        );
    }

    #[tokio::test]
    async fn rejects_too_many_probes_and_public_ranges() {
        let store = Store::in_memory().await.unwrap();
        let cancel = CancellationToken::new();
        let big = PortScanOptions {
            profile: PortProfile::Custom {
                ports: "1-65535".into(),
            },
            known_hosts_only: false,
            ..Default::default()
        };
        let err = scan_ports("10.0.0.0/24", &big, false, &store, None, &cancel, |_| {})
            .await
            .unwrap_err();
        assert_eq!(err.code(), "scope.too_many_probes");

        let err = scan_ports(
            "8.8.8.8",
            &PortScanOptions::default(),
            false,
            &store,
            None,
            &cancel,
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "scope.requires_confirmation");

        let err = scan_ports(
            "127.0.0.1",
            &options("0".into()),
            false,
            &store,
            None,
            &cancel,
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "scope.invalid_ports");
        assert!(store.last_scan(PORT_SCAN_KIND).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn known_hosts_only_uses_last_discovery() {
        let store = Store::in_memory().await.unwrap();
        let target = ScanTarget::parse("192.168.1.0/24").unwrap();
        // No discovery yet: the whole range.
        assert_eq!(
            select_hosts(&target, true, &store).await.unwrap().len(),
            254
        );

        let d = store
            .begin_scan("discovery", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        for last in [1, 20] {
            store
                .save_host(
                    d,
                    &crate::discovery::Host::new(Ipv4Addr::new(192, 168, 1, last)),
                )
                .await
                .unwrap();
        }
        let hosts = select_hosts(&target, true, &store).await.unwrap();
        assert_eq!(
            hosts,
            vec![
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 20)
            ]
        );
        assert_eq!(
            select_hosts(&target, false, &store).await.unwrap().len(),
            254
        );
    }

    #[tokio::test]
    async fn cancelled_scan_is_saved_as_cancelled() {
        let store = Store::in_memory().await.unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let summary = scan_ports(
            "127.0.0.1",
            &options("1-1000".into()),
            false,
            &store,
            None,
            &cancel,
            |_| {},
        )
        .await
        .unwrap();
        assert!(summary.cancelled);
        let last = store.last_scan(PORT_SCAN_KIND).await.unwrap().unwrap();
        assert_eq!(last.status, ScanStatus::Cancelled);
    }

    fn syn_env(net: crate::rawnet::mock::MockNetwork) -> RawEnv {
        use crate::rawnet::route::tests::iface;
        RawEnv {
            opener: std::sync::Arc::new(net),
            interfaces: Some(vec![iface(
                "Ethernet",
                "192.168.1.10",
                24,
                Some("02:00:00:00:00:10"),
                Some("192.168.1.1"),
            )]),
        }
    }

    fn syn_options(ports: &str) -> PortScanOptions {
        PortScanOptions {
            identify: false,
            technique: ScanTechnique::Syn,
            timeout_ms: 200,
            ..options(ports.to_owned())
        }
    }

    #[tokio::test]
    async fn syn_scan_finds_open_ports_and_records_extended_mode() {
        let net = crate::portscan::syn::tests::lan_network(&["192.168.1.5"], &[22, 443], &[], 64);
        let store = Store::in_memory().await.unwrap();
        let mut events = Vec::new();
        let summary = scan_ports_with(
            "192.168.1.5",
            &syn_options("22,80,443"),
            false,
            &store,
            None,
            &syn_env(net.clone()),
            &CancellationToken::new(),
            |e| events.push(e),
        )
        .await
        .unwrap();
        let ports: Vec<u16> = summary.services.iter().map(|s| s.port).collect();
        assert_eq!(ports, [22, 443]);
        assert_eq!(
            store
                .scan_privilege_mode(summary.scan_id)
                .await
                .unwrap()
                .as_deref(),
            Some("extended")
        );
        assert!(net.filters()[0].starts_with("arp or (tcp and dst host 192.168.1.10"));
        // TTL 64 and only an MSS option in the reply: a Unix-like guess.
        let os = store.os_guess("192.168.1.5").await.unwrap().unwrap();
        assert_eq!(os.family, crate::portscan::OsFamily::UnixLike);
        assert_eq!(os.initial_ttl, 64);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, PortScanEvent::TechniqueFallback { .. }))
        );
        assert!(events.iter().any(|e| matches!(
            e,
            PortScanEvent::Progress {
                phase: PortScanPhase::Connect,
                done: 3,
                total: 3
            }
        )));
    }

    #[tokio::test]
    async fn syn_scan_falls_back_to_connect_for_loopback() {
        let port = ssh_server().await;
        let net = crate::portscan::syn::tests::lan_network(&[], &[], &[], 64);
        let store = Store::in_memory().await.unwrap();
        let mut events = Vec::new();
        let summary = scan_ports_with(
            "127.0.0.1",
            &syn_options(&port.to_string()),
            false,
            &store,
            None,
            &syn_env(net.clone()),
            &CancellationToken::new(),
            |e| events.push(e),
        )
        .await
        .unwrap();
        assert_eq!(summary.services.len(), 1);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, PortScanEvent::TechniqueFallback { hosts: 1 }))
        );
        // Nothing raw was needed: no link opened, standard mode recorded.
        assert!(net.filters().is_empty());
        assert_eq!(
            store
                .scan_privilege_mode(summary.scan_id)
                .await
                .unwrap()
                .as_deref(),
            Some("standard")
        );
    }

    #[tokio::test]
    async fn syn_scan_without_raw_packets_fails_before_the_scan_starts() {
        let store = Store::in_memory().await.unwrap();
        let env = RawEnv {
            opener: std::sync::Arc::new(crate::rawnet::mock::UnavailableOpener),
            ..syn_env(crate::rawnet::mock::MockNetwork::new(|_| vec![]))
        };
        let err = scan_ports_with(
            "192.168.1.5",
            &syn_options("22"),
            false,
            &store,
            None,
            &env,
            &CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "raw.unavailable");
        assert!(store.last_scan(PORT_SCAN_KIND).await.unwrap().is_none());
    }

    #[test]
    fn old_saved_options_default_to_connect() {
        let json = r#"{"profile":{"kind":"common"},"knownHostsOnly":true,"identify":true,"concurrency":100,"ratePerSecond":300,"timeoutMs":1500}"#;
        let options: PortScanOptions = serde_json::from_str(json).unwrap();
        assert_eq!(options.technique, ScanTechnique::Connect);
    }
}
