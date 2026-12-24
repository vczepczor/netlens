use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use netscope_core::capture::{self, PacketSource};
use netscope_core::diag::dns::{self, DnsQuery, DnsRecordType, DnsStatus};
use netscope_core::diag::interfaces::list_interfaces;
use netscope_core::diag::ping::{self, PingEvent, PingMethod, PingOptions};
use netscope_core::diag::traceroute::{self, TraceEvent, TracerouteOptions};
use netscope_core::diag::{LatencyStats, Target};
use netscope_core::discovery::{
    self, DiscoveryContext, DiscoveryEvent, DiscoveryOptions, NetworkSources,
};
use netscope_core::file_out::SafeFile;
use netscope_core::ops::OperationRegistry;
use netscope_core::platform;
use netscope_core::portscan::{PortProfile, PortScanEvent, PortScanOptions, PortScanPhase};
use netscope_core::report::{self, CsvDataset, ReportFormat, ReportLanguage, ReportOptions};
use netscope_core::scheduler::{
    self, Schedule, ScheduleKind, ScheduleRule, ScheduleRun, ScheduleSettings, ScheduleSink,
    Scheduler, SchedulerContext,
};
use netscope_core::scope::ScanTarget;
use netscope_core::security::cve::CveConfig;
use netscope_core::security::{self, Finding, VulnRefreshEvent};
use netscope_core::store::Store;
use tokio_util::sync::CancellationToken;

/// NetScope CLI — thin wrapper around `netscope-core` for testing without the desktop UI.
#[derive(Debug, Parser)]
#[command(name = "netscope", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print build information.
    Info,
    /// Show administrator rights and whether raw packets (extended mode:
    /// SYN scan, ARP sweep) work, i.e. whether Npcap / libpcap can be used.
    Privileges,
    /// Show stored security findings and the risk score.
    Findings {
        /// SQLite database written by earlier scans (`ports --db`).
        #[arg(long)]
        db: std::path::PathBuf,
        /// Include resolved findings.
        #[arg(long)]
        all: bool,
    },
    /// Export a report of a stored scan (default: the latest completed port scan).
    Report {
        #[arg(long)]
        db: std::path::PathBuf,
        /// Scan id from the history (see the app's History screen).
        scan: Option<u32>,
        #[arg(long, value_enum, default_value_t = FormatArg::Json)]
        format: FormatArg,
        /// Table for CSV exports.
        #[arg(long, value_enum, default_value_t = DatasetArg::Findings)]
        dataset: DatasetArg,
        /// Report language.
        #[arg(long, value_enum, default_value_t = LangArg::En)]
        lang: LangArg,
        /// Write to this file instead of standard output.
        #[arg(short, long)]
        out: Option<std::path::PathBuf>,
        /// Leave out the changes since the previous scan.
        #[arg(long)]
        no_diff: bool,
        /// Also list ignored and resolved findings.
        #[arg(long)]
        all_findings: bool,
        /// Leave out raw service greetings (banners).
        #[arg(long)]
        no_banners: bool,
        /// Keep only the vendor part of MAC addresses.
        #[arg(long)]
        redact_mac: bool,
    },
    /// Refresh vulnerability data (CISA KEV + NVD for the last port scan).
    /// An NVD API key can be given in the NVD_API_KEY environment variable.
    CveUpdate {
        #[arg(long)]
        db: std::path::PathBuf,
    },
    /// Scheduled scans (stored in the database; the desktop app runs them).
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// List network interfaces, gateways and DNS servers.
    Interfaces,
    /// Nearby Wi-Fi networks: channel, signal, security (read-only).
    Wifi {
        /// Ask the OS for a fresh scan first (takes a few seconds).
        #[arg(long)]
        refresh: bool,
    },
    /// List the port mappings programs opened on the router via UPnP
    /// (read-only: nothing is added or removed).
    Upnp {
        /// Save the check (history, findings) into this SQLite database.
        #[arg(long)]
        db: Option<std::path::PathBuf>,
        /// Print the router's public (WAN) address instead of hiding it.
        #[arg(long)]
        show_ip: bool,
    },
    /// Ping a single host (ICMP, falls back to TCP when ICMP is unavailable).
    Ping {
        target: String,
        /// Number of probes (1–100).
        #[arg(short, long, default_value_t = 4)]
        count: u32,
        /// Pause between probes in ms (200–10000).
        #[arg(short, long, default_value_t = 1000)]
        interval: u32,
        /// Per-probe timeout in ms (100–5000).
        #[arg(short = 'W', long, default_value_t = 2000)]
        timeout: u32,
        /// Use TCP connect to this port instead of ICMP.
        #[arg(long)]
        tcp: Option<u16>,
    },
    /// Trace the route to a host (IPv4).
    Trace {
        target: String,
        /// Maximum hops (1–30).
        #[arg(short, long, default_value_t = 30)]
        max_hops: u32,
        /// Do not look up hostnames of the hops.
        #[arg(short, long)]
        numeric: bool,
    },
    /// DNS lookup (an IP address performs a reverse lookup).
    Dns {
        name: String,
        #[arg(short = 't', long = "type", value_enum, default_value_t = RecordArg::A)]
        record_type: RecordArg,
        /// Ask this DNS server instead of the system resolver.
        #[arg(short, long)]
        server: Option<String>,
    },
    /// Discover devices in a range (CIDR, a.b.c.d-e or a single IP).
    /// Without a target, the default interface's subnet is used.
    Discover {
        target: Option<String>,
        /// Confirm that you are authorized to scan public addresses in the range.
        #[arg(long)]
        confirm_public: bool,
        /// Save results to this SQLite database (default: not saved).
        #[arg(long)]
        db: Option<std::path::PathBuf>,
        #[arg(long)]
        no_ping: bool,
        #[arg(long)]
        no_arp: bool,
        #[arg(long)]
        no_mdns: bool,
        #[arg(long)]
        no_ssdp: bool,
        #[arg(long)]
        no_netbios: bool,
        #[arg(long)]
        no_dns: bool,
        /// Also send a raw ARP request to every address (extended mode:
        /// needs Npcap / libpcap and usually administrator rights; local
        /// subnet only).
        #[arg(long)]
        arp_sweep: bool,
        /// Probes started per second (1–500).
        #[arg(long, default_value_t = 200)]
        rate: u32,
    },
    /// Record packets from a network interface (extended mode: needs Npcap /
    /// libpcap and usually administrator rights). Capture only on networks
    /// you own or are allowed to monitor.
    Capture {
        /// Interface: pcap device name or friendly name such as "Wi-Fi"
        /// (default: the interface of the default route).
        #[arg(short, long)]
        interface: Option<String>,
        /// Stop after this many packets (Ctrl+C stops earlier).
        #[arg(short, long, default_value_t = 50)]
        count: usize,
        /// Capture filter in tcpdump (BPF) syntax, e.g. "port 53".
        #[arg(short, long)]
        filter: Option<String>,
        /// Also receive frames addressed to other devices.
        #[arg(long)]
        promiscuous: bool,
        /// Wi-Fi monitor mode: all 802.11 frames on the adapter's channel.
        /// The adapter leaves its network while recording.
        #[arg(long)]
        monitor: bool,
        /// Bytes kept of each packet (64–262144).
        #[arg(long, default_value_t = 65_535)]
        snaplen: u32,
        /// Save the packets to this pcapng file.
        #[arg(short, long)]
        write: Option<std::path::PathBuf>,
        /// Only list the interfaces packets can be recorded on.
        #[arg(long)]
        list: bool,
    },
    /// Read a pcap / pcapng file: packet list, one packet in detail, or
    /// statistics.
    Read {
        file: std::path::PathBuf,
        /// Display filter, e.g. "dns" or "tcp.port == 443 and ip.addr == 10.0.0.1".
        #[arg(short = 'Y', long)]
        filter: Option<String>,
        /// Show the layers, fields and bytes of this packet number (from 1).
        #[arg(short, long)]
        detail: Option<u32>,
        /// Show the protocol hierarchy and the busiest conversations.
        #[arg(long)]
        stats: bool,
    },
    /// Scan TCP ports and identify services (CIDR, range or single IP).
    Ports {
        target: String,
        #[arg(long, value_enum, default_value_t = ProfileArg::Common)]
        profile: ProfileArg,
        /// Custom port list, e.g. 22,80,8000-8100 (overrides --profile).
        #[arg(long)]
        ports: Option<String>,
        /// Scan every address of the range, not only hosts from the last discovery.
        #[arg(long)]
        all_hosts: bool,
        /// Only find open ports; skip banners/HTTP/TLS.
        #[arg(long)]
        no_identify: bool,
        #[arg(long)]
        confirm_public: bool,
        /// SQLite database (needed for --all-hosts=false to know discovered hosts).
        #[arg(long)]
        db: Option<std::path::PathBuf>,
        /// Connections started per second (1–1000).
        #[arg(long, default_value_t = 300)]
        rate: u32,
        /// Do not contact NVD / CISA; match CVEs from the local cache only.
        /// An NVD API key can be given in the NVD_API_KEY environment variable.
        #[arg(long)]
        offline: bool,
        /// SYN scan instead of TCP connect (extended mode: needs Npcap /
        /// libpcap and usually administrator rights).
        #[arg(long)]
        syn: bool,
        /// Also ask the known UDP services (DNS, NTP, SNMP, SSDP, …). Only
        /// services that answer are listed: silence proves nothing over UDP.
        #[arg(long)]
        udp: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Json,
    Csv,
    Html,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DatasetArg {
    Devices,
    Services,
    Findings,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LangArg {
    Cs,
    En,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfileArg {
    Common,
    Extended,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RecordArg {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Ns,
    Ptr,
}

impl From<RecordArg> for DnsRecordType {
    fn from(arg: RecordArg) -> Self {
        match arg {
            RecordArg::A => DnsRecordType::A,
            RecordArg::Aaaa => DnsRecordType::Aaaa,
            RecordArg::Cname => DnsRecordType::Cname,
            RecordArg::Mx => DnsRecordType::Mx,
            RecordArg::Txt => DnsRecordType::Txt,
            RecordArg::Ns => DnsRecordType::Ns,
            RecordArg::Ptr => DnsRecordType::Ptr,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ScheduleAction {
    /// List schedules with their next and last run.
    List {
        #[arg(long)]
        db: std::path::PathBuf,
    },
    /// Add a schedule for a local range (public ranges are rejected).
    Add {
        #[arg(long)]
        db: std::path::PathBuf,
        name: String,
        target: String,
        /// Also scan the common ports of the devices found.
        #[arg(long)]
        ports: bool,
        /// With --ports: also ask the known UDP services.
        #[arg(long, requires = "ports")]
        udp: bool,
        /// Run every N hours (1–168) …
        #[arg(long, conflicts_with = "daily")]
        every_hours: Option<u32>,
        /// … or daily at HH:MM local time (default 02:00).
        #[arg(long)]
        daily: Option<String>,
    },
    /// Run a schedule now (even if disabled) and print what changed.
    Run {
        #[arg(long)]
        db: std::path::PathBuf,
        id: u32,
    },
}

/// Prints scheduler progress to the terminal.
struct PrintSink;

impl ScheduleSink for PrintSink {
    fn run_started(&self, schedule: &Schedule) {
        println!(
            "Running \"{}\" ({})…",
            schedule.settings.name, schedule.settings.target
        );
    }

    fn run_finished(&self, run: &ScheduleRun) {
        println!("Status: {:?}", run.status);
        if let Some(err) = &run.error {
            println!("Error: {} ({})", err.code, err.message);
        }
        for diff in [&run.discovery_diff, &run.port_diff].into_iter().flatten() {
            if diff.base.is_none() {
                println!(
                    "{}: first scan of this target, nothing to compare",
                    diff.scan.kind
                );
                continue;
            }
            println!(
                "{}: +{} devices, -{} devices, {} moved, +{} ports, -{} ports, {} changed services, +{} findings, -{} findings",
                diff.scan.kind,
                diff.added_hosts.len(),
                diff.missing_hosts.len(),
                diff.moved_hosts.len(),
                diff.opened_ports.len(),
                diff.closed_ports.len(),
                diff.changed_services.len(),
                diff.new_findings.len(),
                diff.resolved_findings.len(),
            );
        }
    }
}

fn parse_hh_mm(text: &str) -> anyhow::Result<(u8, u8)> {
    let (h, m) = text.split_once(':').context("expected HH:MM, e.g. 02:00")?;
    Ok((h.trim().parse()?, m.trim().parse()?))
}

async fn run_schedule_action(
    action: ScheduleAction,
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    match action {
        ScheduleAction::List { db } => {
            let store = Store::open(&db).await?;
            let schedules = store.list_schedules().await?;
            if schedules.is_empty() {
                println!("No schedules.");
            }
            for s in schedules {
                println!(
                    "#{} {} – {} {:?} {:?} enabled={} next={:?} last={:?}",
                    s.id,
                    s.settings.name,
                    s.settings.target,
                    s.settings.kind,
                    s.settings.rule,
                    s.settings.enabled,
                    s.next_run_ms.map(format_ms),
                    s.last_status,
                );
            }
        }
        ScheduleAction::Add {
            db,
            name,
            target,
            ports,
            udp,
            every_hours,
            daily,
        } => {
            let store = Store::open(&db).await?;
            let rule = match (every_hours, daily) {
                (Some(hours), _) => ScheduleRule::Interval { hours },
                (None, Some(time)) => {
                    let (hour, minute) = parse_hh_mm(&time)?;
                    ScheduleRule::Daily { hour, minute }
                }
                (None, None) => ScheduleRule::Daily { hour: 2, minute: 0 },
            };
            let settings = ScheduleSettings {
                name,
                target,
                kind: if ports {
                    ScheduleKind::DiscoveryAndPorts
                } else {
                    ScheduleKind::Discovery
                },
                port_profile: PortProfile::Common,
                udp,
                rule,
                enabled: true,
            };
            let saved = scheduler::save_schedule(&store, None, settings).await?;
            println!(
                "Added schedule #{} (next run {:?})",
                saved.id,
                saved.next_run_ms.map(format_ms)
            );
        }
        ScheduleAction::Run { db, id } => {
            let store = Store::open(&db).await?;
            let ctx = SchedulerContext {
                store,
                prober: platform::default_prober(),
                neighbors: platform::default_neighbor_table(),
                ops: OperationRegistry::new(),
                cve: std::sync::Arc::new(|| None),
            };
            let scheduler = Scheduler::new(ctx, std::sync::Arc::new(PrintSink));
            let stopper = scheduler.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                cancel.cancelled().await;
                stopper.shutdown();
            });
            scheduler.run_schedule(id, true).await?;
        }
    }
    Ok(())
}

/// Unix ms as local date and time.
fn format_ms(ms: f64) -> String {
    scheduler::format_local_ms(ms, "%Y-%m-%d %H:%M").unwrap_or_else(|| "?".into())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(
                    // An untrusted certificate is a finding, not an error.
                    "warn,rustls_platform_verifier=off",
                )
            }),
        )
        .init();

    // Ctrl+C cancels the running operation gracefully (partial results).
    let cancel = CancellationToken::new();
    let on_ctrl_c = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            on_ctrl_c.cancel();
        }
    });

    match Cli::parse().command.unwrap_or(Command::Info) {
        Command::Info => print_info(),
        Command::Privileges => print_privileges().await?,
        Command::Interfaces => print_interfaces().await?,
        Command::Wifi { refresh } => print_wifi(refresh).await?,
        Command::Upnp { db, show_ip } => run_upnp(db, show_ip, &cancel).await?,
        Command::Ping {
            target,
            count,
            interval,
            timeout,
            tcp,
        } => {
            let options = PingOptions {
                count,
                interval_ms: interval,
                timeout_ms: timeout,
                method: tcp.map_or(PingMethod::Auto, |port| PingMethod::Tcp { port }),
            };
            run_ping(&target, &options, &cancel).await?;
        }
        Command::Trace {
            target,
            max_hops,
            numeric,
        } => {
            let options = TracerouteOptions {
                max_hops,
                resolve_hostnames: !numeric,
                ..Default::default()
            };
            run_trace(&target, &options, &cancel).await?;
        }
        Command::Dns {
            name,
            record_type,
            server,
        } => {
            run_dns(DnsQuery {
                name,
                record_type: record_type.into(),
                server,
            })
            .await?;
        }
        Command::Discover {
            target,
            confirm_public,
            db,
            no_ping,
            no_arp,
            no_mdns,
            no_ssdp,
            no_netbios,
            no_dns,
            arp_sweep,
            rate,
        } => {
            let options = DiscoveryOptions {
                arp_sweep,
                ping: !no_ping,
                arp: !no_arp,
                mdns: !no_mdns,
                ssdp: !no_ssdp,
                netbios: !no_netbios,
                reverse_dns: !no_dns,
                rate_per_second: rate,
                ..Default::default()
            };
            run_discover(target, options, confirm_public, db, &cancel).await?;
        }
        Command::Findings { db, all } => run_findings(&db, all).await?,
        Command::Report {
            db,
            scan,
            format,
            dataset,
            lang,
            out,
            no_diff,
            all_findings,
            no_banners,
            redact_mac,
        } => {
            let options = ReportOptions {
                scan_id: scan,
                language: match lang {
                    LangArg::Cs => ReportLanguage::Cs,
                    LangArg::En => ReportLanguage::En,
                },
                include_diff: !no_diff,
                include_inactive_findings: all_findings,
                include_banners: !no_banners,
                redact_mac,
            };
            let dataset = match dataset {
                DatasetArg::Devices => CsvDataset::Devices,
                DatasetArg::Services => CsvDataset::Services,
                DatasetArg::Findings => CsvDataset::Findings,
            };
            run_report(&db, &options, format, dataset, out.as_deref()).await?;
        }
        Command::Schedule { action } => run_schedule_action(action, &cancel).await?,
        Command::CveUpdate { db } => {
            let cve = CveConfig {
                api_key: std::env::var("NVD_API_KEY").ok(),
                ..Default::default()
            };
            run_cve_update(&db, &cve, &cancel).await?;
        }
        Command::Ports {
            target,
            profile,
            ports,
            all_hosts,
            no_identify,
            confirm_public,
            db,
            rate,
            offline,
            syn,
            udp,
        } => {
            let profile = match (ports, profile) {
                (Some(ports), _) => PortProfile::Custom { ports },
                (None, ProfileArg::Common) => PortProfile::Common,
                (None, ProfileArg::Extended) => PortProfile::Extended,
            };
            let options = PortScanOptions {
                profile,
                known_hosts_only: !all_hosts,
                identify: !no_identify,
                rate_per_second: rate,
                technique: if syn {
                    netscope_core::portscan::ScanTechnique::Syn
                } else {
                    netscope_core::portscan::ScanTechnique::Connect
                },
                udp,
                ..Default::default()
            };
            let cve = CveConfig {
                online: !offline,
                api_key: std::env::var("NVD_API_KEY").ok(),
                ..Default::default()
            };
            run_ports(&target, options, confirm_public, db, &cve, &cancel).await?;
        }
        Command::Capture {
            interface,
            count,
            filter,
            promiscuous,
            monitor,
            snaplen,
            write,
            list,
        } => {
            let request = LiveCapture {
                interface,
                count,
                filter,
                promiscuous,
                monitor,
                snaplen,
                write,
            };
            run_live_capture(request, list, &cancel).await?;
        }
        Command::Read {
            file,
            filter,
            detail,
            stats,
        } => {
            tokio::task::spawn_blocking(move || read_capture(&file, filter, detail, stats))
                .await??;
        }
    }
    Ok(())
}

/// `capture` options.
struct LiveCapture {
    interface: Option<String>,
    count: usize,
    filter: Option<String>,
    promiscuous: bool,
    monitor: bool,
    snaplen: u32,
    write: Option<std::path::PathBuf>,
}

async fn run_live_capture(
    request: LiveCapture,
    list: bool,
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    let interfaces = tokio::task::spawn_blocking(capture::capture_interfaces).await??;
    if list {
        for i in &interfaces {
            let kind = format!("{:?}", i.kind);
            println!(
                "{}{:<12} {:<10} {:<8} {} {}",
                if i.is_default { "* " } else { "  " },
                i.label,
                kind,
                if i.monitor { "monitor" } else { "" },
                i.ipv4.join(", "),
                i.device,
            );
        }
        return Ok(());
    }
    let chosen = match &request.interface {
        Some(name) => interfaces
            .iter()
            .find(|i| i.device == *name || i.label.eq_ignore_ascii_case(name))
            .with_context(|| format!("no capture interface named {name} (see --list)"))?,
        None => interfaces
            .iter()
            .find(|i| i.is_default)
            .or_else(|| interfaces.first())
            .context("no capture interface found")?,
    };
    eprintln!(
        "Capture only on networks you own or are allowed to monitor; packets may contain private data."
    );
    if request.monitor {
        eprintln!(
            "Monitor mode: {} leaves its Wi-Fi network while recording. Protected traffic stays encrypted.",
            chosen.label
        );
    }
    eprintln!("Recording on {} – press Ctrl+C to stop.", chosen.label);
    let options = capture::LiveOptions {
        device: chosen.device.clone(),
        snaplen: request.snaplen,
        promiscuous: request.promiscuous,
        filter: request.filter.clone(),
        monitor: request.monitor,
    };
    let origin = capture::CaptureOrigin::Live {
        interface: chosen.label.clone(),
        promiscuous: request.promiscuous,
        monitor: request.monitor,
        filter: request.filter.clone(),
    };
    let token = cancel.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        // Before recording: a wrong path must not cost the whole capture.
        let write = match request.write {
            Some(path) => {
                let file = SafeFile::create(&path)
                    .with_context(|| format!("cannot write {}", path.display()))?;
                Some((path, file))
            }
            None => None,
        };
        let mut source = capture::open_live(&options)?;
        let current = capture::CurrentCapture::new();
        let recording = current.begin(source.link_type(), origin, options.snaplen)?;
        let limits = capture::CaptureLimits {
            max_packets: request.count,
            ..Default::default()
        };
        let mut emit = |event: capture::CaptureEvent| match event {
            capture::CaptureEvent::Packets { packets, .. } => {
                packets.iter().for_each(print_packet_row);
            }
            capture::CaptureEvent::Finished { reason, stats } => println!(
                "Stopped ({reason:?}): {} packets, {} dropped by the driver, {} by the interface",
                stats.packets, stats.dropped, stats.if_dropped
            ),
            _ => {}
        };
        // Stop by itself after `count` packets: the next one hits the limit.
        let result = recording.run(
            &mut source,
            &limits,
            &capture::BatchConfig::default(),
            &token,
            &mut emit,
        );
        // Also after an error: packets recorded until then are kept.
        if let Some((path, mut file)) = write {
            match current.export(&mut file) {
                Ok(saved) => {
                    file.commit()
                        .with_context(|| format!("cannot write {}", path.display()))?;
                    println!("Saved {saved} packets to {}", path.display());
                }
                Err(capture::CaptureError::NotFound) => {
                    println!("No packets recorded, nothing was saved.");
                }
                Err(err) => return Err(err.into()),
            }
        }
        result?;
        Ok(())
    })
    .await?
}

/// Load a capture file and print what was asked for. Blocking.
fn read_capture(
    file: &std::path::Path,
    filter: Option<String>,
    detail: Option<u32>,
    stats: bool,
) -> anyhow::Result<()> {
    let mut source = capture::file::open_file(file)?;
    let current = capture::CurrentCapture::new();
    let origin = capture::CaptureOrigin::File {
        name: file.display().to_string(),
    };
    let recording = current.begin(source.link_type(), origin, capture::source::MAX_SNAPLEN)?;
    let outcome = recording.run(
        &mut source,
        &capture::CaptureLimits::default(),
        &capture::BatchConfig::default(),
        &CancellationToken::new(),
        &mut |_| {},
    )?;
    let info = current.info().context("the capture disappeared")?;
    println!(
        "{} packets, {} bytes, link type {}",
        info.packets, info.bytes, info.link_name
    );
    if !matches!(outcome.reason, capture::StopReason::EndOfInput) {
        println!(
            "Only the first {} packets were loaded ({:?}).",
            info.packets, outcome.reason
        );
    }
    if info.notes.skipped > 0 {
        println!(
            "{} packets of interfaces with another link type were skipped.",
            info.notes.skipped
        );
    }
    if info.notes.truncated {
        println!("The file ends in the middle of a packet (cut off).");
    }

    if let Some(number) = detail {
        let index = number.checked_sub(1).context("packet numbers start at 1")?;
        print_packet_detail(&current.packet_detail(index)?);
        return Ok(());
    }
    if stats {
        print_capture_statistics(&current.statistics()?);
        return Ok(());
    }

    let indices = match current.filter(filter.as_deref().unwrap_or(""), 0)? {
        capture::FilterOutcome::Matched { indices, .. } => indices,
        capture::FilterOutcome::Invalid { error } => {
            anyhow::bail!("invalid display filter: {error}")
        }
    };
    let mut rows = Vec::new();
    while rows.len() < info.packets as usize {
        let from = u32::try_from(rows.len())?;
        let page = current.summaries(from, capture::current::MAX_SUMMARIES_PER_CALL)?;
        if page.is_empty() {
            break;
        }
        rows.extend(page);
    }
    for index in &indices {
        if let Some(row) = rows.get(*index as usize) {
            print_packet_row(row);
        }
    }
    if filter.is_some() {
        println!("{} of {} packets match.", indices.len(), info.packets);
    }
    Ok(())
}

fn print_packet_row(row: &capture::PacketSummary) {
    println!(
        "{:>6} {:>11.6} {:<24} {:<24} {:<8} {:>6} {}",
        row.index + 1,
        row.time,
        row.source,
        row.destination,
        row.protocol,
        row.length,
        row.info
    );
}

fn print_packet_detail(detail: &capture::PacketDetail) {
    fn print_fields(fields: &[capture::dissect::Field], depth: usize) {
        for field in fields {
            println!("{}{}: {}", "    ".repeat(depth), field.label, field.display);
            print_fields(&field.children, depth + 1);
        }
    }
    println!("Packet {} at {:.6} s", detail.index + 1, detail.time);
    for layer in &detail.dissection.layers {
        println!(
            "{}{}",
            layer.title,
            if layer.malformed { " [malformed]" } else { "" }
        );
        print_fields(&layer.fields, 1);
    }
    println!();
    for (line, chunk) in detail.data.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!("{:04x}  {:<47}  {}", line * 16, hex.join(" "), ascii);
    }
}

fn print_capture_statistics(stats: &capture::stats::CaptureStatistics) {
    fn print_node(node: &capture::stats::ProtocolNode, depth: usize) {
        println!(
            "{}{:<12} {:>8} packets {:>12} bytes",
            "  ".repeat(depth),
            node.protocol,
            node.packets,
            node.bytes
        );
        for child in &node.children {
            print_node(child, depth + 1);
        }
    }
    println!("Duration: {:.3} s", stats.duration);
    println!("\nProtocol hierarchy:");
    print_node(&stats.protocols, 0);
    println!("\nBusiest conversations:");
    let mut conversations: Vec<_> = stats.conversations.iter().collect();
    conversations.sort_by(|a, b| {
        let total = |c: &capture::stats::Conversation| c.bytes_a_to_b + c.bytes_b_to_a;
        total(b).total_cmp(&total(a))
    });
    for c in conversations.into_iter().take(15) {
        println!(
            "{:<8} {:<26} ↔ {:<26} {:>6} packets {:>10} bytes",
            format!("{:?}", c.kind),
            c.a,
            c.b,
            c.packets_a_to_b + c.packets_b_to_a,
            c.bytes_a_to_b + c.bytes_b_to_a
        );
    }
}

async fn run_discover(
    target: Option<String>,
    options: DiscoveryOptions,
    confirm_public: bool,
    db: Option<std::path::PathBuf>,
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    let interfaces = tokio::task::spawn_blocking(list_interfaces).await?;
    let target = match target {
        Some(t) => t,
        None => discovery::suggest_targets(&interfaces)
            .into_iter()
            .next()
            .map(|s| s.cidr)
            .context("no local subnet found; pass a target such as 192.168.1.0/24")?,
    };
    let parsed = ScanTarget::parse(&target)?;
    let store = match db {
        Some(path) => Store::open(&path).await?,
        None => Store::in_memory().await?,
    };
    let ctx = DiscoveryContext {
        prober: platform::default_prober(),
        neighbors: platform::default_neighbor_table(),
        store,
        sources: std::sync::Arc::new(NetworkSources::new(discovery::local_addresses_in(
            &interfaces,
            &parsed,
        ))),
        interfaces,
        raw: std::sync::Arc::new(netscope_core::rawnet::PcapOpener),
    };

    let mut last_phase = None;
    let summary =
        discovery::discover(
            &target,
            &options,
            confirm_public,
            &ctx,
            cancel,
            |event| match event {
                DiscoveryEvent::Started { target, total, .. } => {
                    println!("Discovering {target} ({total} addresses)…");
                }
                DiscoveryEvent::Progress { phase, done, total } => {
                    if last_phase != Some(phase) {
                        eprintln!("  phase: {phase:?}");
                        last_phase = Some(phase);
                    }
                    let _ = (done, total);
                }
                DiscoveryEvent::Finished {
                    host_count,
                    cancelled,
                    ..
                } => {
                    println!(
                        "{host_count} device(s) found{}",
                        if cancelled { " (cancelled)" } else { "" }
                    );
                }
                DiscoveryEvent::Host { .. } | DiscoveryEvent::Failed { .. } => {}
            },
        )
        .await?;

    let (ip, mac, name, vendor) = ("IP", "MAC", "NAME", "VENDOR");
    println!("{ip:<16} {mac:<18} {name:<28} {vendor:<26} SOURCES");
    for host in &summary.hosts {
        let sources: Vec<&str> = host.sources.iter().map(|s| s.as_str()).collect();
        let mac = match (&host.mac, host.random_mac) {
            (Some(m), true) => format!("{m}*"),
            (Some(m), false) => m.clone(),
            (None, _) => "-".into(),
        };
        println!(
            "{:<16} {:<18} {:<28} {:<26} {}",
            host.ip,
            mac,
            truncate(host.display_name.as_deref().unwrap_or("-"), 27),
            truncate(host.vendor.as_deref().unwrap_or("-"), 25),
            sources.join(",")
        );
        for service in &host.services {
            println!(
                "{:<16}   {:?} {} {}",
                "",
                service.source,
                service.name,
                service.detail.as_deref().unwrap_or("")
            );
        }
    }
    println!("(* = randomized/private MAC)");
    Ok(())
}

async fn run_ports(
    target: &str,
    options: PortScanOptions,
    confirm_public: bool,
    db: Option<std::path::PathBuf>,
    cve: &CveConfig,
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    let store = match db {
        Some(path) => Store::open(&path).await?,
        None => Store::in_memory().await?,
    };
    let summary = netscope_core::portscan::scan_ports(
        target,
        &options,
        confirm_public,
        &store,
        Some(cve),
        cancel,
        |event| match event {
            PortScanEvent::Started {
                target,
                hosts,
                ports,
                ..
            } => {
                println!("Scanning {target}: {hosts} host(s) x {ports} port(s)…");
            }
            PortScanEvent::TechniqueFallback { hosts } => {
                eprintln!(
                    "{hosts} address(es) cannot be SYN-scanned (own address, loopback, VPN); using TCP connect for them"
                );
            }
            PortScanEvent::Progress {
                phase: PortScanPhase::Vulnerabilities,
                done,
                total,
            } if done < total => {
                eprintln!("Checking known vulnerabilities ({}/{total})…", done + 1);
            }
            PortScanEvent::Progress {
                phase: PortScanPhase::Udp,
                done: 0,
                total,
            } => {
                eprintln!("Asking {total} UDP service(s)…");
            }
            PortScanEvent::Finished {
                open_ports,
                cancelled,
                ..
            } => {
                println!(
                    "{open_ports} open port(s){}",
                    if cancelled { " (cancelled)" } else { "" }
                );
            }
            _ => {}
        },
    )
    .await?;

    let (h_ip, h_port, h_service, h_product, h_conf) =
        ("IP", "PORT", "SERVICE", "PRODUCT / VERSION", "CONFIDENCE");
    println!("{h_ip:<16} {h_port:<9} {h_service:<14} {h_product:<34} {h_conf}");
    for s in &summary.services {
        let product = [s.service.product.as_deref(), s.service.version.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        println!(
            "{:<16} {:<9} {:<14} {:<34} {:?}",
            s.ip,
            format!("{}/{}", s.port, s.protocol),
            s.service.name.as_deref().unwrap_or("?"),
            truncate(if product.is_empty() { "-" } else { &product }, 33),
            s.service.confidence
        );
        if let Some(http) = &s.http
            && let Some(title) = &http.title
        {
            println!("{:<26} title: {title}", "");
        }
        if let Some(tls) = &s.tls {
            let cert = tls.certificate.as_ref();
            println!(
                "{:<26} {} | {} | expires in {} days{}{}",
                "",
                tls.version,
                cert.and_then(|c| c.common_name.as_deref()).unwrap_or("?"),
                cert.map_or(0, |c| c.days_left),
                if cert.is_some_and(|c| c.self_signed) {
                    " | self-signed"
                } else {
                    ""
                },
                tls.trust_problem
                    .map(|p| format!(" | not trusted: {p:?}"))
                    .unwrap_or_default(),
            );
            if !tls.legacy_versions.is_empty() {
                println!(
                    "{:<26} also accepts: {}",
                    "",
                    tls.legacy_versions.join(", ")
                );
            }
            if !tls.weak_ciphers.is_empty() {
                println!("{:<26} weak ciphers: {}", "", tls.weak_ciphers.join(", "));
            }
        }
        if let Some(starttls) = &s.starttls {
            println!(
                "{:<26} STARTTLS: {}{}",
                "",
                if starttls.offered {
                    "offered"
                } else {
                    "NOT offered"
                },
                match starttls.plain_login {
                    Some(true) => " | password sign-in without encryption",
                    _ => "",
                }
            );
        }
        if let Some(ftp) = &s.ftp {
            println!(
                "{:<26} anonymous FTP: {}",
                "",
                if ftp.anonymous { "ALLOWED" } else { "refused" }
            );
        }
        if let Some(ssh) = &s.ssh {
            println!("{:<26} SSH ident: {}", "", ssh.ident.raw);
            if let Some(k) = &ssh.kex_init {
                for (name, list) in [
                    ("kex", &k.kex),
                    ("host key", &k.host_key),
                    ("ciphers", &k.cipher_s2c),
                    ("MACs", &k.mac_s2c),
                    ("compression", &k.compression_s2c),
                ] {
                    println!("{:<26} {name}: {}", "", list.join(","));
                }
            }
        }
        if let Some(smb) = &s.smb {
            println!(
                "{:<26} SMB1: {}",
                "",
                if smb.smb1 { "ENABLED" } else { "disabled" }
            );
        }
        if let Some(udp) = &s.udp {
            for fact in &udp.facts {
                println!("{:<26} {}: {}", "", fact.key, fact.value);
            }
        }
    }

    println!();
    print_findings(&summary.findings);
    Ok(())
}

fn print_findings(findings: &[Finding]) {
    let rules = &netscope_core::security::SECURITY_RULES;
    println!("{} security finding(s)", findings.len());
    for f in findings {
        let title = rules
            .get(&f.rule_id)
            .map_or(f.rule_id.as_str(), |r| &r.title.en);
        println!(
            "  {:<9} {:<16} {:<6} {} ({:?} confidence, {})",
            f.severity.code().to_uppercase(),
            f.host_ip,
            f.port.map(|p| p.to_string()).unwrap_or_default(),
            title,
            f.confidence,
            f.status.code(),
        );
        for e in &f.evidence {
            println!("{:<12} {:?}: {}", "", e.key, truncate(&e.value, 90));
        }
        for n in &f.notes {
            println!("{:<12} note: {}", "", n.en);
        }
    }
}

async fn run_findings(db: &std::path::Path, all: bool) -> anyhow::Result<()> {
    let store = Store::open(db).await?;
    let summary = security::api::summary(&store).await?;
    println!(
        "Risk score: {}/100 ({:?}) | open {} (critical {}, high {}, medium {}, low {}, info {}) | KEV {} | ignored {} | resolved {}",
        summary.score,
        summary.level,
        summary.open,
        summary.counts.critical,
        summary.counts.high,
        summary.counts.medium,
        summary.counts.low,
        summary.counts.info,
        summary.kev,
        summary.ignored,
        summary.resolved,
    );
    for host in &summary.hosts {
        println!("  {:<16} {:>3}/100 {:?}", host.ip, host.score, host.level);
    }
    println!();
    print_findings(&store.findings(all).await?);
    Ok(())
}

async fn run_report(
    db: &std::path::Path,
    options: &ReportOptions,
    format: FormatArg,
    dataset: CsvDataset,
    out: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    let store = Store::open(db).await?;
    let report = report::build(&store, options).await?;
    let format = match format {
        FormatArg::Json => ReportFormat::Json,
        FormatArg::Csv => ReportFormat::Csv,
        FormatArg::Html => ReportFormat::Html,
    };
    let content = report::render(&report, format, dataset)?;
    match out {
        Some(path) => {
            netscope_core::file_out::write_file(path, content.as_bytes())
                .with_context(|| format!("cannot write {}", path.display()))?;
            eprintln!(
                "Report of scan {} ({}) written to {}",
                report.scan.record.id,
                report.scan.record.kind,
                path.display()
            );
        }
        None => print!("{content}"),
    }
    Ok(())
}

async fn run_cve_update(
    db: &std::path::Path,
    cve: &CveConfig,
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    let store = Store::open(db).await?;
    let findings =
        security::api::refresh_vulnerability_data(&store, cve, cancel, |event| match event {
            VulnRefreshEvent::Kev { ok } => {
                println!(
                    "CISA KEV catalog: {}",
                    if ok { "updated" } else { "FAILED" }
                );
            }
            VulnRefreshEvent::Progress { done, total } if done < total => {
                eprintln!("Querying NVD ({}/{total})…", done + 1);
            }
            VulnRefreshEvent::Finished { fetched, error, .. } => {
                println!("{fetched} product(s) queried online");
                if let Some(code) = error {
                    println!("Last error: {code} (cached data is used)");
                }
            }
            _ => {}
        })
        .await?;
    let status = store.vuln_data_status().await?;
    println!(
        "KEV {} entries (version {}), {} cached product(s)",
        status.kev_entries,
        status.kev_version.as_deref().unwrap_or("-"),
        status.cached_products
    );
    println!();
    print_findings(&findings);
    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        format!("{}…", s.chars().take(max - 1).collect::<String>())
    }
}

fn print_info() {
    let mode = netscope_core::privilege_status().mode;
    let info = netscope_core::app_info(mode);
    println!("netscope {}", info.version);
    println!("os:             {}", info.os);
    println!("privilege mode: {:?}", info.privilege_mode);
}

async fn print_privileges() -> anyhow::Result<()> {
    use netscope_core::platform::pcap::CaptureStatus;

    let status = tokio::task::spawn_blocking(netscope_core::privilege_status)
        .await
        .context("privilege check failed")?;
    println!("mode:     {:?}", status.mode);
    println!("elevated: {}", if status.elevated { "yes" } else { "no" });
    match &status.capture {
        CaptureStatus::Available { library, interface } => {
            println!("capture:  available on {interface} ({library})");
        }
        CaptureStatus::LibraryMissing { detail } => {
            let name = if cfg!(windows) { "Npcap" } else { "libpcap" };
            println!("capture:  {name} is not installed ({detail})");
        }
        CaptureStatus::PermissionDenied { library, detail } => {
            println!("capture:  permission denied ({library}): {detail}");
        }
        CaptureStatus::NoInterface { library } => {
            println!("capture:  no interface with IPv4 to capture on ({library})");
        }
        CaptureStatus::Failed { library, detail } => {
            println!("capture:  failed ({library}): {detail}");
        }
    }
    Ok(())
}

async fn print_wifi(refresh: bool) -> anyhow::Result<()> {
    let scan = netscope_core::wifi::scan(platform::default_wifi_scanner(), refresh).await?;
    for adapter in &scan.adapters {
        match &adapter.connection {
            Some(c) => println!(
                "{}: connected to {} ({}, {}%)",
                adapter.name,
                c.ssid.as_deref().unwrap_or("<hidden>"),
                c.bssid.as_deref().unwrap_or("?"),
                c.signal_percent.unwrap_or(0)
            ),
            None => println!("{}: not connected", adapter.name),
        }
    }
    let (h_ssid, h_bssid, h_ch, h_dbm, h_pct, h_sec, h_gen) =
        ("SSID", "BSSID", "CH", "DBM", "%", "SECURITY", "GEN");
    println!("{h_ssid:<32} {h_bssid:<17} {h_ch:>4} {h_dbm:>5} {h_pct:>5}  {h_sec:<10} {h_gen}");
    for n in &scan.networks {
        println!(
            "{:<32} {:<17} {:>4} {:>5} {:>5}  {:<10} {}{}",
            truncate(n.ssid.as_deref().unwrap_or("<hidden>"), 32),
            n.bssid,
            n.channel.map(|c| c.to_string()).unwrap_or_default(),
            n.rssi_dbm,
            n.signal_percent,
            format!("{:?}", n.security),
            n.generation.as_deref().unwrap_or(""),
            if n.connected { "  *" } else { "" }
        );
    }
    Ok(())
}

async fn run_upnp(
    db: Option<std::path::PathBuf>,
    show_ip: bool,
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    use netscope_core::upnp_igd::{CheckOptions, NatKind, run};

    let store = match db {
        Some(path) => Store::open(&path).await?,
        None => Store::in_memory().await?,
    };
    let check = run::run_check(&store, &CheckOptions::default(), cancel).await?;
    let r = &check.router;
    if !r.found && !r.complete {
        println!("A UPnP device answered, but its description could not be read. Try again.");
        return Ok(());
    }
    if !r.found {
        println!(
            "No UPnP internet gateway answered: programs cannot open router ports by themselves."
        );
        return Ok(());
    }
    println!(
        "Router {} – {}",
        r.router_ip.as_deref().unwrap_or("?"),
        r.model
            .as_deref()
            .or(r.name.as_deref())
            .unwrap_or("unknown model")
    );
    let wan = match (&r.external_ip, show_ip) {
        (Some(ip), true) => ip.clone(),
        (Some(_), false) => "hidden, use --show-ip".to_owned(),
        (None, _) => "unknown".to_owned(),
    };
    let nat = match r.nat {
        NatKind::Public => "public",
        NatKind::Private => "private – double NAT, mappings probably unreachable",
        NatKind::Cgnat => "carrier-grade NAT – mappings probably unreachable",
        NatKind::Unknown => "unknown",
    };
    println!("WAN address: {wan} ({nat})");
    if r.mappings.is_empty() {
        println!("No port mappings.");
    } else {
        let (h_ext, h_to, h_lease, h_desc) = ("EXTERNAL", "TO", "LEASE", "DESCRIPTION");
        println!("{h_ext:<12} {h_to:<22} {h_lease:>8}  {h_desc}");
        for m in &r.mappings {
            let flags = [
                (!m.enabled).then_some("disabled"),
                m.is_new.then_some("new"),
                netscope_core::upnp_igd::assess::RISKY_PORTS
                    .iter()
                    .any(|(p, _)| *p == m.internal_port)
                    .then_some("RISKY"),
            ];
            let flags: Vec<&str> = flags.into_iter().flatten().collect();
            println!(
                "{:<12} {:<22} {:>8}  {}{}",
                format!("{} {}", m.protocol, m.external_port),
                format!("{}:{}", m.internal_client, m.internal_port),
                if m.lease_seconds == 0 {
                    "forever".to_owned()
                } else {
                    format!("{}s", m.lease_seconds)
                },
                truncate(&m.description, 40),
                if flags.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", flags.join(", "))
                }
            );
        }
    }
    if !r.complete {
        println!(
            "Note: the list may be incomplete (the router stopped answering or the limit was hit)."
        );
    }
    Ok(())
}

async fn print_interfaces() -> anyhow::Result<()> {
    let list = tokio::task::spawn_blocking(list_interfaces)
        .await
        .context("interface query failed")?;
    for iface in list {
        let flags = [
            iface.is_default.then_some("default"),
            iface.is_up.then_some("up"),
            iface.is_loopback.then_some("loopback"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ");
        println!("{} [{}] ({flags})", iface.display_name, iface.kind);
        if let Some(mac) = &iface.mac {
            println!("  mac      {mac}");
        }
        for ip in iface.ipv4.iter().chain(&iface.ipv6) {
            println!("  address  {}/{}", ip.address, ip.prefix);
        }
        if let Some(gw) = &iface.gateway {
            for ip in gw.ipv4.iter().chain(&gw.ipv6) {
                println!("  gateway  {ip}");
            }
        }
        for dns in &iface.dns_servers {
            println!("  dns      {dns}");
        }
    }
    Ok(())
}

fn print_stats(stats: &LatencyStats) {
    println!(
        "{} sent, {} received, {:.0}% loss",
        stats.sent, stats.received, stats.loss_percent
    );
    if let (Some(min), Some(avg), Some(max)) = (stats.min_ms, stats.avg_ms, stats.max_ms) {
        let jitter = stats.jitter_ms.unwrap_or(0.0);
        println!("rtt min/avg/max/jitter = {min:.1}/{avg:.1}/{max:.1}/{jitter:.1} ms");
    }
}

async fn run_ping(
    target: &str,
    options: &PingOptions,
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    let target = Target::parse(target)?;
    let dns = dns::Dns::system(true)?;
    ping::ping_target(
        &target,
        options,
        &dns,
        platform::default_prober(),
        cancel,
        |event| match event {
            PingEvent::Started {
                target,
                address,
                method,
                port,
            } => {
                let via =
                    port.map_or_else(|| format!("{method:?}"), |p| format!("{method:?} port {p}"));
                println!("PING {target} ({address}) via {via}");
            }
            PingEvent::Reply { seq, from, rtt_ms } => {
                println!("reply from {from}: seq={seq} time={rtt_ms:.1} ms")
            }
            PingEvent::Timeout { seq } => println!("seq={seq} timed out"),
            PingEvent::Unreachable { seq, from } => {
                println!(
                    "seq={seq} unreachable{}",
                    from.map(|f| format!(" (reported by {f})"))
                        .unwrap_or_default()
                );
            }
            PingEvent::Finished { stats, cancelled } => {
                if cancelled {
                    println!("-- cancelled --");
                }
                print_stats(&stats);
            }
            PingEvent::Failed { error } => eprintln!("error: {}", error.message),
        },
    )
    .await?;
    Ok(())
}

async fn run_trace(
    target: &str,
    options: &TracerouteOptions,
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    let target = Target::parse(target)?;
    let dns = dns::Dns::system(true)?;
    traceroute::trace_target(
        &target,
        options,
        &dns,
        platform::default_prober(),
        cancel,
        |event| match event {
            TraceEvent::Started {
                target,
                address,
                max_hops,
            } => println!("traceroute to {target} ({address}), {max_hops} hops max"),
            TraceEvent::Hop { hop } => {
                let rtts = hop
                    .rtts_ms
                    .iter()
                    .map(|r| r.map_or_else(|| "*".to_owned(), |ms| format!("{ms:.1} ms")))
                    .collect::<Vec<_>>()
                    .join("  ");
                let who = match (&hop.hostname, &hop.address) {
                    (Some(name), Some(ip)) => format!("{name} ({ip})"),
                    (None, Some(ip)) => ip.clone(),
                    _ => "*".to_owned(),
                };
                println!("{:>2}  {who}  {rtts}", hop.ttl);
            }
            TraceEvent::Finished { reached, cancelled } => {
                if cancelled {
                    println!("-- cancelled --");
                } else if !reached {
                    println!("destination not reached");
                }
            }
            TraceEvent::Failed { error } => eprintln!("error: {}", error.message),
        },
    )
    .await?;
    Ok(())
}

async fn run_dns(query: DnsQuery) -> anyhow::Result<()> {
    let resolver = dns::resolver_for(&query)?;
    let answer = resolver.query(&query.name, query.record_type).await?;
    println!(
        "{} {:?} via {} ({:.1} ms)",
        answer.query_name,
        answer.record_type,
        answer.servers.join(", "),
        answer.duration_ms
    );
    match answer.status {
        DnsStatus::NxDomain => println!("NXDOMAIN (name does not exist)"),
        DnsStatus::NoRecords => println!("no records of this type"),
        DnsStatus::Ok => {
            for r in &answer.records {
                println!(
                    "{:<30} {:>6}  {:<5} {}",
                    r.name, r.ttl, r.record_type, r.value
                );
            }
        }
    }
    Ok(())
}
