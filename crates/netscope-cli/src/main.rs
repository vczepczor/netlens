use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use netscope_core::diag::dns::{self, DnsQuery, DnsRecordType, DnsStatus};
use netscope_core::diag::interfaces::list_interfaces;
use netscope_core::diag::ping::{self, PingEvent, PingMethod, PingOptions};
use netscope_core::diag::traceroute::{self, TraceEvent, TracerouteOptions};
use netscope_core::diag::{LatencyStats, Target};
use netscope_core::platform;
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
    /// List network interfaces, gateways and DNS servers.
    Interfaces,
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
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
        Command::Interfaces => print_interfaces().await?,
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
    }
    Ok(())
}

fn print_info() {
    let info = netscope_core::app_info();
    println!("netscope {}", info.version);
    println!("os:             {}", info.os);
    println!("privilege mode: {:?}", info.privilege_mode);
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
