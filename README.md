# NetScope

Cross-platform desktop network scanner for diagnostics and security checks —
for home users, small-business IT admins and security enthusiasts.
Built with [Tauri 2](https://tauri.app), Rust and React.

> **Status:** in development – diagnostics, device discovery, port scanning,
> security checks, history and reports work (milestones M0–M6); extended mode
> and the first release are next. See [docs/ROADMAP.md](docs/ROADMAP.md).

## What it will do

- **Device discovery** – ping sweep, ARP cache, mDNS, SSDP/UPnP, NetBIOS, MAC vendor lookup.
- **Ports & services** – TCP connect scan, banner grabbing, service/version detection, TLS certificate info.
- **Diagnostics** – interfaces & gateway, ping, traceroute, DNS lookup, latency/packet loss.
- **Security checks** – risky exposed services, weak TLS, expired/self-signed certificates,
  known CVEs (NVD + CISA KEV), risk score and remediation advice.
- **History & reports** – SQLite scan history, scan diffs, notifications, scheduled scans,
  HTML/PDF/JSON/CSV export.
- UI in **Czech and English**.

## Ethics and legal boundaries

NetScope is a defensive tool. It **never** runs exploits, brute-forces or guesses
passwords, or performs denial of service. All checks are passive or non-intrusive
(connect, read a banner or certificate, compare versions against a database).

**Only scan networks and devices you own or are explicitly authorized to scan.**
By default the scanner is limited to local private ranges; public targets require
an explicit confirmation that is written to an audit log.

## Development

Prerequisites:

- [Rust](https://rustup.rs) (stable) and the [Tauri 2 prerequisites](https://tauri.app/start/prerequisites/)
  for your OS (on Windows: MSVC Build Tools + WebView2).
- [Node.js](https://nodejs.org) 22+ and [pnpm](https://pnpm.io).
- Optional: [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) (`cargo install --locked cargo-deny`).

```powershell
pnpm install          # frontend dependencies
pnpm tauri dev        # run the app in development mode
pnpm tauri build      # production build for the current OS
```

Quality checks (all must pass before a commit):

```powershell
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
pnpm lint; pnpm typecheck; pnpm test
```

Test the engine without the UI:

```powershell
cargo run -p netscope-cli -- info
cargo run -p netscope-cli -- interfaces
cargo run -p netscope-cli -- ping 192.168.1.1 -c 4
cargo run -p netscope-cli -- ping 192.168.1.1 --tcp 80   # when a device blocks ICMP
cargo run -p netscope-cli -- trace 1.1.1.1
cargo run -p netscope-cli -- dns example.com --type mx
cargo run -p netscope-cli -- discover                  # default interface's subnet
cargo run -p netscope-cli -- discover 192.168.1.0/24 --db netscope.db
cargo run -p netscope-cli -- ports 192.168.1.1                       # common ports
cargo run -p netscope-cli -- ports 192.168.1.0/24 --profile extended --db netscope.db
cargo run -p netscope-cli -- ports 192.168.1.1 --ports 22,80,8000-8100
```

Port scans are ordinary TCP connections plus reading the services' greetings
(and `GET /` / a TLS handshake on web ports). Nothing is ever sent to raw
printer ports (9100, 515). Antivirus or firewall software may still notice a
port scan – that is expected.

`discover` only scans private ranges unless you pass `--confirm-public`
(you must be authorized to scan the public addresses; the confirmation is
written to the audit log when `--db` is used).

The MAC vendor list comes from the public IEEE OUI registry. Refresh it with
`node scripts/update-oui.mjs`.

Many home routers deliberately do not answer ping (ICMP echo). If a ping
times out but the device works, try the TCP method.

### Project layout

| Path | Purpose |
|---|---|
| `crates/netscope-core` | All scanning logic, independent of Tauri |
| `crates/netscope-cli` | Small CLI over the core for quick testing |
| `src-tauri` | Thin Tauri shell: plugins, IPC commands, capabilities |
| `src` | React + TypeScript frontend (`src/lib/bindings.ts` is generated from Rust – do not edit) |
| `docs/ROADMAP.md` | Milestones and progress |

## Platform notes

- **Windows:** Windows Defender or the firewall may show a prompt or flag the app during
  the first scan – network scanners look unusual to security software. Standard mode
  needs no administrator rights.
- **macOS:** reading the Wi-Fi SSID requires location permission; scanning the local
  network requires the "Local Network" permission.
- **Linux:** unprivileged ICMP depends on `net.ipv4.ping_group_range`; when it is not
  allowed, NetScope falls back to TCP ping.

## Vulnerability data

After a port scan, NetScope matches identified software versions against known
vulnerabilities. Only a CPE name (vendor, product, version – e.g.
`cpe:2.3:a:openbsd:openssh:9.5`) is sent; nothing about your network ever leaves
the computer. Answers are cached locally (SQLite), so matching also works offline.
Online lookups can be turned off in the settings (CLI: `--offline`).

- **NVD** – CVE records from the [NVD CVE API 2.0](https://nvd.nist.gov/developers).
  *This product uses the NVD API but is not endorsed or certified by the NVD.*
  An optional free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key)
  raises the rate limit (CLI: `NVD_API_KEY` environment variable).
- **CISA KEV** – the [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  (CC0 1.0) marks vulnerabilities that are actively exploited.

Versions read from banners can be misleading: Linux distributions often backport
fixes without changing the version number. CVE findings therefore have at most
*medium* confidence.

## Reports

Any scan from the history can be exported on the **Reports** screen (or with
the CLI: `netscope report --db <file> --format html|json|csv`):

- **PDF** – the HTML report opens in a print window; choose *Save as PDF*
  (Windows: *Microsoft Print to PDF*). NetScope writes no temporary file.
- **HTML** – one self-contained file (no scripts, nothing loaded from the
  internet) with the risk summary, findings and remediation, devices, open
  ports and changes since the previous scan.
- **CSV** – one table (findings, ports and services, or devices) for Excel;
  Czech exports use `;` and a decimal comma.
- **JSON** – all report data for scripts (`"format": "netscope-report"`,
  `"schemaVersion": 1`).

Reports describe your network. For sharing, MAC addresses can be shortened
to the vendor part and service greetings (banners) left out.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
