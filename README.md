# NetScope

Cross-platform desktop network scanner for diagnostics and security checks —
for home users, small-business IT admins and security enthusiasts.
Built with [Tauri 2](https://tauri.app), Rust and React.

> **Status:** first release in preparation – diagnostics, device discovery,
> port scanning, security checks, history, reports, extended mode, network map,
> Wi-Fi analysis and packet capture work (milestones M0–M10; Wi-Fi monitor mode
> is implemented but not yet tried on real hardware). See [docs/ROADMAP.md](docs/ROADMAP.md).

## What it does

- **Device discovery** – ping sweep, ARP cache, mDNS, SSDP/UPnP, NetBIOS, MAC vendor lookup;
  raw ARP sweep in extended mode.
- **Ports & services** – TCP connect scan (SYN scan in extended mode), banner grabbing,
  service/version detection, TLS certificate info, coarse OS guess. Optionally 12 known
  UDP services (DNS, NTP, SNMP, SSDP, …), see [UDP services](#udp-services).
- **Network map** – logical map of the local network coloured by risk.
- **Router UPnP check** – lists the ports programs on your network opened on the router by
  themselves (UPnP IGD) and flags risky ones (read-only: never adds or removes a mapping).
- **Wi-Fi analysis** – nearby networks, channel usage, security of your network and advice
  (read-only: never connects or tries passwords).
- **Packet capture** – record your own traffic (extended mode) or open a pcap/pcapng file,
  browse packets layer by layer with a hex view, display filter and statistics
  (see [Packet capture](#packet-capture)).
- **Diagnostics** – interfaces & gateway, ping, traceroute, DNS lookup, latency/packet loss.
- **Security checks** – risky exposed services, weak TLS, expired/self-signed certificates,
  known CVEs (NVD + CISA KEV), risk score and remediation advice.
- **History & reports** – SQLite scan history, scan diffs, notifications, scheduled scans,
  HTML/PDF/JSON/CSV export.
- UI in **Czech and English**, with a **light, dark or system** theme.

## Installation

Download the installer for your system from the
[GitHub releases](https://github.com/vczepczor/netlens/releases):

| System | File |
|---|---|
| Windows 10/11 | `NetScope_<version>_x64-setup.exe` (recommended, no administrator rights needed) or `.msi` |
| macOS 11+ | `NetScope_<version>_aarch64.dmg` (Apple Silicon) or `_x64.dmg` (Intel) |
| Linux | `.AppImage`, `.deb` (Debian/Ubuntu) or `.rpm` (Fedora/openSUSE) |

**The installers are not code-signed yet** (signing certificates cost money; see
[docs/RELEASING.md](docs/RELEASING.md)). Your system will warn you:

- **Windows SmartScreen** – "Windows protected your PC": click *More info* → *Run anyway*.
- **macOS Gatekeeper** – "cannot be opened because the developer cannot be verified":
  right-click the app → *Open*, or allow it in *System Settings → Privacy & Security*.
- **Linux AppImage** – make it executable first: `chmod +x NetScope_*.AppImage`.

Only install builds from the releases page of this repository.

**Updates:** NetScope checks GitHub once a day for a new version and offers it in
*Settings → Updates*; it installs only after you click and only if the download's
signature matches. The check sends no data about your network; you can switch it off
there.

**Extended mode** (SYN scan, raw ARP sweep, live packet capture) is optional: on Windows install
[Npcap](https://npcap.com) yourself (it cannot be bundled); on Linux/macOS libpcap is
part of the system, see *Settings → Extended mode* in the app.

## Ethics and legal boundaries

NetScope is a defensive tool. It **never** runs exploits, brute-forces or guesses
passwords, or performs denial of service. All checks are passive or non-intrusive
(connect, read a banner or certificate, compare versions against a database).

There are two exceptions, both **off by default** in *Settings → Invasive checks*:

- the default SNMP password `public`: a single read-only request to each device that
  answered SNMP,
- anonymous FTP: a single sign-in attempt as `anonymous` on each FTP server; no files are
  listed, read or changed.

No other names or passwords are tried. Switching a check on or off and every use are
written to the audit log.

Mail and FTP servers are asked whether they support STARTTLS, and the encrypted part is
then inspected like any other TLS service. No sign-in is attempted and no message is sent,
but the servers usually log these short connections.

**Only scan networks and devices you own or are explicitly authorized to scan.**
By default the scanner is limited to local private ranges; public targets require
an explicit confirmation that is written to an audit log.

**Only capture traffic on networks you own or are allowed to monitor** – recording
other people's communication can be illegal. Packet capture stays locked until you
confirm this, and every live capture is written to the audit log.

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
cargo run -p netscope-cli -- upnp                      # router port mappings (read-only)
cargo run -p netscope-cli -- ports 192.168.1.1                       # common ports
cargo run -p netscope-cli -- ports 192.168.1.0/24 --profile extended --db netscope.db
cargo run -p netscope-cli -- ports 192.168.1.1 --ports 22,80,8000-8100
cargo run -p netscope-cli -- ports 192.168.1.1 --udp                 # also known UDP services
cargo run -p netscope-cli -- capture --list                          # needs extended mode
cargo run -p netscope-cli -- capture -f "port 53" -c 20 -w dns.pcapng
cargo run -p netscope-cli -- read dns.pcapng -Y "dns"                # works without it
cargo run -p netscope-cli -- read dns.pcapng --detail 1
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
- **Windows 11 24H2+:** listing Wi-Fi networks requires *Settings → Privacy & security →
  Location → Let desktop apps access your location*.
- **Linux:** unprivileged ICMP depends on `net.ipv4.ping_group_range`; when it is not
  allowed, NetScope falls back to TCP ping.

## Packet capture

The **Capture** screen is a small packet analyzer written from scratch from public
specifications (no Wireshark code).

- **Live capture** needs extended mode (Npcap on Windows, libpcap elsewhere, usually
  administrator rights). **Opening** a pcap or pcapng file works without it.
- **Two filters:** the *capture filter* (tcpdump/BPF syntax, e.g. `port 53`) decides what is
  recorded; the *display filter* (e.g. `tcp.port == 443 and not arp`) decides what is shown.
- **Protocols:** Ethernet, VLAN, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS/mDNS/LLMNR/NetBIOS-NS,
  DHCP, HTTP/1.x, SSDP, TLS handshakes and QUIC headers; Wi-Fi frames (radiotap, 802.11
  management, control and data frames).
- **Wi-Fi monitor mode** (see below) for adapters whose driver supports it.
- **Export** to pcapng, which Wireshark and tcpdump can read.

Privacy:

- Packets stay in memory until you export them and are never logged. They are gone when you
  clear them, start a new capture or close the app.
- Values of `Authorization` and `Cookie` headers are hidden in the packet tree, and login
  protocols (FTP, POP3, IMAP, Telnet) are not decoded. The hex view and exported files still
  contain the raw bytes – treat exported captures as confidential.
- Promiscuous mode and monitor mode are off by default and written to the audit log.

Limits:

- No decryption: of HTTPS you see only the handshake (server name, TLS version).
- On Wi-Fi and switched networks you see your own traffic plus broadcast and multicast,
  not the traffic of other devices – also in promiscuous mode.
- A capture stops at 100,000 packets or 256 MB.
- TCP streams are not reassembled ("Follow TCP stream" is missing).

### Wi-Fi monitor mode

In monitor mode the Wi-Fi adapter receives every 802.11 frame on its current channel –
beacons and probes of nearby networks, signal strength, which devices talk to which access
point. The option appears only for adapters whose driver reports support, in practice
mostly on **Linux** (many USB adapters with `mt76`, `ath9k_htc` or `rtl8812au` drivers);
Npcap on Windows supports it only for a few adapters.

- The adapter **leaves its Wi-Fi network** while recording; use a second adapter if you need
  to stay connected.
- It stays on the channel it is on (no channel hopping). On Linux set it first, e.g.
  `sudo iw dev wlan1 set channel 6`.
- **Nothing is decrypted.** Protected data frames (WPA2/WPA3) are shown as encrypted bytes.
  NetScope never sends frames, so there is no deauthentication and no password cracking.

```bash
sudo netscope capture --list                     # "monitor" marks supporting adapters
sudo netscope capture -i wlan1 --monitor -c 200 -w wifi.pcapng
```

## UDP services

UDP has no connections, so NetScope asks each service a small question in its own
protocol and lists it only when a valid answer comes back. Silence can mean a closed
port, a firewall or a lost packet, so it is **never** reported as open.

- Asked: DNS, NTP, NetBIOS, SNMP (v3 discovery, no password), QUIC, SSDP/UPnP, STUN, SIP,
  NAT-PMP, mDNS, CoAP and memcached. Other UDP ports are not scanned.
- Works without administrator rights; off by default (tick *UDP services* in the scan form).
- Devices that speak only SNMP v1/v2c do not answer the discovery and are not listed.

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
