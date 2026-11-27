# NetScope – Roadmap

Milestones are worked on in order; a milestone starts only after the previous
one is finished and approved. Checkboxes track progress.

## M0 – Foundation ✅ (2026-11-27)

- [x] Tauri 2 + React + TypeScript + Vite scaffold
- [x] Cargo workspace: `netscope-core`, `netscope-cli`, `src-tauri`
- [x] Tailwind CSS v4 + shadcn/ui (button, card, badge, separator, dialog)
- [x] i18n cs/en (`react-i18next`), language persisted via `tauri-plugin-store`
- [x] Typed IPC with `tauri-specta` → generated `src/lib/bindings.ts`
- [x] First command `get_app_info` (version, OS, privilege mode)
- [x] Serializable error with i18n code (`ErrorPayload`)
- [x] Tauri plugins installed: store, dialog, notification, fs, autostart, opener
      (only `store` has permissions so far – others get them in their milestone)
- [x] Strict CSP, minimal capabilities
- [x] Tauri MCP bridge (registered only in debug builds)
- [x] App shell: sidebar navigation, privilege-mode badge, language switch,
      placeholder screens, first-run legal notice
- [x] ESLint, Vitest + Testing Library, rustfmt, clippy
- [x] `deny.toml` (license allow-list, advisories, banned crates)
- [x] GitHub Actions CI (Windows, macOS, Linux)
- [x] README, LICENSE-MIT, LICENSE-APACHE

## M1 – Diagnostics ✅ (2026-11-27)

- [x] Network interfaces, default gateway, DNS servers (`netdev`); unspecified
      tunnel "gateways" (0.0.0.0 / ::) are hidden
- [x] Ping without admin rights: Windows `IcmpSendEcho2`/`Icmp6SendEcho2`,
      Linux/macOS unprivileged ICMP datagram sockets; automatic TCP ping fallback
- [x] Traceroute (IPv4): Windows via IP Helper TTL, Linux via `IP_RECVERR`
      error queue, macOS via ICMP datagram socket
- [x] DNS lookup (`hickory-resolver`): A/AAAA/CNAME/MX/TXT/NS/PTR, system or
      chosen server, NXDOMAIN / no-records reported as answers
- [x] Latency / packet loss / jitter statistics
- [x] Scope guard for diagnostics: single host only, hard limits on count,
      interval, timeout and hops (`scope::diagnostic`)
- [x] Cancellable operations streamed over Tauri `Channel` (`ops::OperationRegistry`)
- [x] CLI: `interfaces`, `ping`, `trace`, `dns`
- [x] "My network" screen with gateway test; Diagnostics screen (Ping with
      chart, Traceroute, DNS)

Known limitations / follow-ups:

- [ ] Linux/macOS ICMP and traceroute are verified by CI (compile + localhost
      tests) only, not manually on real hardware yet
- [ ] IPv6 traceroute
- [ ] Persist diagnostic results (SQLite arrives in M2)

## M2 – Device discovery ✅ (2026-11-27)

- [x] Scope guard for ranges: private/link-local/loopback allowed, public
      (incl. CGNAT) needs confirmation recorded in the audit log, multicast and
      reserved space forbidden, max /16, IPv6 ranges rejected; scan rate and
      concurrency limits
- [x] Ping sweep (bounded concurrency + rate limit, cancellable) with ARP-nudge
      fallback when ICMP is unavailable
- [x] OS neighbour tables: Windows `GetIpNetTable2`, Linux `/proc/net/arp`,
      macOS `arp -an` – finds devices that block ping
- [x] mDNS/DNS-SD (`mdns-sd`), SSDP M-SEARCH (per interface, works with a VPN
      as default route), NetBIOS node status, reverse DNS
- [x] OUI vendor database (`scripts/update-oui.mjs` → `data/oui.tsv`),
      randomized-MAC detection
- [x] SQLite persistence (`sqlx` + migrations): scans, hosts (identity by MAC),
      names, services, audit log
- [x] CLI `discover`, Devices screen (suggested subnets, method toggles,
      live progress, sortable table, device detail, public-range confirmation)

Known limitations / follow-ups:

- [ ] Linux/macOS neighbour tables and mDNS verified by CI only
- [ ] IPv6 neighbours (NDP) are not listed yet
- [ ] UPnP device description XML (friendly names) – planned with M3
- [ ] Local cross-compile checks need a C toolchain since SQLite is bundled

## M3 – Ports and services

- [ ] TCP connect scan with profiles (top 100 / top 1000 / custom)
- [ ] Banner grabbing, own service probes
- [ ] TLS and certificate info

## M4 – Security

- [ ] Data-driven rule engine
- [ ] NVD + CISA KEV with offline cache
- [ ] Risk score, findings screen with remediation

## M5 – History and alerts

- [ ] Scan history and diff
- [ ] Notifications, scheduled scans, tray, autostart

## M6 – Reports

- [ ] HTML (template), PDF (print HTML), JSON, CSV export

## M7 – Extended mode

- [ ] Admin detection, "restart as administrator"
- [ ] Npcap detection (not bundled), SYN scan, raw ARP

## M8 – Polish and release

- [ ] Network map (React Flow)
- [ ] Wi-Fi analysis (Windows WLAN API, macOS CoreWLAN, Linux nl80211)
- [ ] Signing, installers, auto-update, release via GitHub Actions
