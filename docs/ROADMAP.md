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
- [x] UPnP device description XML (friendly names) – done in M3
- [ ] Local cross-compile checks need a C toolchain since SQLite is bundled

## M3 – Ports and services ✅ (2026-11-28)

- [x] TCP connect scan with profiles: Common (~150), Extended (1–1024 +
      common), Custom (`22,80,8000-8100`) – own lists, not Nmap data
- [x] Limits: max 262 144 probes per scan, rate/concurrency/timeout bounds;
      known-hosts-only mode (hosts from the last discovery)
- [x] Banner grabbing and own data-driven service rules
      (`data/service_probes.json`) with confidence levels
- [x] Raw printing ports (9100, 515) never receive data
- [x] TLS via rustls (ring): version, cipher, certificate details, OS trust
      verdict (self-signed, expired, unknown issuer, name mismatch)
- [x] UPnP friendly names / models from SSDP `LOCATION` (same-IP only)
- [x] SQLite `services` + `scan_services`, CLI `ports`, Scan screen, open
      ports and "Scan ports" shortcut in the device detail

Known limitations / follow-ups:

- [x] Legacy TLS 1.0/1.1 detection (own ClientHello probe) – done in M4
- [x] STARTTLS (SMTP/IMAP) certificates inspected (M11)
- [x] UDP services (DNS, SNMP, …) – done in M10

## M4 – Security ✅ (2026-11-28)

- [x] Data-driven rule engine (`data/security_rules.json`): typed condition
      tree (port, service, product, banner, HTTP, TLS, certificate checks,
      `allOf`/`anyOf`/`not`), texts and remediation in cs/en, evidence per
      finding, confidence capped by how the service was identified;
      29 condition rules + 2 engine rules (`outdated-software-cve`,
      `ssh-weak-algorithms`, produced by code)
- [x] Legacy TLS probe (own ClientHello, reads only ServerHello/Certificate):
      SSL 3.0 / TLS 1.0 / TLS 1.1 and weak suites (NULL, EXPORT, RC4, DES,
      3DES); also inspects certificates of TLS-1.0-only devices
- [x] SMBv1 check (one SMB1 NEGOTIATE, no session), stored in `services.smb_json`
- [x] Findings stored in SQLite (`findings`, `scan_findings`), evaluated after
      every port scan; identity rule+host+port keeps confirmed/ignored across
      re-scans; a complete re-scan marks vanished findings resolved
      (reappearing ones become new again)
- [x] NVD CVE API 2.0 + CISA KEV with offline cache (`reqwest`, rustls/ring):
      product → CPE (`data/cpe_map.json`, checked against the NVD CPE
      dictionary), one query per unique CPE, NVD rate limits respected,
      7-day cache, KEV refreshed daily; automatic after each port scan
      (setting `cveOnlineLookup`, optional `nvdApiKey`), never fails the scan;
      one `outdated-software-cve` finding per service, at most medium confidence
- [x] Risk score 0–100 per host and network (weights + floor of the most
      severe finding, KEV ×1.5, low confidence ×0.5); Tauri commands
      (findings, status, summary, rule catalog, CVE details, data status,
      cancellable manual refresh); CLI `findings` and `cve-update`
- [x] Findings screen: risk overview, vulnerability data status with a
      manual update, filters (severity, status, device), sortable table,
      detail with evidence, remediation, references and CVE list (CVSS, KEV,
      ransomware), confirm / ignore / reopen; dashboard tile, device detail
      and scan result link to it; CVE settings (online lookup, NVD API key);
      links open in the system browser (`opener:allow-open-url`, https only)

Known limitations / follow-ups:

- [x] Open DNS resolver and SNMP checks – done in M10
- [x] STARTTLS (SMTP/IMAP) certificates and legacy TLS checked (M11)
- [x] Opt-in, clearly marked invasive check for SNMP `public` – done in M10
- [x] Opt-in check for anonymous FTP (M11)
- [ ] CVE matching is approximate for forks/backports (e.g. OpenSSH for
      Windows is matched as OpenBSD OpenSSH; distro backports) – findings stay
      at most medium confidence; fake SSH banners are now detected (see the
      SSH follow-up below)
- [ ] The manual CVE update re-checks only the services of the last port scan
- [ ] The NVD API key is stored in plain text in `settings.json` (OS keychain
      would be nicer)

### M4 follow-up – SSH accuracy ✅ (2026-11-28)

- [x] SSH probe: raw identification line (product, version, patch, comment)
      and the server's KEXINIT algorithm offer (no key exchange, no login)
- [x] Banner fingerprint table (`data/ssh_fingerprints.json`): OpenSSH ≥ 6.5
      without curve25519 → banner probably fake → CVE finding low confidence
- [x] `ssh-weak-algorithms` finding from an own algorithm table
      (`data/ssh_algorithms.json`), high confidence
- [x] CVE classification (server / client / both, AV/PR from the CVSS vector,
      disputed, unofficial packages); severity only from server-relevant CVEs,
      local/authenticated one level lower, capped by confidence; KEV only for
      relevant CVEs and not at low confidence; CVSS v3 preferred, version shown
- [x] UI: relevant vs. collapsed client-only / disputed CVEs, KEV caveat, notes
- [x] macOS CI: generic trust error on self-signed certificates → unknown issuer
- [x] Verified live on 192.168.33.1:22: "Weak SSH algorithms" (High, high
      confidence) is the main finding; the CVE finding dropped from Critical
      to Low with low confidence (36 of 57 CVEs relevant, 16 client-only,
      5 disputed, no KEV)

Known limitations / follow-ups:

- [ ] The CVE component (server/client) is a heuristic on the NVD
      description; unclear CVEs count as relevant (`unknown`)
- [ ] The fingerprint table has one rule so far (OpenSSH ≥ 6.5 without
      curve25519); Dropbear and other implementations have none yet
- [ ] Findings from scans made before this change are recomputed only when
      the device is scanned again

### Build maintenance (2026-11-28)

- [x] `src-tauri` library builds as `rlib` only: the template's `staticlib`/
      `cdylib` (iOS/Android) wrote a >1 GB static library on every debug
      build and had grown `target/` to ~96 GB
- [x] target/ growth fixed for good (2026-11-29, it had reached ~103 GB):
      cargo 1.100 keeps one directory per compiled variant
      (`target/<profile>/build/<package>/<hash>`) and never deletes old
      ones – `netscope-app` alone had 158 variants of ~170 MB, plus 43 GB of
      incremental caches. Now (1) dev profile `debug = "line-tables-only"`
      and no debug info for dependencies (artifacts several times smaller),
      (2) `scripts/prune-target.mjs` (`pnpm prune:target`) runs before every
      `pnpm tauri dev` / `pnpm tauri build` and `cargo clean -p`s packages
      with too many variants (workspace crates and the MCP bridge > 12,
      other dependencies > 40); counting directories only, so it is instant
- [x] `tauri-plugin-mcp-bridge` (debug only) builds a large static library
      per variant – covered by the prune limit above

## M5 – History and alerts ✅ (2026-11-28)

Plan: (1) history, (2) scan diff, (3) scheduled scans, (4) notifications,
(5) tray and autostart – one commit each.

- [x] Step 1 – scan history: `Store::list_scans` (newest first, kind filter,
      keyset paging, device/port/finding counts in one query), `scan_detail`,
      `delete_scan` (finished scans only; devices, services and findings
      stay), scans left `running` by a crash are marked failed on start;
      commands `list_scans`, `scan_detail`, `delete_scan`; History screen
      (filter, load older, delete with confirmation) and scan detail page
      (`/history/:scanId`: devices, open ports, findings)
- [x] Step 2 – scan diff: migration `0009` stores a per-scan service
      snapshot (`scan_services.name/product/version`) and, for completed port
      scans, the coverage (probed hosts, port ranges, findings evaluated,
      kept rules) in `scans.coverage_json`; pure diff logic
      (`history::diff`): new / missing / moved devices, opened / closed
      ports, changed services, new / resolved findings; removals only inside
      the newer scan's verified coverage (cancelled scans, other port
      profiles and older scans never produce false "closed"); default base =
      previous completed scan of the same kind and target, or any chosen
      scan; command `scan_diff`; "Changes" tab in the scan detail
      (`?tab=changes`); verified live on 192.168.33.1
- [x] Step 3 – scheduled scans: local time via `jiff` (DST-aware: a missing
      time moves forward by the gap, a repeated time runs once; originally
      `chrono`, replaced after step 5); rules every N
      hours (1–168) / daily / weekly at HH:MM; migration `0010` (`schedules`);
      `scheduler::Scheduler` loop in core (30 s tick + wake, one scheduled
      scan at a time, shares the operation limit with manual scans, missed
      runs run once and the next run counts from now, interrupted runs are
      marked failed on start); discovery, then a port scan of the devices
      found (`known hosts only`, skipped when nothing was found), diffs
      against the previous scan handed to a `ScheduleSink`; scope guard on
      save **and** before every run – local ranges only
      (`scheduler.public_target`); `DiscoveryContext::for_target` (used by
      the discovery command and the scheduler); commands `list_schedules`, `save_schedule`,
      `set_schedule_enabled`, `delete_schedule`, `run_schedule_now`; typed
      `ScheduleRunEvent` (tauri-specta) refreshes open screens; CLI
      `schedule list|add|run`; "Scheduled scans" card on the History screen
      (form, enable, run now, last status/error, link to changes); verified
      live (run now on 192.168.33.1: discovery 4 s + ports 6 s, no changes)
- [x] Step 4 – notifications after scheduled scans: pure
      `scheduler::alerts` decides what is worth one summary notification
      per run (new serious findings – high/critical or KEV, new devices,
      newly open ports and changed services, failed runs; never on the
      first scan of a target, never for devices that did not answer), texts
      in cs/en with Czech plural forms; sent from Rust via
      tauri-plugin-notification in the UI language (no webview permission);
      settings `alerts` (`AlertSettings`, typed via specta) with a master
      switch and four types on the Settings screen; command
      `send_test_notification` (verified: the OS accepted the notification)

Known limitations / follow-ups:

- [ ] Clicking a notification does not open the scan (desktop notification
      actions are not supported by the plugin)
- [ ] In development builds Windows shows notifications under the
      PowerShell app id; the installed app uses its own identifier
- [x] Step 5 – tray, hide on close, autostart: Tauri `tray-icon`; tray
      menu (open, run scheduled scans now, quit) in the UI language,
      tooltip with the next scheduled scan, left click opens the window;
      closing the window hides it while a schedule is enabled and the
      `hideOnClose` setting is on (one-time hint notification); the window
      starts hidden and is shown in setup unless started with `--minimized`
      (used by autostart); commands `get_autostart` / `set_autostart`
      (tauri-plugin-autostart from Rust, no webview permission) and
      `refresh_tray` (after a language change); "Background" card in
      Settings; verified live: close → hidden and still running, autostart
      writes/removes `HKCU\...\Run\NetScope … --minimized`, `--minimized`
      start keeps the window hidden

Known limitations / follow-ups:

- [x] A second launch focuses the running app instead of starting a second
      instance with its own scheduler (`tauri-plugin-single-instance`,
      MIT OR Apache-2.0, registered first; `--minimized` launches stay
      hidden); verified live: hidden in the tray → second launch exits,
      the window comes back
- [x] `chrono` (unmaintained, RUSTSEC-2026-0543) replaced by `jiff` 1.x
      (Unlicense OR MIT): DST handled the RFC 5545 way (a missing time moves
      forward by the gap, a repeated time runs once), tests use the real
      Central European DST rule; `cargo deny check` passes completely
- [ ] Tray clicks are not reported on Linux (menu still works)

## M6 – Reports ✅ (2026-11-28)

Plan: (1) report model, JSON and CSV, (2) HTML template, (3) Tauri commands
and Reports screen, (4) PDF via printing the HTML – one commit each.

- [x] Step 1 – report model, JSON and CSV: `report::build` assembles one
      `Report` from a stored scan (default: latest completed port scan) –
      devices (names, MAC, vendor from discovery), open ports with the
      identification *this* scan saw (service snapshots), findings with rule
      texts in cs/en, risk summary, optional changes since the previous scan;
      options: include ignored/resolved findings, leave out banners (also the
      SSH comment and banner evidence), redact MACs to the vendor part;
      reads the database only, never the network; JSON with `format` +
      `schemaVersion`; CSV per table (devices / services / findings) with
      UTF-8 BOM, `;` + decimal comma for Czech, `,` for English, CRLF,
      control characters removed and formula injection (`= + - @`)
      neutralised; labels in `data/report_texts.json` (test: every enum
      value has a label); CLI `report`; verified on the real database
      (scan 11, 192.168.33.1: 3 findings, diff against scan 9)
- [x] Step 2 – HTML report: `templates/report.html` rendered with
      `minijinja` 3.1 (Apache-2.0, `serde` feature); one self-contained file
      – inline CSS, no scripts, no external resources, own CSP
      `default-src 'none'`; HTML escaping always on (tests: hostile banner,
      HTTP title and evidence stay text), `SemiStrict` undefined handling so
      a misspelt label fails the tests; sections: scan details, risk summary
      with the riskiest devices, findings (severity, KEV, confidence, status,
      evidence, notes, CVEs, remediation, references), devices, open ports
      with TLS/certificate, changes since the previous scan, notes
      (confidence, redaction, legal); Czech dates and decimal commas; A4
      print styles (`@page`, repeated table headers, no split findings);
      CLI `report --format html`; checked in headless Chrome on the real
      database (scan 11: 5 A4 pages when printed)
- [x] Step 3 – Tauri commands and Reports screen: `export_report` builds
      the report first (a missing/running scan fails before any dialog),
      opens the save dialog from Rust (tauri-plugin-dialog, suggested name
      `netscope-<target>-<date>[-<table>].<ext>`, title and filter in the
      report language) on a blocking thread and writes the file there;
      `open_last_report` / `reveal_last_report` act only on the file saved
      last (no path from the webview, no new webview permissions);
      `report::render`, `ReportFormat`, `file_name` shared with the CLI;
      Reports screen (scan picker – newest completed port scan by default,
      `?scan=` preselects; options; HTML / CSV with table / JSON; saved
      confirmation with Open / Show in folder; privacy note) and an
      "Export" button in the scan detail; error texts `errors.report.*`;
      unused `ComingSoon` placeholder removed; verified in the running app
      via Tauri MCP (screen, preselection, IPC error before the dialog);
      the native save dialog was checked by hand (save, open, show in
      folder, cancel)
- [x] Step 4 – PDF by printing the HTML: `print_report` renders the
      report and opens a `report-print-<n>` window that loads it from memory
      through the own URI scheme `netscope-report` (no temporary file; CSP,
      `nosniff` and `no-store` headers; content dropped when the window
      closes); the window has no capabilities (they target `main` only),
      navigation is limited to the report (reference links open in the
      system browser, new windows denied) and the print dialog opens when
      the page has loaded (`Webview::print`); "Create PDF" on the Reports
      screen; verified live on Windows: window "Tisk reportu – 192.168.33.1",
      print dialog with Microsoft Print to PDF, 5 A4 pages

Known limitations / follow-ups:

- [ ] PDF printing verified on Windows (WebView2) only; macOS/Linux are
      covered by CI builds – printing from WKWebView/WebKitGTK still needs a
      manual check
- [ ] The print dialog shows the webview's own header/footer (date, title)
      unless the user turns it off in the dialog
- [ ] Finding notes are generated at scan time and may quote the SSH
      identification line even when banners are left out (product and
      version are shown in the report anyway)

## M7 – Extended mode

Plan: (1) privilege and Npcap/libpcap detection, (2) restart as
administrator, (3) raw packet layer, (4) raw ARP sweep, (5) SYN scan,
(6) OS guess from SYN-ACK – one commit each.

- [x] Step 1 – privilege status: `platform::privilege::is_elevated`
      (Windows token elevation, Unix euid 0); libpcap / Npcap loaded at run
      time with `libloading` (ISC) – nothing linked or bundled, Npcap only
      from `<System32>\Npcap\wpcap.dll` with a restricted DLL search path;
      `CaptureStatus` (available / library missing / permission denied /
      no interface / failed) decided by actually opening a capture on the
      interface of the default route (pcap devices matched by IPv4
      address); extended mode = capture works; `PrivilegeStatus` (mode,
      elevated, capture, OS, program path on Unix); cached command
      `get_privilege_status` (re-check after installing Npcap),
      `get_app_info` uses the cached mode; CLI `privileges`; clickable
      header badge → "Extended mode" card in Settings with status and
      per-OS instructions (Npcap download link, `setcap` on Linux, `sudo` /
      ChmodBPF on macOS); verified in the running app (Npcap not installed
      → "Npcap není nainstalován" with the download link)
- [x] Step 2 – restart as administrator (Windows): `platform::elevate`
      starts the program again through `ShellExecuteExW("runas")` with
      `--wait-for-pid <old pid>` (own Windows argument quoting); the new
      instance waits for the old one to exit **before** the single-instance
      plugin starts (otherwise it would hand over to the old one and quit);
      a cancelled UAC prompt is a translated error; command
      `restart_elevated` (UAC on a blocking thread, then `app.exit`);
      "Restart as administrator" button with a confirmation (running scans
      stop, another admin account means other app data), offered only when
      it helps (Windows, not elevated, Npcap installed)
- [x] Step 3 – raw packet layer (`rawnet`): own Ethernet II / ARP /
      IPv4 / TCP builders and parsers with checksums (bounds-checked, every
      truncated prefix and hostile header length tested, one VLAN tag
      skipped, fragments ignored); routing (`link_for_target`: interface
      whose subnet contains the target, else the default gateway; loopback,
      own addresses and interfaces without a MAC such as VPN tunnels are
      rejected); links through pcap with separate send and receive handles
      (BPF filter on the receiver, Ethernet only); `exchange` sends probes
      at a fixed rate on one blocking thread while another collects
      replies, streams progress, lingers for late answers and stops at
      once on cancel; `arp::resolve` (on-link targets only, optional retry
      of silent hosts, spoofed / unrelated / broadcast replies ignored);
      simulated network for tests; error codes `raw.*` in cs/en
- [x] Step 4 – raw ARP sweep: `DiscoveryOptions.arpSweep` (default off,
      older saved options still parse), new first phase `arpSweep`;
      `discovery::arp_sweep::plan` accepts only ranges inside a subnet of
      one interface (`raw.not_on_link` otherwise) and never asks this
      computer's own address; the link is opened **before** the scan is
      recorded, so a missing Npcap fails without a failed scan in the
      history; ARP request to every address at the scan rate, one retry
      for silent addresses, answers become hosts with source `arp` and MAC
      (vendor via OUI); scans record privilege mode `extended`;
      `DiscoveryContext.raw` (pcap, simulated network in tests); CLI
      `discover --arp-sweep`; "ARP sweep (extended mode)" checkbox on the
      Devices screen, disabled with a link to the explanation in standard
      mode; verified: CLI reports the missing Npcap and an off-link range,
      Devices screen shows the locked option
- [x] Step 5 – SYN scan: `PortScanOptions.technique` (`connect` default,
      `syn`; older saved options still parse); `portscan::syn` sends only
      the SYN, SYN-ACK = open, RST = closed, silence = filtered after one
      retry; the sequence number is a keyed per-scan hash of address and
      port ("cookie") and only replies acknowledging exactly that number
      count (spoofed / stray packets ignored); one random source port per
      scan and a BPF filter `arp or (tcp and dst host <me> and dst port
      <port>)`; next-hop MACs (target or gateway) resolved with ARP on the
      same link, hosts that do not answer ARP count as done; the OS answers
      SYN-ACKs with RST, no connection is ever completed; loopback, own
      addresses and tunnel subnets (interfaces without a MAC) are
      connect-scanned instead (`techniqueFallback` event); identification
      (banners, TLS, …) is unchanged; link opened before the scan is
      recorded, privilege mode `extended` stored; scheduled scans stay on
      TCP connect; CLI `ports --syn`; "SYN scan (extended mode)" checkbox
      on the Scan screen with an explanation and the fallback note;
      verified: CLI reports the missing Npcap, loopback falls back to
      connect, the Scan screen shows the locked option
- [x] Step 6 – OS guess from the SYN-ACK: the SYN now offers the options
      of a normal connect (MSS, SACK, timestamps, window scale) so the
      reply shows the device's own option order; `portscan::os_guess`
      infers the initial TTL (32/64/128/255) and renders the options as
      letters (`M,S,T,N,W`), rules in the own table `data/os_hints.json`
      (Windows, Linux, Unix-like, network device; nothing from Nmap);
      always low confidence with the evidence (TTL, window, options);
      migration `0011` (`host_os`, latest guess per address), saved after
      every SYN scan from the first SYN-ACK of each host; command
      `host_os_guess`; device detail shows "OS guess: … · low confidence"
      with the evidence and a caveat; verified: the command answers in the
      running app after the migration
- [x] ARP sweep verified live with Npcap 1.90 (standard user, Npcap not
      restricted to admins → extended mode without elevation): discovery of
      192.168.33.0/24 with the sweep found 10 devices in 13 s, incl.
      192.168.33.10 that answers ARP only; OS guesses from a SYN scan are
      stored and shown
- [ ] "Restart as administrator" with a real UAC prompt (Npcap here allows
      standard users, so the button is not offered on this machine)

Known limitations / follow-ups:

- [ ] Linux/macOS: the libpcap loader, `geteuid` check and raw frames are
      covered by CI builds and the simulated network only
- [ ] Restarting elevated cannot be tested in `pnpm tauri dev` (the dev
      server stops with the old instance) – use a `tauri build --debug` exe
- [ ] IPv6: no NDP sweep and no IPv6 SYN scan
- [ ] Scheduled scans stay on TCP connect; the OS guess is not in reports

## M8 – Polish and release

Plan: (1) network map, (2) Wi-Fi model + Windows, (3) Wi-Fi macOS + Linux,
(4) Wi-Fi screen and advice, (5) installers and metadata, (6) release
workflow – one commit each. Code signing and auto-update are follow-ups
(no certificates yet; updater later).

- [x] Step 1 – network map: "Network map" screen (`@xyflow/react` 13,
      MIT) built only from existing data (last discovery, interfaces,
      security summary, last port scan) – no backend change; logical star
      layout (gateway in the middle, devices on rings sorted by IP, this
      computer highlighted, placeholder centre without a gateway); device
      type guessed for the icon only (`classifyDevice`: router, printer,
      media, phone, NAS, computer, IoT); node colour by risk level with a
      legend; "only devices with findings" filter; detail panel (IP, MAC,
      vendor, type, OS guess, risk, open ports, links to port scan and
      findings); note that the switch topology is not detected; React
      Flow's colour mode tied to the app theme (it follows the OS theme by
      default); verified in the running app on 192.168.33.0/24
- [x] Step 2 – Wi-Fi model and Windows: `wifi` module (read-only: the OS
      list of networks, optionally after asking for a fresh scan; never
      connects or tries passwords); platforms only report raw BSS entries
      (SSID, BSSID, frequency, RSSI, privacy bit, information elements),
      shared code turns them into `WifiNetwork` (band and channel from the
      frequency, 2.4/5/6 GHz; quality from RSSI; security Open / OWE / WEP
      / WPA / WPA+WPA2 / WPA2 / WPA2+WPA3 / WPA3 and enterprise from the
      RSN/WPA elements; ciphers; WPS; Wi-Fi 4–7 generation; the connected
      access point); IE parser tested against truncated and hostile data;
      Windows through the Native Wifi API (`WlanEnumInterfaces`,
      `WlanGetNetworkBssList`, current connection, optional `WlanScan`),
      service stopped / location permission (Windows 11 24H2+) mapped to
      translated errors; command `wifi_scan`, CLI `wifi`; verified: this
      PC has no Wi-Fi adapter → "no Wi-Fi adapter" (the API path itself is
      covered by tests with sample IEs only)
- [x] Step 3 – Wi-Fi on macOS and Linux: macOS through CoreWLAN
      (`objc2-core-wlan`, Zlib OR Apache-2.0 OR MIT; cached results or a
      fresh scan, channel band → frequency, IEs → the shared parser; all
      networks anonymous → location permission missing); `src-tauri/
      Info.plist` with the local-network and location usage descriptions;
      Linux through nl80211 with own generic-netlink code on `libc` (no new
      crate instead of the planned `neli`): family lookup, station
      interfaces, `GET_SCAN` dump without root, `TRIGGER_SCAN` only when
      `CAP_NET_ADMIN` allows it; message building/parsing is pure and
      tested on every OS (incl. truncated / lying lengths); BSSIDs with
      single-digit parts accepted
- [x] Step 4 – Wi-Fi screen and advice: advice computed in core
      (`wifi::advice`) for the connected network with severity and
      confidence – open network, WEP (high), WPA/TKIP or WPA/WPA2 mixed
      (medium), WPS, weak signal (< -70 dBm), hidden SSID, 5/6 GHz of the
      same network available, 2.4 GHz channel outside 1/6/11, crowded
      channel (≥ 3 overlapping neighbours) with the least-interfered of
      1/6/11 suggested (neighbours weighted by signal); channel usage per
      band; "Wi-Fi" screen: connection card (SSID, BSSID, signal, band,
      channel, standard, security, link speed), advice cards (texts in
      cs/en by code), channel chart per band with the own channel
      highlighted, network table grouped by SSID or per access point,
      sortable by name / channel / signal, security colours, WPS flag; a
      missing adapter is a neutral note, other errors translated;
      verified in the running app (no adapter on this PC) and with sample
      data in tests
- [x] Step 5 – installers and metadata: own app icon (`src-tauri/icons/
      app-icon.svg` → `pnpm tauri icon`, replaces the Tauri logo); bundle
      metadata (publisher, copyright, licence, homepage, category, short /
      long description); Windows NSIS per-user installer (no admin rights)
      in English and Czech with own Czech texts for Tauri's installer
      messages (`src-tauri/nsis/Czech.nsh`, UTF-8 without BOM – Tauri adds
      one) and MSI; macOS minimum 11.0 (CoreWLAN), Info.plist from step 3;
      Linux deb (section `net`), rpm, AppImage; version only in the
      workspace `Cargo.toml` (removed from tauri.conf.json, test
      `version_has_one_source` also checks package.json); repository URL
      fixed to the real repo; bindings export compiled in debug/test only
      (no release warnings); README: installation, unsigned-build warnings
      (SmartScreen, Gatekeeper), Npcap, Windows 24H2 location permission;
      verified: `pnpm tauri build` on Windows produced
      `NetScope_0.1.0_x64-setup.exe` (6 MB) and `NetScope_0.1.0_x64_en-US.msi`
      (8 MB) – built only, not installed
- [x] Step 6 – release workflow: `.github/workflows/release.yml` on a
      `v*` tag or by hand; Windows, macOS Apple Silicon + Intel and Linux
      via `tauri-action`; uploads to a **draft** release only (published by
      hand); `contents: write` for the build job only; all actions pinned
      to commit SHAs; macOS signing/notarization switched on only when the
      Apple secrets exist, otherwise unsigned; `docs/RELEASING.md` (version
      bump, tag, draft check, publish; how to add macOS / Windows signing;
      updater as a follow-up)
- [x] First run of the release workflow (2026-11-29, started by hand): all
      four builds green; draft `v0.1.0` holds the Windows `.exe` + `.msi`,
      macOS `.dmg` + `.app.tar.gz` (Apple Silicon and Intel) and Linux
      `.AppImage`, `.deb`, `.rpm` – not published yet
- [ ] Try the draft's installers on each system before publishing v0.1.0
- [ ] Wi-Fi on macOS/Linux verified by CI builds only – needs a manual
      check on real hardware (macOS also needs the location permission
      prompt, which NetScope does not request yet)
- [ ] Code signing (no certificates yet – see docs/RELEASING.md)
- [x] Automatic updates – see the section below

## Automatic updates (after M8)

- [x] `tauri-plugin-updater` (Rust only – the webview gets no `updater:*`
      permission): commands `update_check`, `update_pending`,
      `update_running_operations`, `update_install` (progress through a
      `Channel`), event `UpdateAvailableEvent`; pure logic in
      `netscope-core::update` (daily interval, plain-text release notes,
      notification texts) with tests; development builds report
      "disabled"; a missing published release counts as "up to date"
- [x] Background check 10 s after start, then at most once a day (also
      while running in the tray); one notification per new version;
      offline/errors only logged; switch `autoUpdateCheck` (default on)
- [x] Settings → Updates: installed version, *Check now*, automatic-check
      switch, found version with release notes (rendered as text),
      install dialog warning about running scans, download progress;
      header badge "New version X" → `/settings#updates`; cs/en texts and
      `errors.update.*`
- [x] Release workflow: `--config src-tauri/tauri.updater.conf.json`
      (`createUpdaterArtifacts`) only when the secret
      `TAURI_SIGNING_PRIVATE_KEY` exists, `updaterJsonPreferNsis`; local
      builds need no key; `docs/RELEASING.md` (key setup, backup, checks)
- [x] Updater key pair generated by the maintainer (2026-11-30): public key
      in `tauri.conf.json`, private key + password as GitHub secrets;
      verified in `pnpm tauri dev` via Tauri MCP (card, badge, install
      dialog error)
- [x] Draft v0.1.0 rebuilt with the updater (2026-11-30): 17 files, signed
      `.sig` for every bundle, `latest.json` with all 11 platform keys
      (Windows points to the NSIS setup); macOS Intel needed a re-run
      because GitHub had no runner available
- [x] Version 0.1.1 prepared to test the update (no functional change)
- [x] End-to-end (2026-12-01): v0.1.0 published and installed (Windows,
      per-user NSIS), v0.1.1 published; the installed app found 0.1.1 under
      Settings → Updates, downloaded, verified and installed it and restarted
      as 0.1.1. macOS jobs again needed a re-run (no GitHub runner)
- [ ] Updates on macOS/Linux verified by CI builds only (same as Wi-Fi)

## Router UPnP check (after M8)

- [x] Core `netscope-core::upnp_igd`: SSDP search for
      `InternetGatewayDevice:1/2`, description → `WANIPConnection:2/1` or
      `WANPPPConnection:1` control URL (same IP as the SSDP answer, also for
      `URLBase` and absolute URLs), SOAP `GetExternalIPAddress` and
      `GetGenericPortMappingEntry` only (`SoapAction` has no write action –
      tested); scope guard (local addresses only), max. 4 routers,
      256 entries, 3 s per request, 64 KiB answers, cancellable
- [x] WAN address classified public / private (double NAT) / CGNAT /
      unknown (0.0.0.0); the public IP is never logged nor put in evidence;
      the CLI hides it unless `--show-ip`
- [x] Findings `upnp-port-mapping` (medium) and `upnp-risky-port-mapping`
      (high: RDP, VNC, SSH, Telnet, SMB, FTP, databases); confidence high for
      a public WAN, medium unknown, low behind another NAT (with a note);
      disabled mappings only shown; texts in `security_rules.json`
- [x] Migration 0012 `upnp_checks` (result JSON per scan), scan kind
      `upnp` in the history, `is_new` against the previous check;
      `ScanCoverage` with optional hosts/ports and `only_rules` so router
      checks and port scans never resolve each other's findings
- [x] Tauri `start_upnp_check` (operation, cancellable) and
      `last_upnp_check`; CLI `netscope-cli upnp [--db] [--show-ip]`
- [x] Card "Router and UPnP" on My network: check button, router and WAN
      type, mappings with device names, lease and risk / new / disabled
      badges, advice for no UPnP, no mappings, double NAT, unknown WAN;
      cs/en texts; Vitest tests
- [x] Live check (2026-12-03) on a TP-Link Archer C80: found the router;
      it reports WAN 0.0.0.0 (access point mode) and ends an empty list with
      fault 501 instead of 713 – both handled and covered by a test
- [x] UI checked in the running app by the user (2026-12-03; Tauri MCP was
      not connected)
- [ ] Follow-ups: router check in scheduled scans with an alert "new port
      mapping"; UPnP section in the HTML/PDF report and the history
      "Changes" tab; IPv6 pinholes (`WANIPv6FirewallControl`); NAT-PMP / PCP
      (Apple and some other routers)

## Dark mode (after M8)

- [x] Theme setting "system / light / dark" (default: system) in the
      header and in Settings → Appearance; saved with the other settings,
      cached in `localStorage` so a dark window does not flash light on start
- [x] "System" follows Windows/macOS live (`prefers-color-scheme`); the
      native title bar follows the choice (`window.setTheme`, capability
      `core:window:allow-set-theme`); network map follows the app theme
- [x] Semantic status colours `success` / `warning` / `info` with light and
      dark shades instead of fixed emerald/amber/red/sky classes; HTML/PDF
      reports stay light (meant for printing)
- [x] Vitest tests (theme resolution, cache, switcher); checked in the
      running app via Tauri MCP (My network, Findings, Map, Settings in
      light, dark and system mode)

## M9 – Packet capture ("Wireshark-lite")

Own Rust code from public specifications (RFCs, pcapng spec); no Wireshark
(GPL) code. Live capture needs extended mode; opening capture files does not.

- [x] Step 1 – capture engine (`netscope-core/src/capture/`): pcap packets
      with time and original length, optional promiscuous mode and driver
      drop counters; `PacketSource` trait (live pcap, mock in tests);
      in-memory buffer with packet and memory limits; recording loop with
      cancellation and batched UI events; capture device list matched to
      OS interfaces (incl. Linux `any`)
- [x] Step 2 – dissectors L2–L4 with field offsets (`capture/dissect/`):
      Ethernet II / 802.3 + LLC, VLAN (QinQ), Linux SLL/SLL2, BSD loopback,
      raw IP, ARP/RARP, IPv4 (options, fragments, TSO), IPv6 (extension
      headers), ICMP, ICMPv6 (NDP options), TCP (flags, options), UDP;
      Source/Destination/Protocol/Info columns in the batched summaries;
      tests incl. every truncation and 12 000 random/mutated packets
- [x] Step 3 – application protocols: DNS/mDNS/LLMNR/NetBIOS-NS (name
      compression with loop guard, also DNS over TCP), DHCPv4 options,
      HTTP/1.x and SSDP (Authorization/Cookie values hidden), TLS records
      and handshake (Client/Server Hello: version, SNI, ALPN, cipher suites,
      GREASE; TLS 1.2 certificates; alerts; split records), QUIC header;
      login protocols (FTP/POP3/IMAP/Telnet) deliberately not dissected
- [x] Step 4 – display filter language (`capture/filter/`: fields,
      `ip.addr`/`tcp.port`-style virtual fields, == != < <= > >= contains
      matches, and/or/not, CIDR networks, MACs, `frame contains`; errors
      with kind and position; nesting limit), statistics (protocol
      hierarchy, Ethernet/IP/TCP/UDP conversations, packets over time),
      pcapng writer, pcap + pcapng reader as a `PacketSource` (both byte
      orders, ns resolution, mixed interfaces, truncated files)
- [x] Exported pcapng checked with an independent reader (tcpdump); Wireshark
      itself not tried yet (not installed on the dev machine)
- [x] Step 5 – current capture held in the backend (`capture/current.rs`:
      one capture, busy guard, rows by range, packet detail, incremental
      display filter, statistics, pcapng export); Tauri commands with the
      capture notice and extended mode enforced in the backend, every live
      capture in the audit log (promiscuous mode and capture filter noted),
      open/save through backend dialogs only; CLI `capture` (live, `--list`,
      `--write`) and `read` (`-Y` filter, `--detail`, `--stats`)
- [x] Step 6 – "Capture" tab (`src/features/capture/`): notice screen
      (confirmed in the backend), toolbar (interface, BPF presets,
      promiscuous mode with warning, Start/Stop, open, export pcapng,
      clear, counters, stop reasons), extended-mode hint with file opening
      still available, display filter validated while typing and applied
      incrementally during recording, virtualized packet list
      (`@tanstack/react-virtual`, protocol colours, follow new packets,
      keyboard), detail tree + hex view with two-way highlighting, field
      names in Czech, statistics (protocol hierarchy, packets over time,
      conversations); the capture survives leaving the screen or a reload
- [x] Step 7 – tests of the capture store and screens (notice, missing
      extended mode, toolbar, filter, virtualized list and keyboard, tree ↔
      hex highlighting, statistics), README; fixes: a recording orphaned by a
      window reload is stopped and shown, cancelled file dialog no longer
      interrupts restoring, filter spinner after a new capture, untranslated
      texts in the packet tree
- [x] Open and export through the system dialogs checked in the running app
- [x] HTTP headers no longer show their name twice in the packet tree
      (`Host: Host: example.com`)
- [x] Update `serde_json` to 1.0.157 (RUSTSEC-2026-0649, -0650, -0659) and the
      yanked `sha2` 0.11.2 to 0.11.3
- [x] Step 8 – Wi-Fi monitor mode (mainly Linux): optional
      `pcap_can_set_rfmon` / `pcap_set_rfmon` (missing → unavailable),
      `monitor` flag per capture interface, `MonitorUnsupported` error,
      monitor mode noted in the audit log; option in the toolbar only for
      adapters that report support, with a warning (adapter leaves its
      network, current channel only, nothing decrypted); CLI `--monitor`;
      radiotap (aligned fields: TSFT, flags incl. FCS and padding, rate,
      channel, signal/noise, MCS, VHT) and 802.11 dissectors (frame
      control, address roles by DS bits, sequence, QoS, HT control;
      beacons/probes/association/authentication/deauthentication with
      SSID, rates, channel, country, RSN ciphers and AKMs incl. SAE/OWE,
      vendor elements; data frames through LLC/SNAP to IP; protected
      payloads shown as encrypted bytes); `wlan`/`radiotap` filters,
      `wlan.addr`, Wi-Fi conversations; no decryption, no frame injection
- [ ] Live monitor-mode capture tried on Linux with a supporting adapter
      (not possible on the Windows dev machine)

## M10 – UDP services

- [x] Step 1 – UDP scan engine (`portscan/udp/`): plain sockets, no admin
      rights; a port is open only when the service's own protocol answers with
      the right transaction id, ICMP unreachable means closed, silence is
      never reported; rate limit, one retry and cancellation shared with the
      TCP scan
- [x] Step 2 – own probes for 12 services (DNS, NTP, NetBIOS, SNMPv3
      discovery, QUIC, SSDP, STUN, SIP, NAT-PMP, mDNS, CoAP, memcached), no
      amplification queries; versions of dnsmasq, Unbound, BIND, PowerDNS
      Recursor, Knot Resolver, ntpd, NTPsec and memcached matched with CVEs
- [x] Step 3 – `udp` scan option (off by default), rules for UDP services
      (open DNS resolver, SNMP, NAT-PMP, NTP control queries, NetBIOS, SIP),
      `port` conditions match TCP only, history and finding resolution keep
      TCP and UDP coverage apart; CLI `ports --udp`
- [x] Step 4 – scan form, UDP details of a service, scheduled scans, reports
- [x] Step 5 – opt-in invasive check for the default SNMP community `public`:
      off by default, switched on in Settings through one backend command
      (stored in the database, not in settings.json), one read-only SNMPv2c
      request per device that answered SNMP, no other community; switching and
      every use in the audit log; finding `snmp-default-community` (high)

Known limitations / follow-ups:

- [ ] Devices that speak only SNMPv1/v2c do not answer the SNMPv3 discovery,
      so they are neither listed nor checked for `public`
- [ ] The SNMP check has only been tried against a test agent, not a real device

## M11 – STARTTLS and anonymous FTP

- [x] Step 1 – `portscan/starttls.rs`: SMTP, IMAP, POP3 and FTP (`AUTH TLS`)
      are asked what they offer before encryption; certificates, legacy TLS
      versions and weak ciphers are then inspected behind STARTTLS with the
      same code as on TLS-only ports (migration 0016)
- [x] Step 2 – rules `mail-login-cleartext`, `smtp-no-starttls` and
      `ftp-tls-optional`; `ftp-cleartext` only when FTP offers no encryption
- [x] Step 3 – opt-in invasive check for anonymous FTP: off by default, one
      sign-in attempt as `anonymous` per FTP server (inside TLS if offered),
      no files touched, every use in the audit log; an unclear answer never
      resolves an older finding `ftp-anonymous` (medium)
- [x] Step 4 – service detail, settings, HTML/CSV reports, CLI

Known limitations / follow-ups:

- [x] Tried against independent servers on localhost: aiosmtpd (STARTTLS,
      sign-in before encryption) and pyftpdlib (anonymous sign-in); this
      showed that slow greetings hid STARTTLS, now fixed
- [ ] IMAP, POP3 and FTP with `AUTH TLS` have only been tried against test
      servers written for NetScope
- [ ] Whether an FTP server *requires* encryption cannot be told without
      signing in, so `ftp-tls-optional` stays informational
- [ ] STARTTLS of LDAP, XMPP, PostgreSQL and MySQL is not checked

## Release v0.2.0

First release with new features since v0.1.0: router UPnP check, dark mode,
packet capture (M9), UDP services (M10), STARTTLS and anonymous FTP (M11).
Migrations 0012–0016 are only added, none of the released ones changed.

- [x] Version bump, README status
- [x] Draft built by the release workflow and checked (2026-12-23): 17 files,
      all 11 platform keys in `latest.json` match their `.sig` and the
      updater key; the macOS Intel job got a runner only on the fourth
      attempt and its files were moved from a second draft by hand
- [x] Published (2026-12-24); public `latest.json` and all update downloads
      reachable without signing in
- [x] Update from v0.1.1 tried on Windows by the user (2026-12-24)

## Review after v0.2.0 (2026-12-24, released in v0.2.1)

- [x] Fewer false positives: CVEs of other operating systems and client
      programs left out, a port number alone never weighs more than Low,
      private self-signed certificates only informational; RDP, SMB,
      NetBIOS, MQTT, ADB and databases are confirmed by the first message
      of their protocol (no sign-in)
- [x] Addresses 100.64.0.0/10 (carrier NAT, Tailscale) are not judged as
      public; scanning them still needs confirmation
- [x] Router UPnP check: every WAN connection is read, a refusal or a lost
      answer no longer resolves findings
- [x] A device keeps one record when its MAC address becomes known
- [x] Exports and reports replace an older file only when fully written;
      reports with shortened MAC addresses leave out the SNMP engine ID
- [x] Speed: capture statistics count only new packets, the display filter
      uses up to four threads, scan results are stored faster, pages with
      charts and the map load when first opened
- [x] Every screen tried in the running app on Windows; SMB, NetBIOS and RDP
      confirmed against a real Windows computer
- [ ] MQTT and ADB have only been tried against test answers written for
      NetScope
- [ ] Routers with several WAN connections only tried with a fake router

## Release v0.2.1

Bug fixes and speed only (see the review above), no new migration.

- [x] Version bump
- [x] Draft built by the release workflow and checked: 17 files, every
      signature verified against the updater key (macOS jobs needed one
      re-run, no free runner)
- [x] Published (2026-12-24); public `latest.json` and all update downloads
      reachable without signing in
- [x] Update from v0.2.0 tried on Windows by the user (2026-12-24)
