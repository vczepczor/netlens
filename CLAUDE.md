# NetScope – desktopový skener sítě (diagnostika + bezpečnost)

> Finální název projektu je **NetScope** (zvoleno 2026-11-27). Crate názvy: `netscope-core`, `netscope-cli`.

## Jak se mnou komunikovat (DŮLEŽITÉ)

- Jsem **začátečník**. Mluv se mnou **česky**, krátce vysvětli *co* děláš a *proč*. Nové pojmy (např. „async“, „trait“, „IPC“, „SYN scan“) vysvětli jednou větou, když se poprvé objeví.
- Pracuj **po malých krocích**. Na začátku každého milníku použij plan mode, ukaž mi plán a počkej na souhlas.
- **Před přidáním nové závislosti** (crate/npm balíček) mi řekni, k čemu je a jakou má licenci.
- Po každém kroku mi napiš, jak si změnu **sám vyzkouším** (jaký příkaz spustit, kam kliknout).
- Když něco nejde nebo si nejsi jistý, řekni to na rovinu. Nehádej API – ověř si ho přes **Context7** (Tauri 2 se hodně liší od Tauri 1!).
- Kód, názvy a komentáře v kódu piš **anglicky** (projekt je open-source). Vysvětlení pro mě česky.

## Co aplikace dělá

Multiplatformní desktopová aplikace (Windows, macOS, Linux) pro domácí uživatele, IT adminy menších firem a security nadšence:

1. **Hledání zařízení** – ping sweep, ARP tabulka, mDNS, SSDP/UPnP, NetBIOS, výrobce podle MAC (OUI), mapa sítě.
2. **Porty a služby** – TCP connect scan, banner grabbing, rozpoznání služby a verze, info o TLS certifikátu.
3. **Diagnostika** – info o rozhraních a bráně, ping, traceroute, DNS lookup, latence/ztrátovost, (později Wi-Fi analýza).
4. **Bezpečnostní kontroly** – rizikové otevřené služby, slabé TLS, expirované/self-signed certifikáty, párování verzí se známými CVE, skóre rizika a doporučení k nápravě.
5. **Data** – historie skenů v SQLite, porovnání skenů (nové zařízení / nový port / změna služby), upozornění, plánované skeny s během v tray, export reportu (HTML, PDF, JSON, CSV).
6. **UI** v češtině a angličtině s přepínáním.

### Co aplikace NIKDY nedělá (etické a právní mantinely)

- **Žádné exploity**, žádné zneužití zranitelností, žádný brute-force ani zkoušení hesel, žádné DoS.
- Kontroly jsou **pasivní nebo neinvazivní** (připojení, přečtení banneru/certifikátu, porovnání verze s databází).
- Případné „invazivnější“ kontroly (např. SNMP community `public`, anonymní FTP) jsou **vypnuté ve výchozím stavu**, v UI jasně označené a vyžadují explicitní zapnutí.
- **Scope guard** (viz níže) je povinný a nesmí jít obejít z frontendu.

## Tech stack

| Vrstva | Technologie |
|---|---|
| Desktop shell | **Tauri 2** |
| Backend / engine | **Rust** (stable), `tokio` async runtime |
| Frontend | **React + TypeScript + Vite**, Tailwind CSS, shadcn/ui |
| Stav a data ve FE | TanStack Query (volání backendu), Zustand (UI stav) |
| Tabulky / grafy / mapa | TanStack Table, Recharts, React Flow (`@xyflow/react`) pro mapu sítě |
| i18n | `react-i18next`, soubory `src/i18n/cs.json`, `src/i18n/en.json` |
| Typy FE↔BE | generované z Rustu (`tauri-specta` + `specta`; když nebude stabilní, `ts-rs`) – **nikdy nepiš TS typy pro IPC ručně** |
| Databáze | SQLite přes `sqlx` (s migracemi) v Rust backendu |
| Tauri pluginy | notification, dialog, fs, store (nastavení), autostart, později updater; tray přes vestavěné Tauri 2 tray API |

Doporučené Rust crates (před použitím ověř aktuální verzi a licenci):
`tokio`, `tokio-util` (CancellationToken), `futures`, `thiserror`, `anyhow`, `serde`, `tracing`, `netdev` (rozhraní, brána), `surge-ping` (ICMP), `hickory-resolver` (DNS), `mdns-sd` (mDNS), `ipnetwork` (rozsahy IP), `tokio-rustls` + `x509-parser` (TLS/certifikáty), `reqwest` s rustls (NVD/KEV API), `sqlx` (sqlite), `minijinja` (HTML report), `windows` crate (Windows API: IP Helper, ICMP, WLAN).

## Architektura

```
netlens/
├── CLAUDE.md
├── docs/ROADMAP.md            # milníky s checkboxy – průběžně aktualizuj
├── src/                       # React frontend
│   ├── app/                   # routing, layout, providers
│   ├── features/              # dashboard, devices, scan, diagnostics, findings, history, reports, settings
│   ├── components/ui/         # shadcn komponenty
│   ├── lib/bindings.ts        # GENEROVANÉ typy a příkazy z Rustu – needitovat ručně
│   └── i18n/                  # cs.json, en.json
├── src-tauri/                 # Tauri aplikace – jen tenká vrstva
│   ├── src/lib.rs             # builder, pluginy, registrace příkazů
│   ├── src/commands/          # #[tauri::command] – volají netlens-core
│   ├── capabilities/          # Tauri 2 oprávnění – minimální!
│   └── tauri.conf.json
└── crates/
    ├── netlens-core/          # VEŠKERÁ logika, nezávislá na Tauri
    │   ├── scope/             # scope guard
    │   ├── discovery/         # ping sweep, ARP, mDNS, SSDP, NetBIOS, OUI
    │   ├── portscan/          # TCP connect, bannery, service probes, TLS
    │   ├── diag/              # ping, traceroute, DNS, rozhraní
    │   ├── security/          # pravidla, CVE matching, skóre rizika
    │   ├── store/             # SQLite, migrace, diff skenů
    │   ├── report/            # HTML/JSON/CSV export
    │   ├── scheduler/         # plánované skeny
    │   └── platform/          # traity + implementace pro windows/macos/linux
    └── netlens-cli/           # malé CLI nad core – pro rychlé testování bez UI
```

### Pravidla architektury

1. **Všechna síťová práce je v Rustu** (`netlens-core`). Frontend nikdy nedělá síťová volání na skenované cíle.
2. `src-tauri` je tenká vrstva: převezme vstup, zavolá core, vrátí výsledek. Žádná business logika v commandech.
3. **Dlouhé operace** (skeny) běží jako async úlohy:
   - průběh posílej do FE přes `tauri::ipc::Channel` (streamování událostí: nalezen host, port, progress %),
   - každý sken jde **zrušit** (`CancellationToken`),
   - souběžnost omez `tokio::sync::Semaphore`, timeouty a rate limit jsou konfigurovatelné.
4. **Platformně specifický kód** schovej za trait v `platform/` a `#[cfg(target_os = ...)]`. Zbytek kódu o OS neví.
5. **Chyby**: `thiserror` v core, `anyhow` jen v binárkách. Do FE posílej serializovatelnou chybu s kódem pro i18n. **Žádné `unwrap()`/`expect()`** v produkčním kódu (v testech OK).
6. Tauri **capabilities** drž minimální, CSP striktní, žádný vzdálený obsah ve webview.
7. Logování přes `tracing`; nikdy neloguj citlivá data.

### Model oprávnění – hybrid

| Úroveň | Funguje bez admina? | Jak |
|---|---|---|
| **Standard** (výchozí) | ✅ ano | TCP connect scan; ICMP přes OS API (Windows `IcmpSendEcho2`, Linux/macOS neprivilegovaný ICMP socket přes `surge-ping`, fallback TCP ping); ARP z OS cache (Windows `GetIpNetTable2`/`SendARP`, Linux `/proc/net/arp`, macOS systémová tabulka); mDNS, SSDP, NetBIOS, DNS; traceroute přes OS mechanismy |
| **Rozšířený** (později, milník M7) | ❌ vyžaduje admin/root | SYN scan, raw ARP sweep, OS fingerprinting. Na Windows navíc **Npcap**. |

- UI vždy ukáže, v jakém režimu běží, a u nedostupných funkcí vysvětlí proč + nabídne „Restartovat jako správce“.
- **Npcap NEBALÍME do instalátoru** – bezplatná licence nedovoluje redistribuci. Aplikace jen zjistí, jestli je nainstalovaný, a odkáže uživatele na npcap.com.

### Scope guard (povinné)

- Výchozí povolený rozsah = **lokální podsítě** (privátní rozsahy RFC 1918, link-local, IPv6 ULA) zjištěné z rozhraní.
- Cíl mimo privátní rozsahy (veřejná IP/doména) vyžaduje v UI **potvrzení, že uživatel má oprávnění** daný cíl skenovat; potvrzení se uloží do audit logu.
- Limity: max. velikost rozsahu v jednom skenu (např. /16), výchozí rate limit, rozumné timeouty.
- Guard je v `netlens-core/scope` a **každý** sken jím musí projít – pokryj to testy.
- Při prvním spuštění zobraz krátké upozornění: skenovat smíš jen sítě, které vlastníš nebo máš povolení skenovat.

### Bezpečnostní kontroly a CVE

- Pravidla jsou **data-driven**: každé má `id`, `severity` (info/low/medium/high/critical), podmínku, název a popis v cs/en, doporučení k nápravě a odkazy.
- Příklady pravidel: Telnet/FTP otevřené, SMBv1, RDP/VNC dostupné, UPnP vystavené, otevřený DNS resolver, HTTP admin bez HTTPS, TLS 1.0/1.1, slabé šifry, expirovaný/self-signed certifikát, databáze (MySQL, Postgres, Redis, MongoDB) dostupné v síti.
- Detekce verzí TLS: `rustls` staré verze neumí – pro zjištění podpory TLS 1.0/1.1 použij vlastní minimální ClientHello sondu (jen handshake, žádná data).
- **CVE**: NVD API 2.0 (vyhledání podle CPE z detekované služby/verze) + CISA KEV katalog (zvýrazni aktivně zneužívané). Výsledky cachuj v SQLite, aplikace musí fungovat i **offline** (s poslední cache). API klíč NVD volitelně v nastavení.
- U každého nálezu uváděj **míru jistoty** – detekce verze z banneru může být nepřesná.

### Licence (projekt je open-source)

- Projekt: **MIT OR Apache-2.0** (standard v Rust světě).
- Závislosti jen s permisivní licencí (MIT, Apache-2.0, BSD, ISC, Zlib, MPL-2.0, Unicode). Hlídá to `cargo deny` – udržuj `deny.toml`.
- **Nekopíruj data ani kód z Nmapu** (`nmap-service-probes`, `nmap-os-db`, NSE skripty) – jsou pod licencí NPSL. Service probes piš vlastní.
- OUI databázi výrobců stahuj z veřejného registru IEEE (skript v `scripts/`), přibal do aplikace.

## Data model (základ)

- `Scan` – id, typ, cíl/rozsah, režim oprávnění, start/konec, stav, profil.
- `Host` – ip, mac, vendor, hostname(y), zdroj objevení (arp/mdns/…), os_guess, first_seen, last_seen.
- `Service` – host, port, protokol, název, produkt, verze, banner, TLS info, confidence.
- `Finding` – rule_id, severity, host/service, evidence, cve_ids, kev flag, doporučení, stav (nový/potvrzený/ignorovaný).
- `DiagnosticResult` – typ (ping/trace/dns), cíl, výsledky, čas.
- `ScanDiff` – přidané/odebrané hosty, nové/zavřené porty, změněné služby → zdroj upozornění.

## Příkazy

```bash
pnpm install                  # závislosti frontendu
pnpm tauri dev                # spustí aplikaci ve vývojovém režimu
pnpm tauri build              # produkční build pro aktuální OS

cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check              # licence + známé zranitelnosti závislostí

pnpm lint && pnpm typecheck && pnpm test   # ESLint, tsc, Vitest

cargo run -p netlens-cli -- discover 192.168.1.0/24   # rychlý test enginu bez UI
pnpm prune:target             # úklid starých variant v target/ (běží i automaticky před tauri dev/build)
```

Vývoj probíhá na **Windows** (PowerShell). Příkazy piš tak, aby fungovaly ve Windows; skripty preferuj v Rustu nebo Node, ne v bash.

## Definice hotového kroku

Krok je hotový, až když:
1. `cargo fmt`, `clippy` bez varování, `cargo test`, `pnpm lint`, `pnpm typecheck`, `pnpm test` projdou,
2. nová logika v `netlens-core` má testy (síťové testy proti lokálním mock serverům na `127.0.0.1`, ne proti reálné síti),
3. nové texty v UI jsou v **obou** jazycích (`cs.json` i `en.json`),
4. ověřil jsi UI v běžící aplikaci přes **Tauri MCP** (screenshot, DOM, IPC logy), pokud se změna týká UI,
5. aktualizoval jsi `docs/ROADMAP.md`,
6. udělal jsi **commit** (Conventional Commits, např. `feat(discovery): add mDNS browsing`). **Push na GitHub až po mém souhlasu.**

## Nástroje Claude Code v tomto projektu

- **Context7** – vždy, když píšeš kód pro Tauri 2, tokio, sqlx, React, shadcn, TanStack, react-i18next. Neodhaduj API z paměti.
- **Tauri MCP** (`@hypothesi/tauri-mcp-server` + crate `tauri-plugin-mcp-bridge`) – ladění běžící aplikace: screenshoty, DOM, IPC volání, logy. Bridge plugin registruj **jen v debug buildu** (`#[cfg(debug_assertions)]`), v `tauri.conf.json` je `"withGlobalTauri": true`.
- **GitHub** (`gh` CLI / GitHub plugin) – issues pro milníky, PR, GitHub Actions.
- **LSP pluginy** (rust-analyzer, TypeScript) – používej pro navigaci a kontrolu chyb.
- **security-guidance** plugin hlídá bezpečnost generovaného kódu – jeho varování ber vážně.
- Až se ustálí postup přidávání bezpečnostních pravidel a service probes, navrhni mi z toho **projektové skills** (`.claude/skills/add-security-rule`, `.claude/skills/add-service-probe`).

## Roadmapa (detail a stav v `docs/ROADMAP.md`)

- **M0 – Základ**: scaffold Tauri 2 + React TS, workspace s `netlens-core` a `netlens-cli`, Tailwind + shadcn, i18n cs/en, tauri-specta bindings, Tauri MCP bridge, `deny.toml`, GitHub Actions (lint + test na Windows/macOS/Linux), README, LICENSE.
- **M1 – Diagnostika**: rozhraní a brána, ping, traceroute, DNS lookup, latence. První obrazovka „Moje síť“.
- **M2 – Hledání zařízení**: ping sweep + ARP cache + mDNS + SSDP + NetBIOS, OUI výrobci, scope guard, seznam zařízení, ukládání do SQLite.
- **M3 – Porty a služby**: TCP connect scan s profily (top 100 / top 1000 / vlastní), banner grabbing, vlastní service probes, TLS a certifikáty.
- **M4 – Bezpečnost**: engine pravidel, NVD + KEV s offline cache, skóre rizika, obrazovka nálezů s doporučeními.
- **M5 – Historie a upozornění**: historie skenů, diff, notifikace, plánované skeny, tray, autostart.
- **M6 – Reporty**: export HTML (šablona), PDF (tisk HTML), JSON, CSV.
- **M7 – Rozšířený režim**: detekce admin práv, „restart jako správce“, detekce Npcap, SYN scan, raw ARP.
- **M8 – Doladění a vydání**: mapa sítě (React Flow), Wi-Fi analýza (Windows WLAN API, macOS CoreWLAN, Linux nl80211), podepisování, instalátory, auto-update, release přes GitHub Actions.

Postupuj milník po milníku. Neskákej dopředu, dokud není předchozí milník hotový a odsouhlasený.

## Platformní poznámky

- **Windows**: Windows Defender / firewall může při prvním skenu zobrazit dotaz nebo aplikaci označit – zmiň to v README. ICMP a ARP přes IP Helper API fungují bez admina.
- **macOS**: Wi-Fi info (SSID) vyžaduje oprávnění k poloze; lokální síť vyžaduje „Local Network“ oprávnění – nastav popisy v `Info.plist`.
- **Linux**: neprivilegovaný ICMP závisí na `net.ipv4.ping_group_range`; když není povolen, použij TCP ping a vysvětli to v UI.
