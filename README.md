# NetProbe

**La suite di diagnostica di rete di Hai Network per l’ecosistema `.hai`.**

Analizza hardware LAN, switch connessi, peering IXP/PNI, bufferbloat e stima il mezzo fisico dell'ultimo miglio (FTTH, FTTC, FWA, 5G, Satellite) con modelli matematici e zero permessi di root.

[![NetProbe CI](https://github.com/hainetsoftware/netprobe/actions/workflows/tests.yml/badge.svg)](https://github.com/hainetsoftware/netprobe/actions/workflows/tests.yml)
[![Python Version](https://img.shields.io/badge/python-3.8.1%2B-blue.svg)](https://www.python.org/downloads/)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](https://github.com/hainetsoftware/netprobe)
[![Runtime Bootstrap](https://img.shields.io/badge/dependencies-auto%20bootstrap-blue.svg)](requirements.txt)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

*Lingue / Languages:*  **[Italiano](#-italiano)** | **[English](#-english)**

---

<a name="-italiano"></a>
# Italiano

NetProbe trasforma la diagnostica di rete in un'esperienza interattiva da terminale (**TUI**), fluida e immediata come strumenti moderni alla *Claude Code* o *htop*. Non serve imparare decine di comandi complessi: basta avviarlo e navigare con le freccette e il tasto Tab.

Funziona senza permessi di root (`rootless`) e sfrutta la libreria standard di Python.

```bash
# Avvio immediato della dashboard interattiva
./netprobe.py
```

---

## Cosa fa NetProbe

-  **Hardware LAN & Wi-Fi**: Riconosce schede Wi-Fi 7/6E/6/5 ed Ethernet fino a 10G. Legge RSSI, canali radio, SNR, MCS Index, duplex e risolve i vendor MAC tramite database IEEE OUI embedded.
-  **Switch Discovery**: Trova lo switch di rete collegato tramite frame LLDP/CDP o scansione attiva SNMP/mDNS (con diagnosi trasparente se lo switch è unmanaged).
-  **WAN, NAT & STUN RFC 5389**: Verifica connettività IPv4/IPv6 dual-stack, rileva la presenza di CGNAT (RFC 6598) e classifica la natura del NAT (Full Cone / Symmetric).
-  **Bufferbloat & Latenza Sotto Carico**: Misura la latenza a riposo e sotto saturazione bidirezionale assegnando il voto standard da **A+ a F**.
-  **Peering IXP & PNI**: Riconosce i punti di interscambio internet (MIX Milano, NaMeX Roma, VSIX, DE-CIX, AMS-IX) e i Direct PNI (Private Network Interconnect) verso reti Anycast (Cloudflare, Google, Sparkle AS6762).
-  **Efficienza Routing Ottico**: Calcola il ritardo dielettrico teorico della luce in fibra ($204.000\text{ km/s}$) confrontandolo con il percorso reale verso l'hub metropolitano.
-  **Stima Mezzo Fisico Ultimo Miglio**: Classificatore probabilistico ed euristico spiegabile che distingue **FTTH GPON/XGS-PON**, **FTTC / VDSL2**, **FWA**, **4G/5G Hotspot** e **Satellite** (Starlink/GEO), con veti deterministici sulle barriere fisiche di upload e download.

**Limite noto.** Un segnale Wi-Fi debole può alterare le misure e far stimare in modo errato il mezzo fisico dell’ultimo miglio.

---

## Navigazione da Tastiera (TUI)

All'avvio, NetProbe attende un comando nella dashboard suddivisa in 9 schede:

| Tasto | Azione |
|---|---|
| `1` .. `9` | Seleziona una scheda |
| `←` / `→` (o `h` / `l`) | Scheda precedente / successiva |
| `↑` / `↓` (o `k` / `j`) | Scorri la scheda |
| `Spazio` / `s` | Scansione completa |
| `r` | Scansione rapida |
| `m` / `M` | Gestione cache, export JSONL e selezione tema |
| `o` / `O` nel menu Gestione | Apri la cartella del database nel file manager |
| `t` | Scorri i quattro temi (salvataggio immediato) |
| `e` | Esporta il report diagnostico |
| `q` | Esci |

---

## Utilizzo

### Requisiti
- Python 3.8.1 o successivo (Python 3.10+ consigliato).
- Le dipendenze runtime vengono rilevate e installate automaticamente; in ambienti PEP 668 viene creato un virtualenv utente. `hypothesis` serve solo ai test.

```bash
# Clone della repository
git clone https://github.com/hainetsoftware/netprobe.git
cd netprobe

# 1. Avvio interfaccia interattiva TUI (consigliato)
./netprobe.py

# 2. Modalità non-interattiva da terminale (per log o terminali headless)
./netprobe.py --non-interactive --quick
./netprobe.py --non-interactive --full

# 3. Output JSON puro per script e pipeline
./netprobe.py --json | jq '{isp: .wan.isp, medium: .estimations.physical_medium.predicted_medium}'

# 4. Esportazione su file JSON
./netprobe.py --non-interactive --export diagnosi.json

# Apri la cartella del database ed esci senza eseguire scansioni
./netprobe.py --open-db
```

---

## Lingua dell'interfaccia

All'avvio NetProbe sceglie italiano o inglese per TUI, CLI, dashboard web e report HTML. Usa il primo valore non vuoto tra `LC_ALL`, `LC_MESSAGES` e `LANG`. Se nessuno è impostato, usa la locale dei messaggi di Python (`LC_CTYPE` sulle piattaforme senza `LC_MESSAGES`). Se il valore resta neutro o assente, su macOS consulta `AppleLanguages` e poi `AppleLocale`, mentre su Windows consulta la locale utente e poi la lingua dell'interfaccia utente. Su Linux non ci sono ulteriori fonti.

Sono riconosciute le varianti regionali e con codifica, ad esempio `it-IT`, `it_CH.UTF-8`, `en-US` ed `en_GB`. Una locale di processo esplicita come `C`, `POSIX` o una lingua non supportata seleziona l'inglese. L'inglese è anche il ripiego quando nessuna fonte fornisce una lingua disponibile. Il browser usa la lingua della sessione NetProbe, che rimane incorporata nei report HTML aperti offline.

## Identificatore della build

L'intestazione della TUI mostra la revisione Git della copia avviata, con un `+`
se ci sono modifiche ai file tracciati. La verifica è locale. Per una build
distribuita senza Git, chi la prepara può includere l'hash completo del commit
sorgente in `core/_snapshot.txt`. Altrimenti la TUI mostra la versione dichiarata
nel `pyproject.toml` della stessa copia (ad es. `v3.1.0`), oppure `Snapshot —`
se manca anche la versione.

## Suite di Test

NetProbe include una suite automatizzata con **136 test unitari** che verificano la classificazione su catture reali (`tests/fixtures/`) e la compatibilità multipiattaforma.

```bash
# Esegui tutti i test
python3 -m unittest discover -s tests

# Rigioca una cattura reale e valida il ground truth
python3 tools/replay.py tests/fixtures/real_ethernet_run1.json
```

---

<a name="-english"></a>
# English

**NetProbe** is Hai Network’s interactive, rootless network diagnostics suite for the `.hai` ecosystem. Inspired by tools like *Claude Code* and *htop*, it brings deep network insights right to your screen with zero required configuration.

```bash
# Launch interactive TUI directly
./netprobe.py
```

---

## Features at a Glance

-  **LAN & Wi-Fi Hardware Inspection**: Wi-Fi 7/6E/6/5 and 10G Ethernet support. Real-time RSSI, channel, SNR, MCS index, link speed, and MAC vendor resolution via embedded IEEE OUI database.
-  **Connected Ethernet Switch Discovery**: Discovers upstream managed switches via passive LLDP/CDP sniffing or active SNMP/mDNS queries, with unmanaged switch detection.
-  **WAN, NAT & STUN RFC 5389**: Verifies public IPv4/IPv6 dual-stack routing, detects Carrier-Grade NAT (RFC 6598 CGNAT), and maps NAT behavior (Endpoint-Independent / Symmetric).
-  **Bufferbloat & Loaded Latency Grading**: Measures baseline idle latency vs. loaded download/upload latency, providing standard **A+ to F** grades.
-  **IXP & Direct PNI Intelligence**: Pinpoints major interconnection hubs (MIX Milan, NaMeX Rome, DE-CIX, AMS-IX) and Private Network Interconnects (PNI) to Anycast networks (Cloudflare, Google, Sparkle AS6762).
-  **Optical Path Efficiency**: Estimates the theoretical speed-of-light delay in dielectric fiber ($204,000\text{ km/s}$) and compares it to real routing hops.
-  **Physical Transmission Medium Classifier**: Explainable Bayesian/heuristic engine distinguishing **FTTH GPON/XGS-PON**, **FTTC / VDSL2**, **FWA**, **4G/5G Hotspots**, and **Satellite** (Starlink/GEO), enforced with deterministic physical rate vetoes.

**Known limitation.** A weak Wi-Fi signal can affect the measurements and lead NetProbe to misidentify the last-mile connection type.

---

## Interactive Keyboard Controls (TUI)

| Key | Action |
|---|---|
| `1` .. `9` | Select a tab |
| `left` / `right` (or `h` / `l`) | Previous / next tab |
| `up` / `down` (or `k` / `j`) | Scroll the active tab |
| `Space` / `s` | Full scan |
| `r` | Quick scan |
| `m` / `M` | Cache management, JSONL export and theme selection |
| `o` / `O` in Management | Open the database directory in the native file manager |
| `t` | Cycle the four themes (saved immediately) |
| `e` | Export diagnostic report |
| `q` | Exit |

---

## Quickstart

```bash
git clone https://github.com/hainetsoftware/netprobe.git
cd netprobe

# Interactive TUI mode (default)
./netprobe.py

# Headless / script mode
./netprobe.py --non-interactive --quick

# Automation & JSON pipelines
./netprobe.py --json | jq .
```

---

## Interface language

At startup NetProbe selects Italian or English for the TUI, CLI, web dashboard and HTML reports. It uses the first non-empty value of `LC_ALL`, `LC_MESSAGES` and `LANG`, in that order. If these are unset, it checks Python's message locale (`LC_CTYPE` on platforms without `LC_MESSAGES`). If that is unset or neutral, macOS checks `AppleLanguages` and then `AppleLocale`, and Windows checks the user locale and then the user interface language. Linux has no further lookup.

Regional variants and encoding suffixes are recognized, including `it-IT`, `it_CH.UTF-8`, `en-US` and `en_GB`. An explicit `C`, `POSIX` or unsupported locale selects English. English also applies when no available source supplies a language. Web views use the NetProbe session's language even if the browser prefers a different language. Standalone HTML reports retain the session language when opened offline.

## Build identifier

The TUI header shows the Git revision of the checkout you launched, with a `+`
when tracked files have local changes. This check runs locally. For a build
distributed without Git, include the full source commit hash in
`core/_snapshot.txt` to retain the revision. Otherwise the TUI shows the release
version from that copy's `pyproject.toml` (for example, `v3.1.0`), or
`Snapshot —` when the version is also unavailable.

## Testing

```bash
# Run the test suite
python3 -m unittest discover -s tests

# Replay offline captures against ground truth
python3 tools/replay.py tests/fixtures/real_ethernet_run1.json
```

---

## License

Licensed under the [MIT License](LICENSE).

### Path-specific egress diagnostics

The existing IXP JSON keys are retained. `metro_egress` also reports
`routing_topology` (`SINGLE_EXIT` / `MULTI_EXIT_SPLIT`), `interconnect_type`,
`ixp_match_method`, and `exit_paths`. Each exit keeps its own target, border
IP/rDNS, ASN, city, metro code, raw RTT and effective RTT. A CDN metro can select
a matching observed secondary border; it cannot relocate a router with a city
in its rDNS. GARR's authoritative PoP subdomain takes priority over both endpoints
in a link hostname; school aggregators also expose `access_province` and `pop_token`.

Public IXP traversal requires a peering LAN prefix match or an explicit IXP domain
signature. PeeringDB city intersections describe co-located presence, not confirmed
switch traversal. Unresolved locations and buildings remain null. PeeringDB cache
schema v4 retains direct PeeringDB records for routing analysis.
`ixp.network_presence` groups documented IXP memberships, interconnection
facilities, and operator-published PoPs in Italy, elsewhere in Europe, and the
rest of the world. Records with insufficient location data appear separately.
The IXP view identifies the access ISP and lists each network by its own ASN,
including Sparkle AS6762 as TIM AS3269's related backbone. The Namex Roma and
MIX Milano rosters complement PeeringDB. To add another exchange, register its
first-party roster and PeeringDB exchange ID in `core/peering_presence.py`.
Each IXP participant and facility or PoP record includes its source. Facility
evidence comes from a PeeringDB network-to-facility record and PoP evidence
comes from an explicit operator announcement. The view shows gaps and failed
sources alongside available records.
API relationships follow the [PeeringDB API documentation](https://www.peeringdb.com/apidocs/).

`estimations.access_performance` relates Wi-Fi, Ethernet, and available modem telemetry
to the latency, jitter, percentiles, and throughput measured during the same scan.
On Linux, NetProbe reads extended radio measurements already available through
ModemManager for the active modem interface. A tethered device may expose only its
Wi-Fi or USB link. Cellular telemetry in `lan.cellular` or `wan.cellular` can supply
`rsrp_dbm`, `rsrq_db`, `snr_db`, and `sinr_db`. Compare repeated scans under different
link conditions to see how the measurements change.

`optical_routing.copp_clamped` flags RTT inversions sanitized with dedicated pings
and downstream bounds from the selected path. `raw_hub_rtt_ms` preserves the original
measurement, and `latency_target` identifies the path used. A primary Cloudflare
ping cannot bound a secondary Google/AWS exit. RTT inversions suggest ICMP response
delays; asymmetric return paths can also contribute. Verified BNG ping RTT takes
priority over private intermediate hops for access latency separation.

For offline replay, `IXPAnalyzer.reclassify_offline` accepts optional
`multi_target_analysis`, `multi_cdn_inspection`, and `peeringdb_info` dictionaries
in addition to its original parameters. Pass the recorded `hop2_bng` dictionary
as `hop2_metrics` to preserve the dedicated probe's IP association.

Exported diagnostic reports (`netprobe_report_*.json`) stay local and are ignored by Git.
PeeringDB evidence used for path inference is deduplicated by facility ID and name,
capped at 25 records, and excludes nested API expansions. The full cache remains
available for classification; other diagnostics can still increase total report size.

### Upload measurement

Upload uses a shared 8 MiB static buffer and 256 KiB memoryview writes. Each
worker reuses its own HTTP connection, validates the endpoint with a 256 KiB
POST, then cycles bodies up to 8 MiB, reducing them on HTTP 413 responses.
This uses the standard library without adding a connection-pool dependency.
A Gigabit active interface or measured download above 100 Mbps selects six
workers; slower links start with one and can scale to four, then six.

The default transfer window is eight seconds from the first payload write,
sampled every 100 ms. The sustained upload estimate averages the top 80% of
intervals after a 1–1.5 second warmup. All intervals, including stalls, remain
in graph samples and stability calculations. Counts represent bytes accepted
by the local socket; successful HTTP responses validate the endpoint. Socket
buffers and TLS still impose processing costs, so live throughput and CPU
usage must be checked on the target connection.


### Persistent cache and ingestion policy

`m` / `M` opens management while idle or viewing results. Select one of
`midnight-slate`, `monochrome-light`, `oled-black`, or `nordic-frost`; the choice
is saved immediately. Ctrl+P is disabled. Cache resets require repeating the
selected action; telemetry reset keeps settings, while factory reset clears both.
Press `o` / `O` here, or run `python netprobe.py --open-db`, to open the database
directory in the native file manager. The CLI option exits without scanning.

Active discovery uses the primary physical subnet; virtual and APIPA adapters
remain visible in `lan.all_interfaces`. The TCP sweep prioritizes ARP candidates,
uses ports 80/443 with 64 workers and at most 150 ms per connection, and limits
large subnets to 1024 new candidates. Windows echo bursts avoid `ping`'s fixed
one-second packet spacing. Multi-target traces share silent-hop hints for that
run, and SSDP/NAT-PMP share a 1.5-second socket budget on the primary interface.

SQLite uses WAL, NORMAL synchronization, foreign keys, private directory/file
permissions on POSIX, and connections scoped to each operation. The database is
`netprobe.db` under `$XDG_DATA_HOME/netprobe` (Linux, default
`~/.local/share/netprobe`), `~/Library/Application Support/NetProbe` (macOS), or
`%LOCALAPPDATA%/NetProbe` (Windows), with `~/.netprobe` as fallback. Cache
failures are logged only at debug level; diagnostics continue normally.
Every completed CLI or TUI scan is ingested automatically, including scans without
a JSON export. Re-exporting a report does not insert another telemetry row. SQLite
lock waits are bounded to 0.5 seconds. Management counters refresh once per second
and count all non-congested runs as clean; baseline eligibility also requires validity.

Ingestion always stores the BNG minimum RTT as `bng_floor_ms`. Congestion is
flagged above 45 ms bufferbloat delta, 8 ms gateway IQR, 15 ms BNG IQR, or 20%
BNG spikes. Missing BNG measurements, invalid transfers and worker errors exclude
a run from training. Quick scans may omit throughput. `baseline_runs()` returns
only valid, uncongested observations; the existing estimator does not train on
historical runs yet. Subnets come from the primary LAN IPv4 address and netmask
(default /24); older captures without LAN addresses use the public /24 or /48.
After ten runs from the same subnet in seven days,
subsequent rows receive weight `10 / (prior_count + 1)`.

Host identifiers use SHA-256 with a local random salt. JSONL exports omit host
hashes, addresses, ISP names and exact timestamps; ASN and diagnostic metrics
remain. Exports are written beside the database. Reports, databases, WAL files,
logs and datasets are ignored by Git.

Windows 7 SP1 uses the Python 3.8 dependency profile (dnspython 2.6.1, psutil
5.9.8, zeroconf 0.130.0, Textual 0.89.1). Legacy Windows requires a compatible
Python installation and terminal; if the TUI cannot initialize, diagnostics use
CLI tables. OS labels are covered by mocked cross-platform tests; native Windows
7 execution is not verified by this change. Python 3.8 is end-of-life:
<https://www.python.org/downloads/release/python-3810/>.
