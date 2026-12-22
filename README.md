# forhunt-viewer

A fast timeline and CSV viewer for forensic analysts, with Sigma detection
built in. It opens multi-GB files in seconds and filters them as you type.
It is the graphical companion of
[forhunt](https://github.com/0xRD/forensic-hunter).

![Timeline with Sigma detections: rules by level, marked rows, the selected row's rules and fields](docs/screenshots/main.png)

## What it opens

- **Evidence, parsed for you**: `.evtx`, `$MFT`, `$J`, prefetch, registry
  hives, `.ost` / `.pst`, or a whole collection folder, merged into one
  timeline.
- **Firewall and VPN logs** of [16 vendors](#supported-firewalls-and-vpns-beta), in beta:
  Palo Alto, Fortinet, Cisco, Check Point, Juniper, Sophos and more. Drop the
  log as it is, `.gz` included.
- **Web server and proxy logs**, in beta: [IIS, Apache, Nginx, HAProxy and
  Squid](#supported-web-servers-and-proxies-beta), in the same columns.
- **JSON and cloud logs**, in beta: [Microsoft 365, Entra ID and AWS
  CloudTrail](#supported-json-and-cloud-logs-beta) as one timeline, any other
  JSON or JSON Lines file as a table with one column per field.
- **CSV / TSV**: forhunt, Eric Zimmerman's tools (EvtxECmd, MFTECmd...),
  Hayabusa, plaso, or anything else.

## Supported firewalls and VPNs (beta)

> **Beta.** Checked against public samples, not yet against many real
> networks. If a log is read wrong or not at all,
> [open an issue](https://github.com/0xRD/forhunt-viewer/issues/new) with the
> vendor, the version and an anonymised line (no real address, name or user).

| Vendor | Products | Formats | VPN |
|---|---|---|---|
| Palo Alto Networks | PAN-OS firewalls, Panorama | syslog CSV, CEF, LEEF | GlobalProtect |
| Fortinet | FortiGate | key=value, CSV, CEF | IPsec, SSL VPN |
| Cisco | ASA, Firepower / FTD, Meraki MX | syslog | AnyConnect / Secure Client, IPsec |
| Check Point | Quantum gateways | Log Exporter syslog, CEF, LEEF | Mobile Access, IPsec |
| Juniper | SRX | structured and plain syslog | IPsec |
| Sophos | Firewall (XG / XGS), UTM | key=value | SSL VPN, IPsec |
| SonicWall | SonicOS firewalls, SMA 100 | key=value, CEF | SSL VPN, IPsec |
| Stormshield | SNS | key=value (syslog or the appliance's own files) | SSL VPN, IPsec |
| WatchGuard | Firebox | syslog, LEEF | SSL VPN, IPsec |
| Forcepoint | NGFW | CEF, LEEF | - |
| Ivanti / Pulse Secure | Connect Secure | standard, WELF | SSL VPN |
| F5 | BIG-IP (APM, AFM, ASM) | syslog, key=value, CEF | APM |
| Citrix | NetScaler ADC / Gateway | syslog, CEF | Gateway SSL VPN |
| Netgate / OPNsense | pfSense, OPNsense | filterlog | OpenVPN, IPsec (strongSwan) |
| Linux | netfilter (iptables, nftables, UFW, UniFi) | kernel log | OpenVPN, strongSwan |
| Microsoft | Windows Defender Firewall | pfirewall.log | - |

Any other vendor: CEF and LEEF messages are read too. Every vendor gives the
same columns (`SrcIp`, `DstPort`, `User`, `Action`, `Outcome`...), so a Cisco
and a Fortinet log make one timeline. No line is dropped: what no parser knows
is kept as it is. [Details and limits](docs/GUIDE.md#firewall-and-vpn-logs).

![Logs of five vendors in one timeline: product, category, outcome, addresses, and the fields of the selected row](docs/screenshots/firewall.png)

## Supported web servers and proxies (beta)

| Server | Logs read |
|---|---|
| Microsoft IIS | W3C logs with any choice of fields, HTTPERR, FTP |
| Apache | access logs (common, combined, vhost), error log, ModSecurity |
| Nginx | access logs (combined, main), error log |
| HAProxy | HTTP, HTTPS, TCP and CLF formats, events |
| Squid | access.log (native, common, combined), cache.log |

They share the firewall columns, plus `Method`, `Status`, `Host`, `Url`,
`UserAgent` and `Referer`: web, proxy and firewall logs opened together make
one timeline. W3C logs of other programs are read too when they have their
`#Fields` line. [Details and limits](docs/GUIDE.md#web-server-and-proxy-logs).

## Supported JSON and cloud logs (beta)

| Source | Logs | Exports |
|---|---|---|
| Microsoft 365 | Unified Audit Log | Purview and PowerShell CSV (AuditData), Management Activity API and other JSON |
| Microsoft Entra ID | sign-in and audit logs | JSON of the portal, Microsoft Graph, Azure Monitor and Log Analytics |
| AWS | CloudTrail | S3 files (.json.gz), lookup-events, JSON Lines |
| Any other | JSON and JSON Lines | one column per field: Suricata eve.json, Zeek, Elasticsearch, Splunk and EDR exports |

Drop the export as it is, `.gz` included, or a folder of them. Microsoft 365,
Entra ID and CloudTrail records share the same columns (`User`, `SrcIp`,
`Action`, `Target`, `Outcome`, `Session`...), so an intrusion can be followed
from one to the other. Forwarding rules, role changes and login errors are
spelled out in `Message`. No record is dropped.
[Details and limits](docs/GUIDE.md#json-and-cloud-logs).

![A mailbox takeover followed from Entra ID and Microsoft 365 to AWS in one timeline, with the inbox rule spelled out in the selected row](docs/screenshots/cloud.png)

## Highlights

- **Fast.** First rows in under a second on a 5 GB file, cached index for
  instant reopening, no RAM blow-up ([numbers](docs/PERF.md)).
- **Filters.** Per column, Excel-style value lists, or a query bar:
  `Channel = Security AND EventID in (4624, 4625)`.
- **Sigma detection.** *Detect* runs 4,000+ Sigma / Hayabusa rules over the
  timeline in seconds. Hits are marked by level, the panel filters to a rule,
  and the detail pane names the rules of each row.
- **IOCs.** Lists the addresses, domains, URLs and hashes of a file, goes from
  each to its events and back, and checks them at AbuseIPDB and VirusTotal in
  one click, with your own key and only when you ask.
- **What else happened then?** Everything 1, 5 or 30 minutes around an event,
  whatever the filters, and one click back.
- **Analyst tools.** Grouping, coloring rules, duplicates, tags and notes,
  time zones, copy as Markdown / HTML / CSV, export, sessions, themes.
- **Forensically sound.** Read-only. Nothing is ever written next to or into
  the evidence.

![IOCs tab: addresses, domains, URLs and hashes of the file, with their events and VirusTotal results](docs/screenshots/iocs.png)

![Right-click a row: show events around this time](docs/screenshots/around.png)

Rule sets (hayabusa-rules, SigmaHQ and others) are downloaded only when you
click *Download* in Settings, each under its own licence.

> **Antivirus / EDR:** rule files contain the strings they detect (attack
> tools, encoded PowerShell...), and some security products flag them.
> Download rules where that is expected. The viewer never runs anything
> they contain.

## Install

```bash
brew install --cask 0xrd/tap/forhunt-viewer      # macOS, Apple Silicon
```

Windows (`.msi` / `.zip`) and Linux (`.AppImage` / `.tar.gz`) builds are on
the [Releases](https://github.com/0xRD/forhunt-viewer/releases) page. They
are not code-signed: on macOS, allow the app once in *System Settings >
Privacy & Security*; on Windows, *More info > Run anyway*.

From source: `cargo install --git https://github.com/0xRD/forhunt-viewer fhv-app`.

## Learn more

- [Guide](docs/GUIDE.md): every feature, the query language, keyboard
  shortcuts, file formats, limits.
- [Performance](docs/PERF.md), [design](docs/DESIGN.md),
  [decisions](docs/DECISIONS.md), [changelog](CHANGELOG.md).

## Licence

MIT OR Apache-2.0. Bundled fonts: Inter and JetBrains Mono (SIL OFL 1.1).
See [THIRD-PARTY.md](THIRD-PARTY.md). Screenshots use synthetic data only.
