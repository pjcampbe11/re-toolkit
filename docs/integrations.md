# Integrations: MITRE ATT&CK / ATLAS, Maltego, Sysinternals Sysmon, Frida

## MITRE ATT&CK and ATLAS

`scripts/mitre_map.py` maps a trace's findings to MITRE ATT&CK (Enterprise and Mobile) and
ATLAS (for AI/LLM behaviour), and writes an ATT&CK Navigator layer. `trace.sh` runs it
automatically.

```bash
python3 scripts/mitre_map.py trace --mobile      # --mobile adds the Mobile matrix (APK/IPA)
```

Outputs: `trace/mitre.md` (table), `trace/mitre.json` (evidence per technique), and
`trace/attack-enterprise.json` — open it in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
(Open Existing Layer → Upload from local) for the matrix view.

A mapping describes what the observed behaviour **corresponds to** if the software is
malicious or abused — it is not a verdict. A telemetry SDK sending a device model maps to
System Information Discovery; that's a description, not an accusation.

The ID table (`rules/mitre/ids.json`) is built from MITRE's own published data by
`scripts/build_mitre_table.py` (ATT&CK STIX + ATLAS YAML). Every ID used anywhere in the
repo is checked against it by the test suite, so a typo or a retired technique fails CI.
Refresh it when MITRE publishes a new version:

```bash
python3 scripts/build_mitre_table.py        # downloads the latest ATT&CK + ATLAS and rewrites ids.json
```

What maps to what is in `rules/mitre/mapping.json` (every HTTPS request → Application Layer
Protocol: Web Protocols + Encrypted Channel; field names like `os_version` → discovery
techniques; AI API hosts → ATLAS AI Model Inference API Access; YARA secret/packer rules →
their techniques; the model review → ATLAS prompt-injection risk and controls).

## Maltego

`scripts/export_maltego.py` writes `trace/maltego.csv` with one row per destination:
`code_location, url, domain, ip, method, fields_sent, carries_data`. In Maltego Graph
(Desktop): **Import | Export → Import Graph - 3rd Party Table**, map the columns to entity
types (code_location → Phrase, url → URL, domain → Domain, ip → IPv4Address), and each row
links its code location to the endpoint, domain and IP. From the Domain/IP entities, run
your usual transforms (DNS, WHOIS, passive DNS, certificates, threat-intel) to pivot
outward. Field values are never exported — names only.

Reference: Maltego docs, "Import Graph - 3rd Party Table" (docs.maltego.com). File import
is a Graph (Desktop) feature; Graph (Browser) does not import files.

## Sysinternals Sysmon

`scripts/sysmon_events.py` reads Sysmon logs (Linux or Windows) and shows which **process**
connected where — closing the gap for programs ecapture can't hook, and for Windows
programs when you work from WSL2 (whose eBPF sees only Linux processes).

```bash
# Sysmon for Linux: events go to the journal
sudo journalctl -t sysmon -o cat --since "10 min ago" > sysmon.xml
# Sysmon for Windows: export the Operational log (elevated)
wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml /e:Events > sysmon.xml

python3 scripts/sysmon_events.py sysmon.xml --requests trace/requests.jsonl
```

It uses event 1 (process create), 3 (network connection) and 22 (DNS query), and with
`--requests` flags connections to a captured destination (by IP, or by hostname through the
DNS events), tying a process to a captured request when the capture and the Sysmon log come
from the same machine. Sysmon is from Microsoft Sysinternals; its config decides which
events are logged (NetworkConnect and DnsQuery must be on).

## Frida (cross-platform, incl. mobile)

`frida/tls_hooks.js` hooks the TLS send path in a live process on Linux, Windows, macOS,
Android and iOS — the way RE Toolkit reaches a macOS, Android or iOS app, which ecapture
(Linux eBPF) can't. It prints the same `@@HIT/@@BT/@@END` blocks `scripts/tls_stacks.py`
parses, so a Frida stack feeds straight into the attribution step.

```bash
frida -U -f com.example.app -l frida/tls_hooks.js -o tls_stacks.txt   # Android/iOS, spawn
frida -p 1234 -l frida/tls_hooks.js -o tls_stacks.txt                 # local pid
python3 scripts/tls_stacks.py tls_stacks.txt --out stacks
```

See `frida/README.md` for Android conscrypt (BoringSSL), new macOS/iOS Network.framework,
and Java SSLSocket notes. Frida: <https://frida.re>.
