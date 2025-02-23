<div align="center">

# 🛡️ LogSentinel

**Log analysis and alert triage engine for SOC analysts**

Parses Linux, web, Windows and Suricata logs · runs MITRE ATT&CK mapped detections · correlates alerts into ranked incidents · produces analyst ready reports

![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-11_techniques-E2231A)
![Rules](https://img.shields.io/badge/detection_rules-15-22d3ee)
![Tests](https://img.shields.io/badge/tests-passing-34d399)
![License](https://img.shields.io/badge/license-MIT-818cf8)

<img src="docs/img/report-overview.png" alt="LogSentinel HTML triage report" width="900">

</div>

---

## Why

A SOC monitoring analyst gets thousands of log lines per shift. LogSentinel does the first pass: it reads raw logs, flags the activity that matters, links related alerts into one incident (for example *web attack → brute force → login → backdoor account*), and ranks the queue so the analyst starts with the most dangerous incident.

On the bundled sample day: **3,090 events → 17 alerts → 7 incidents**, every hidden attack found, zero incidents raised for normal office traffic.

## Pipeline

```mermaid
flowchart LR
    subgraph Sources
        A[auth.log<br/>SSH · sudo · useradd]
        B[access.log<br/>Apache / Nginx]
        C[Windows Security<br/>JSON export]
        D[Suricata<br/>eve.json]
    end
    A & B & C & D --> P[Parsers<br/>normalised Event schema]
    P --> R[Detection engine<br/>match · threshold · sequence]
    Y[(rules YAML<br/>ATT&CK mapped)] --> R
    R --> X[Correlator<br/>IP · session · host]
    X --> S[Scoring &amp; ranking]
    S --> O1[Terminal queue]
    S --> O2[HTML report]
    S --> O3[Markdown report]
    S --> O4[JSON export]
```

## Detection rules

| ID | Detection | Type | ATT&CK | Severity |
|---|---|---|---|---|
| LS-001 | SSH / RDP brute force | threshold (10 in 5 min) | T1110.001 | high |
| LS-002 | Password spraying | distinct users (5 in 15 min) | T1110.003 | high |
| LS-003 | Successful login after brute force | sequence | T1078 | **critical** |
| LS-004 | Sudo access denied | match | T1548.003 | medium |
| LS-005 | Local account created | match | T1136.001 | medium |
| LS-006 | Account added to admin group | match | T1098 | high |
| LS-007 | SQL injection attempt | regex on decoded URL | T1190 | high |
| LS-008 | Cross site scripting attempt | regex on decoded URL | T1190 | medium |
| LS-009 | Path traversal / sensitive file | regex on decoded URL | T1190 | high |
| LS-010 | Web vulnerability scanner | user agent | T1595.002 | medium |
| LS-011 | Excessive 404s | threshold (30 in 5 min) | T1595.003 | low |
| LS-012 | Encoded / hidden PowerShell | regex on command line | T1059.001 | high |
| LS-013 | Security log cleared | match (1102) | T1070.001 | high |
| LS-014 | Login outside business hours | match | T1078 | low |
| LS-015 | Suricata IDS alert | match | per signature | medium/high |

Rules live in [`rulesets/default.yaml`](src/logsentinel/rulesets/default.yaml) and each one carries a **recommended response** that is printed in the report. Add your own with `--rules my_rules.yaml`.

## Correlation logic

```mermaid
flowchart TD
    A[Alert] --> B{Has source IP?}
    B -- yes --> E[Entity = IP]
    B -- no --> C{Same user logged in to same host<br/>from a suspicious IP within 12 h?}
    C -- yes --> E2[Entity = that IP<br/><i>linked via session</i>]
    C -- no --> F[Entity = host]
    E & E2 & F --> G[Merge alerts on same entity<br/>less than 2 h apart]
    G --> H[Score = strongest alert per rule<br/>+ bonus per extra ATT&CK tactic]
    H --> I[Critical · High · Medium · Low]
```

Session linking only follows IPs that already raised alerts, so a normal office login is never blamed for unrelated activity.

## Quick start

```bash
uv sync
uv run logsentinel sample samples                 # generate a day of logs with 7 hidden attacks
uv run logsentinel analyze samples --year 2026 \
    --html reports/triage.html --md reports/triage.md --json reports/triage.json
uv run logsentinel rules                          # list detection rules
uv run pytest                                     # tests
```

Terminal output:

```
Parsed 3090 events from 4 files, 17 alerts, 7 incidents
 #  Severity  Score  Entity         First seen   Alerts  Summary
 1  CRITICAL  42     198.51.100.23  12-01 01:20  7       sql injection → path traversal → brute force →
                                                         successful login → account created → added to sudo
 2  HIGH      14     host:WS-07     12-01 14:05  2       encoded powershell → security log cleared
 3  HIGH      12     192.0.2.77     12-01 04:10  2       brute force · password spraying
 4  MEDIUM    7      45.33.32.156   12-01 11:29  3       IDS nmap/nikto · scanner UA · 404 flood
 ...
```

Example outputs: [HTML report](docs/examples/triage.html) · [Markdown report](docs/examples/triage.md)

## Using real logs

| Source | How to get it |
|---|---|
| Linux | `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) |
| Web | `/var/log/nginx/access.log`, `/var/log/apache2/access.log` (combined format) |
| Windows | `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4688,4720,4732,1102} \| Select TimeCreated,Id,MachineName,@{n='TargetUserName';e={$_.Properties[5].Value}},@{n='IpAddress';e={$_.Properties[18].Value}} \| ConvertTo-Json > windows_security.json` |
| Suricata | `/var/log/suricata/eve.json` |

## Incident report view

<img src="docs/img/report-full.png" alt="Full report with incident timeline, IOCs and evidence" width="900">

## Project layout

```
src/logsentinel/
├── parsers.py        # auth, web, Windows, Suricata → Event
├── events.py         # normalised schema + action vocabulary
├── rules.py          # YAML rule loader and matcher
├── rulesets/default.yaml
├── detect.py         # match / threshold / sequence engine
├── correlate.py      # incidents, attribution, scoring
├── report.py         # Markdown + JSON
├── html_report.py    # self contained HTML dashboard
├── sample.py         # synthetic dataset with answer key
└── cli.py
```

## Roadmap

- [ ] Native `.evtx` parsing (python-evtx)
- [ ] Sigma rule import
- [ ] GeoIP and threat intel enrichment (AbuseIPDB) for source IPs
- [ ] Optional LLM written incident summary
- [ ] Feed live logs from the Home SOC Lab (Wazuh archives)
