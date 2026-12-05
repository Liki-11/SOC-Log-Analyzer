# SOC Log Analyzer

A Python threat-detection tool that ingests **real Windows `.evtx`** files (or
synthetic JSON logs) and flags malicious activity using **Sigma-format detection
rules** mapped to the **MITRE ATT&CK** framework.

Built to automate tier-1 SOC triage: spot brute force, password spraying,
backdoor admin creation, and off-hours access — the bread-and-butter of a
junior analyst's alert queue.

---

## Highlights

- **Real Windows EVTX ingestion** — parses actual `.evtx` files via `python-evtx`, not just synthetic data
- **Sigma-format rules** — detections live as portable YAML in `rules/`, not buried in Python
- **5 detection rules** mapped to MITRE ATT&CK sub-techniques
- **Multi-format output** — human-readable report, JSON (for SIEM ingestion), or CSV (for ticketing)
- **24 unit tests** covering happy paths, edge cases, and false-positive suppression
- **Validated on public attack samples** from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)

---

## Architecture

```mermaid
flowchart LR
    A[Windows .evtx<br/>or JSON logs] --> B[Log Loader<br/>auto-detect format]
    B --> C[Normalized<br/>event stream]
    C --> D[Sigma Rule Engine<br/>rules/*.yml]
    D --> E{5 Detection Rules<br/>MITRE ATT&CK mapped}
    E --> F[Severity<br/>Classification]
    F --> G[Human Report<br/>stdout]
    F --> H[JSON<br/>SIEM / API]
    F --> I[CSV<br/>Tickets]
```

The pipeline is deliberately modular: swap the loader to support a new log
format, drop a new YAML file into `rules/` to add a detection, or point the
output at any of three formats depending on who's consuming it.

---

## Detection Rules

| Rule | MITRE ATT&CK | What it catches | Severity |
|------|--------------|-----------------|----------|
| Brute Force | [T1110](https://attack.mitre.org/techniques/T1110/) | 5+ failed logins from one IP to one user in 10 min (escalates to CRITICAL if followed by successful login) | HIGH / CRITICAL |
| Password Spraying | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | One IP tries 4+ different usernames in 15 min | HIGH |
| After-Hours Login | [T1078](https://attack.mitre.org/techniques/T1078/) | Successful login outside 07:00–19:00 weekday hours from external IP or to a privileged account | MEDIUM / HIGH |
| Privilege Escalation | [T1098](https://attack.mitre.org/techniques/T1098/) | User added to Administrators / Domain Admins. CRITICAL if the account was created <10 min before | HIGH / CRITICAL |
| External IP Login | [T1133](https://attack.mitre.org/techniques/T1133/) | Successful login from an IP outside RFC1918 private ranges | MEDIUM |

All five rules also exist as standalone Sigma YAML files under [`rules/`](rules/).

## Windows Event IDs Monitored

| ID | Event |
|----|-------|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4648 | Logon using explicit credentials |
| 4672 | Special privileges assigned to new logon |
| 4720 | User account created |
| 4732 | Member added to security-enabled local group |

---

## Installation

```bash
git clone https://github.com/chefxx1/soc-log-analyzer.git
cd soc-log-analyzer
pip install -r requirements.txt
```

## Usage

```bash
# Generate synthetic logs with embedded attack patterns (reproducible with --seed)
python generate_logs.py --seed 42 --days 3 --output security_events.json

# Analyze synthetic JSON logs (default behaviour)
python analyzer.py -i security_events.json

# Analyze a real Windows EVTX file
python analyzer.py -i samples/guest_added_to_admins.evtx

# Emit machine-readable JSON for SIEM ingestion
python analyzer.py -i security_events.json -o json -f alerts.json

# Emit CSV for spreadsheet / ticketing import
python analyzer.py -i security_events.json -o csv -f alerts.csv

# Use a custom Sigma rules directory
python analyzer.py -i security_events.json -r ./rules

# Full help
python analyzer.py --help
```

---

## Sample Output (synthetic data)

```
======================================================================
  SOC LOG ANALYZER - Threat Detection Report
======================================================================

Loaded 228 events
Time range: 2026-04-10T08:02:01 to 2026-04-12T17:25:41

Event Summary:
  Event 4624 (Successful Login              ): 172
  Event 4625 (Failed Login                  ):  53
  Event 4672 (Privilege Assigned            ):   1
  Event 4720 (Account Created               ):   1
  Event 4732 (Group Membership Change       ):   1

======================================================================
  ALERTS GENERATED: 9
======================================================================

  CRITICAL: 1  |  HIGH: 5  |  MEDIUM: 3  |  LOW: 0

  [!!!] Alert #1: Privilege Escalation
        Severity : CRITICAL
        MITRE    : T1098
        Detail   : User 'klee' added to 'Domain Admins' by 'svc_backup' [NEW ACCOUNT - POSSIBLE BACKDOOR]

  [!! ] Alert #2: Brute Force
        Severity : HIGH
        MITRE    : T1110
        Detail   : 12 failed logins from 203.0.113.45 -> admin in 10min

  [!! ] Alert #3: Account Enumeration
        Severity : HIGH
        MITRE    : T1110.003
        Detail   : 198.51.100.12 tried 8 different usernames in 15min

  ...

======================================================================
  RECOMMENDED ACTIONS
======================================================================
  [!] CRITICAL alerts require IMMEDIATE investigation
      -> Isolate affected hosts
      -> Reset compromised credentials
      -> Check for lateral movement
  [!] HIGH alerts should be investigated within 1 hour
```

## Sample Output (real attack sample)

Running against a real `.evtx` file from the public EVTX-ATTACK-SAMPLES
repository (`Network_Service_Guest_added_to_admins_4732.evtx`):

```
Loaded 2 events from samples/guest_added_to_admins.evtx

ALERTS GENERATED: 2
  CRITICAL: 0  |  HIGH: 2  |  MEDIUM: 0  |  LOW: 0

  [!! ] Alert #1: Privilege Escalation
        Severity : HIGH
        MITRE    : T1098
        Detail   : User added to 'Administrators' by 'IEUser'
```

The Privilege Escalation rule fires correctly on data it has never seen
before — the exact T1098 behaviour it was designed to catch.

See [`samples/README.md`](samples/README.md) for the full list of validated
real-world attack samples.

---

## Alert Severity Levels

| Level | Meaning | Response Time |
|-------|---------|---------------|
| CRITICAL | Active compromise / backdoor detected | Immediate |
| HIGH | Likely attack in progress | Within 1 hour |
| MEDIUM | Suspicious activity, possible false positive | Within 4 hours |
| LOW | Informational | Next business day |

---

## Running the Tests

```bash
python -m pytest tests/ -v
```

**24 tests** cover every detection rule: happy paths, just-below-threshold
edge cases, and negative cases that verify clean traffic does NOT alert.
False-positive suppression (e.g. `0.0.0.0` placeholder IPs) is tested explicitly.

---

## Project Structure

```
soc-log-analyzer/
├── analyzer.py              # Detection engine + CLI + output formatting
├── generate_logs.py         # Synthetic Windows event log generator
├── evtx_parser.py           # Real .evtx file parser (python-evtx wrapper)
├── sigma_loader.py          # Loads Sigma YAML rules and binds them to Python impls
├── rules/                   # Sigma-format detection rules
│   ├── brute_force.yml
│   ├── password_spray.yml
│   ├── after_hours_login.yml
│   ├── privilege_escalation.yml
│   └── external_ip_login.yml
├── samples/                 # Real .evtx files from public attack corpora
│   ├── logon_events.evtx
│   ├── guest_added_to_admins.evtx
│   └── README.md
├── tests/                   # pytest suite (24 tests)
│   ├── conftest.py
│   └── test_detection_rules.py
├── security_events.json     # Default synthetic dataset
├── requirements.txt
└── README.md
```

---

## Skills Demonstrated

- **Windows Event Log analysis** — real `.evtx` parsing, XML/EventData extraction, event ID fluency
- **MITRE ATT&CK mapping** — correct sub-technique identification (T1110.003, not just T1110)
- **Detection engineering** — sliding-window correlation, severity escalation based on follow-on events, false-positive suppression
- **Sigma rule authoring** — industry-standard portable detection format with `logsource` / `detection` / `falsepositives` sections
- **Python software engineering** — modular architecture, argparse CLI, pytest test suite, multi-format output
- **SOC workflow** — alert triage, severity classification, recommended-actions playbook

---

## Roadmap / Next Steps

- Integrate [pySigma](https://github.com/SigmaHQ/pySigma) to compile the YAML rules to real SIEM query languages (Splunk SPL, Elastic KQL, Sentinel KQL)
- Add correlation windows across log sources (Windows Security + Sysmon + firewall)
- Ship as a small Flask/FastAPI service that SIEMs can POST logs to
- Add Dockerfile for one-command reproducibility
