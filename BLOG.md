# I Built a SOC Log Analyzer From Scratch — Here's What I Learned

*A third-year CS student's notes on breaking into blue team, one detection rule at a time.*

---

## Why I built this

I'm a computer-science senior, and I want my first role out of school to be a
**Junior SOC Analyst**. The problem every junior faces is the same: job
postings ask for "hands-on SIEM experience" and "detection engineering," but
nobody will let you touch a real SIEM until you already have a job.

So I built my own — small, self-contained, but real enough that I could
practice thinking like an analyst instead of just reading about it.

The project is called **SOC Log Analyzer**. It's a Python tool that ingests
Windows Security Event Logs (both real `.evtx` files and synthetic JSON) and
fires alerts when it sees behaviour that looks like an attack. Every detection
is mapped to the [MITRE ATT&CK](https://attack.mitre.org/) framework.

Repo: **[github.com/chefxx1/soc-log-analyzer](https://github.com/chefxx1/soc-log-analyzer)**

---

## What it actually does

The tool monitors five Windows event IDs that together cover most of a
tier-1 analyst's daily alert queue:

| Event ID | What it means |
|----------|----------------|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4672 | Special privileges assigned |
| 4720 | New user account created |
| 4732 | User added to a security group |

From those five events I wrote five detection rules, each one a recognisable
attacker TTP:

1. **Brute Force** (T1110) — a burst of failed logins from one IP to one user
2. **Password Spraying** (T1110.003) — one IP failing against many different users
3. **After-Hours Login** (T1078) — successful login at 3 AM from an external IP
4. **Privilege Escalation** (T1098) — user added to Domain Admins
5. **External IP Login** (T1133) — successful logon from outside the corporate subnet

Run it, and you get a prioritised alert queue that looks like something a
real SOC dashboard would produce:

```
ALERTS GENERATED: 9
  CRITICAL: 1  |  HIGH: 5  |  MEDIUM: 3  |  LOW: 0

  [!!!] Alert #1: Privilege Escalation
        Severity : CRITICAL
        MITRE    : T1098
        Detail   : User 'klee' added to 'Domain Admins' by 'svc_backup'
                   [NEW ACCOUNT - POSSIBLE BACKDOOR]
```

---

## The five things I learned that I didn't expect

### 1. Detection engineering is 10% rules and 90% reducing false positives

My first version of the External IP rule flagged every login that wasn't
from `10.x`, `172.16.x`, or `192.168.x`. That seemed reasonable — until I
pointed the tool at a real `.evtx` sample and it flagged three alerts from
IP `0.0.0.0`.

Turns out Windows writes `0.0.0.0` (or `-`, or nothing at all) when the
source is local or missing. A rule that alerts on "external = not RFC1918"
catches all of those as false positives. The fix is boring — a simple
allowlist of placeholder values — but it's the kind of thing that separates
a demo from a tool you'd actually deploy.

Every rule in the repo now has a `falsepositives:` section in its YAML
describing what I expect to misfire. That's not optional polish; it's the
job.

### 2. MITRE sub-techniques matter more than top-level techniques

The first time I wrote the password-spraying rule I tagged it as `T1110`
(Brute Force). Technically correct. But MITRE has a sub-technique
[T1110.003](https://attack.mitre.org/techniques/T1110/003/) specifically for
password spraying, and using the specific ID makes the rule actually useful
for threat-intel correlation.

Interviewers notice. "T1110" is textbook; "T1110.003" is someone who's
actually read the framework.

### 3. Event correlation beats single-event alerts

My privilege-escalation rule doesn't just fire on "user added to Domain
Admins." It looks for the sequence: a `4720` (account created) followed
within 10 minutes by a `4732` (added to a privileged group). When it sees
both, the severity jumps from HIGH to **CRITICAL**, with the label
"POSSIBLE BACKDOOR."

That's the pattern real attackers use — create a legit-looking account,
elevate it, then use it later — and a correlation rule is the only way to
catch it without drowning in noise. Writing it taught me that "time window"
isn't just a threshold; it's the whole reason SIEMs exist.

### 4. Real `.evtx` files are a totally different beast from synthetic JSON

I started with a log generator that produced clean JSON and built the
analyzer against that. Then I downloaded real samples from the excellent
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
repo and nothing worked.

Why? Because real Windows logs are:

- **XML inside a binary container** that needs `python-evtx` to decode
- **Timezone-aware** (every timestamp ends in `+00:00`) while my synthetic
  logs were naive `datetime` objects — mixing them raises a `TypeError`
- **Full of weird field values** like `-` instead of empty strings, and
  failure reasons encoded as `%%2313` instead of human text
- **Namespaced XML** — every `<EventData>` lookup needs the `schemas.microsoft.com`
  namespace or `find()` returns `None`

The fix was writing a dedicated parser module that normalises everything
back into the clean schema the rest of the pipeline expects. The lesson:
**always validate against real data as early as possible.** Synthetic logs
let you develop fast, but they lie about what production looks like.

### 5. Sigma rules are the industry's lingua franca, and they're worth learning

Originally my five rules were hardcoded in Python. They worked, but they
weren't portable — nobody at a real SOC would ever use them.

So I rewrote each rule as a [Sigma](https://github.com/SigmaHQ/sigma) YAML
document. Sigma is the generic detection-rule format that compiles to
Splunk SPL, Elastic KQL, Microsoft Sentinel, and basically every major SIEM.
You write the rule once; the SIEM-specific query writes itself.

My Python implementation still does the actual matching (a full Sigma →
Python compiler is a whole other project), but the rule *metadata* — title,
level, ATT&CK tags, false positives, references — lives in the YAML and
gets loaded dynamically at runtime. Every alert that comes out of the
analyzer is enriched with the Sigma rule ID and tags, which is exactly what
a real SIEM does.

Now the rules look like this:

```yaml
title: Brute Force Login Attempts
id: 9f3b6a1a-1c2a-4e3f-a1b4-0001000bf001
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  timeframe: 10m
  condition: selection | count() by IpAddress, TargetUserName >= 5
level: high
tags:
  - attack.credential_access
  - attack.t1110
```

Dropping a new YAML file into `rules/` is enough to add a new detection.
That feels real in a way hardcoded Python never did.

---

## The boring but important stuff I also added

- **A pytest test suite** — 24 tests covering every rule, plus edge cases
  that would trip up a junior (just-below-threshold, spread-too-far-apart,
  same-user-many-times). Tests take 90 ms to run.
- **An argparse CLI** — `--input`, `--output stdout|json|csv`, `--rules-dir`.
  Reads like a real tool, not a script.
- **Three output formats** — human report for analysts, JSON for SIEM
  ingestion, CSV for ticketing.
- **An architecture diagram** (Mermaid, so GitHub renders it natively).
- **A `falsepositives:` section in every rule** describing known noise sources.

None of that is glamorous. All of it was necessary.

---

## What's next

I want to:

1. Integrate **pySigma** so the YAML rules compile to real Splunk/Elastic
   queries, not just run through my Python loader
2. Add correlation across log sources — Windows Security + Sysmon + firewall
3. Ship it as a small HTTP service so a real SIEM could POST logs to it
4. Use it to hunt through Splunk's [BOTS v3 dataset](https://github.com/splunk/botsv3)
   and write up whatever I find

---

## Why this matters for job hunting

If you're a student trying to break into cybersecurity like I am, here's
the single most important thing I learned building this:

**Don't build a generic portfolio project. Build the thing that looks like
the actual job.**

SOC analysts don't spend their time writing Python scripts in the abstract.
They spend it reading logs, writing detection rules, tuning false positives,
and mapping what they see to MITRE. So that's what my project does. Every
piece of it — the rules directory, the severity levels, the recommended-
actions block, the false-positive suppression — mirrors what a real tier-1
analyst actually produces.

When a recruiter skims my GitHub, I want the headline to be: *"this person
has already been doing the job."*

That's the bar I'm trying to clear. One detection rule at a time.

---

*Naim is a CS senior looking for a Junior SOC Analyst role starting
mid-2026. You can find the repo at
[github.com/chefxx1/soc-log-analyzer](https://github.com/chefxx1/soc-log-analyzer).*
