# Real EVTX Attack Samples

This directory contains a small set of **real** Windows `.evtx` files pulled
from the public [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
repository by Samir Bousseaden. They let us validate the analyzer against
non-synthetic data — the single most important credibility check for any
detection tool.

## Files

| File | Source | What it contains |
|------|--------|------------------|
| `logon_events.evtx` | `Credential Access/CA_4624_4625_LogonType2_LogonProc_chrome.evtx` | A mix of successful (4624) and failed (4625) interactive logons on a Windows 10 host |
| `guest_added_to_admins.evtx` | `Persistence/Network_Service_Guest_added_to_admins_4732.evtx` | The Guest account being added to the local Administrators group — a classic persistence / privilege-escalation pattern |

## Running the analyzer against them

```bash
python analyzer.py -i samples/guest_added_to_admins.evtx
```

## Expected output (guest_added_to_admins.evtx)

```
Loaded 2 events
Event Summary:
  Event 4732 (Group Membership Change       ): 2

ALERTS GENERATED: 2
  CRITICAL: 0  |  HIGH: 2  |  MEDIUM: 0  |  LOW: 0

  [!! ] Alert #1: Privilege Escalation
        Severity : HIGH
        MITRE    : T1098
        Detail   : User '-' added to 'Administrators' by 'IEUser'
```

The **Privilege Escalation** rule correctly fires on a real-world attack
sample it has never seen before — the same MITRE T1098 behaviour the rule
was designed to catch, in actual Windows Security Event Log data.

## Expected output (logon_events.evtx)

Only four events are present (3 successful + 1 failed logon), which is
below every threshold-based rule. As expected the analyzer reports **0
alerts** — demonstrating that the rules do NOT fire on benign noise.

## Attribution

All `.evtx` samples are © their respective authors and redistributed under
the terms of the EVTX-ATTACK-SAMPLES repository. They are used here solely
for validating detection logic.
