"""
SOC Log Analyzer - Detects threats in Windows Security Event Logs.

Detection rules with MITRE ATT&CK mapping:
  1. Brute Force          -> T1110 (Credential Access)
  2. Account Enumeration  -> T1110.003 (Password Spraying)
  3. After-Hours Login    -> T1078 (Valid Accounts)
  4. Privilege Escalation -> T1098 (Account Manipulation)
  5. External IP Login    -> T1133 (External Remote Services)
"""

import argparse
import csv
import json
import sys
from datetime import datetime, timedelta
from collections import defaultdict
from pathlib import Path


# ──────────────────────────────────────────────
# Severity levels used in SOC alert triage
# ──────────────────────────────────────────────
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"

# Business hours definition
BUSINESS_START = 7   # 7 AM
BUSINESS_END = 19    # 7 PM

# Known internal IP ranges (in a real SOC, this comes from your asset inventory)
INTERNAL_PREFIXES = ("10.", "172.16.", "192.168.")

# Thresholds (tune these based on your environment)
BRUTE_FORCE_THRESHOLD = 5       # failed logins from same IP to same user
BRUTE_FORCE_WINDOW_MIN = 10     # within this many minutes
ENUM_THRESHOLD = 4              # failed logins to different users from same IP
ENUM_WINDOW_MIN = 15            # within this many minutes


def load_logs(filepath):
    """
    Load logs from a JSON or EVTX file and attach a parsed `_time` datetime.
    Format is auto-detected from the file extension.
    """
    path = Path(filepath)
    suffix = path.suffix.lower()

    if suffix == ".evtx":
        from evtx_parser import parse_evtx
        logs = parse_evtx(str(path))
    else:
        with open(path) as f:
            logs = json.load(f)

    for log in logs:
        try:
            dt = datetime.fromisoformat(log["timestamp"])
        except (TypeError, ValueError):
            dt = datetime.now()
        if dt.tzinfo is not None:
            dt = dt.astimezone().replace(tzinfo=None)
        log["_time"] = dt
    return logs


def is_external_ip(ip):
    """
    Check if an IP is external (not in known internal ranges).
    Empty / placeholder IPs ('', '0.0.0.0', '-', '::1', '127.0.0.1') are NOT external —
    real Windows logs use these when the source is local or missing, and flagging
    them would drown the analyst in false positives.
    """
    if not ip or ip in ("0.0.0.0", "-", "::1", "127.0.0.1", "localhost"):
        return False
    return not any(ip.startswith(prefix) for prefix in INTERNAL_PREFIXES)


def is_after_hours(dt):
    """Check if a timestamp falls outside business hours or on a weekend."""
    if dt.weekday() >= 5:  # Saturday=5, Sunday=6
        return True
    if dt.hour < BUSINESS_START or dt.hour >= BUSINESS_END:
        return True
    return False


# ──────────────────────────────────────────────
# DETECTION RULES
# Each function scans all logs and returns alerts
# ──────────────────────────────────────────────

def detect_brute_force(logs):
    """
    RULE 1: Brute Force Detection
    MITRE ATT&CK: T1110 - Brute Force

    Logic: Multiple failed logins (Event 4625) from the same source IP
    targeting the same username within a short time window.

    Why this matters: Attackers use automated tools to guess passwords.
    A burst of failed logins from one IP = likely password guessing.
    """
    alerts = []
    failed_logins = [l for l in logs if l["event_id"] == 4625]

    # Group by (source_ip, username)
    groups = defaultdict(list)
    for log in failed_logins:
        key = (log["source_ip"], log["username"])
        groups[key].append(log)

    for (ip, user), attempts in groups.items():
        attempts.sort(key=lambda x: x["_time"])

        # Sliding window: check if N attempts fall within the time window
        for i in range(len(attempts)):
            window_end = attempts[i]["_time"] + timedelta(minutes=BRUTE_FORCE_WINDOW_MIN)
            window_attempts = [a for a in attempts[i:] if a["_time"] <= window_end]

            if len(window_attempts) >= BRUTE_FORCE_THRESHOLD:
                # Check if a successful login follows (attacker got in!)
                success_after = any(
                    l["event_id"] == 4624
                    and l["username"] == user
                    and l["source_ip"] == ip
                    and l["_time"] > attempts[i]["_time"]
                    and l["_time"] < window_end + timedelta(minutes=10)
                    for l in logs
                )

                severity = CRITICAL if success_after else HIGH
                alerts.append({
                    "rule": "Brute Force",
                    "severity": severity,
                    "mitre": "T1110",
                    "time": attempts[i]["timestamp"],
                    "source_ip": ip,
                    "target_user": user,
                    "attempts": len(window_attempts),
                    "success_after": success_after,
                    "detail": f"{len(window_attempts)} failed logins from {ip} -> {user} in {BRUTE_FORCE_WINDOW_MIN}min"
                        + (" [FOLLOWED BY SUCCESSFUL LOGIN]" if success_after else ""),
                })
                break  # one alert per group is enough

    return alerts


def detect_account_enumeration(logs):
    """
    RULE 2: Account Enumeration / Password Spraying
    MITRE ATT&CK: T1110.003 - Password Spraying

    Logic: One source IP fails to log in to multiple DIFFERENT usernames
    in a short window. Attacker is trying to find valid accounts.

    Why this matters: Before brute-forcing, attackers often enumerate
    which usernames exist by trying common passwords against many accounts.
    """
    alerts = []
    failed_logins = [l for l in logs if l["event_id"] == 4625]

    # Group by source_ip
    by_ip = defaultdict(list)
    for log in failed_logins:
        by_ip[log["source_ip"]].append(log)

    for ip, attempts in by_ip.items():
        attempts.sort(key=lambda x: x["_time"])

        for i in range(len(attempts)):
            window_end = attempts[i]["_time"] + timedelta(minutes=ENUM_WINDOW_MIN)
            window_attempts = [a for a in attempts[i:] if a["_time"] <= window_end]
            unique_users = set(a["username"] for a in window_attempts)

            if len(unique_users) >= ENUM_THRESHOLD:
                alerts.append({
                    "rule": "Account Enumeration",
                    "severity": HIGH,
                    "mitre": "T1110.003",
                    "time": attempts[i]["timestamp"],
                    "source_ip": ip,
                    "users_targeted": sorted(unique_users),
                    "attempts": len(window_attempts),
                    "detail": f"{ip} tried {len(unique_users)} different usernames in {ENUM_WINDOW_MIN}min: {', '.join(sorted(unique_users))}",
                })
                break

    return alerts


def detect_after_hours_login(logs):
    """
    RULE 3: After-Hours Login Detection
    MITRE ATT&CK: T1078 - Valid Accounts

    Logic: Successful login (Event 4624) outside business hours
    from an external IP or to a privileged account.

    Why this matters: Legitimate employees rarely log in at 3 AM.
    Attackers in different time zones often access compromised accounts
    during the victim's off-hours to avoid detection.
    """
    alerts = []
    successful_logins = [l for l in logs if l["event_id"] == 4624]
    privileged_users = {"admin", "administrator", "svc_backup", "root"}

    for log in successful_logins:
        if not is_after_hours(log["_time"]):
            continue

        is_privileged = log["username"].lower() in privileged_users
        is_external = is_external_ip(log["source_ip"])

        # Only alert if external IP, or privileged + truly off hours (not just business hours edge)
        if is_external or (is_privileged and (log["_time"].hour < 6 or log["_time"].hour >= 20)):
            severity = HIGH if (is_privileged and is_external) else MEDIUM
            alerts.append({
                "rule": "After-Hours Login",
                "severity": severity,
                "mitre": "T1078",
                "time": log["timestamp"],
                "source_ip": log["source_ip"],
                "username": log["username"],
                "external": is_external,
                "privileged_account": is_privileged,
                "detail": f"{'Privileged' if is_privileged else 'Standard'} account '{log['username']}' logged in at {log['_time'].strftime('%H:%M')} from {'external' if is_external else 'internal'} IP {log['source_ip']}",
            })

    return alerts


def detect_privilege_escalation(logs):
    """
    RULE 4: Privilege Escalation Detection
    MITRE ATT&CK: T1098 - Account Manipulation

    Logic: Detects two patterns:
      a) New account (4720) followed by group addition (4732) to a privileged group
      b) Any user added to Domain Admins or Administrators group

    Why this matters: After initial access, attackers create backdoor accounts
    and add them to admin groups to maintain persistent elevated access.
    """
    alerts = []
    privileged_groups = {"Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins"}

    # Detect additions to privileged groups
    group_additions = [l for l in logs if l["event_id"] == 4732]
    for log in group_additions:
        if log.get("group_name") in privileged_groups:
            # Check if this user was recently created (account created -> added to admins)
            recently_created = any(
                l["event_id"] == 4720
                and abs((log["_time"] - l["_time"]).total_seconds()) < 600  # within 10 min
                for l in logs
            )

            severity = CRITICAL if recently_created else HIGH
            alerts.append({
                "rule": "Privilege Escalation",
                "severity": severity,
                "mitre": "T1098",
                "time": log["timestamp"],
                "username": log["username"],
                "group": log["group_name"],
                "added_by": log.get("added_by", "unknown"),
                "new_account": recently_created,
                "detail": f"User '{log['username']}' added to '{log['group_name']}' by '{log.get('added_by', 'unknown')}'"
                    + (" [NEW ACCOUNT - POSSIBLE BACKDOOR]" if recently_created else ""),
            })

    return alerts


def detect_external_ip_login(logs):
    """
    RULE 5: External IP Successful Login
    MITRE ATT&CK: T1133 - External Remote Services

    Logic: Successful login from a non-internal IP address.

    Why this matters: Unless you have remote workers or VPN, logins from
    external IPs could mean compromised credentials being used from outside.
    """
    alerts = []
    successful_logins = [l for l in logs if l["event_id"] == 4624]

    for log in successful_logins:
        if is_external_ip(log["source_ip"]):
            alerts.append({
                "rule": "External IP Login",
                "severity": MEDIUM,
                "mitre": "T1133",
                "time": log["timestamp"],
                "source_ip": log["source_ip"],
                "username": log["username"],
                "detail": f"Login from external IP {log['source_ip']} as '{log['username']}'",
            })

    return alerts


# ──────────────────────────────────────────────
# MAIN ANALYSIS ENGINE
# ──────────────────────────────────────────────

RULES = [
    detect_brute_force,
    detect_account_enumeration,
    detect_after_hours_login,
    detect_privilege_escalation,
    detect_external_ip_login,
]

# Registry used by the Sigma YAML loader to bind rule files to Python impls.
IMPL_REGISTRY = {
    "detect_brute_force": detect_brute_force,
    "detect_account_enumeration": detect_account_enumeration,
    "detect_after_hours_login": detect_after_hours_login,
    "detect_privilege_escalation": detect_privilege_escalation,
    "detect_external_ip_login": detect_external_ip_login,
}

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}

EVENT_NAMES = {
    4624: "Successful Login",
    4625: "Failed Login",
    4720: "Account Created",
    4732: "Group Membership Change",
    4672: "Privilege Assigned",
    4648: "Explicit Credentials",
}


def run_rules(logs, rules_dir=None):
    """
    Run all detection rules against the logs and return sorted alerts.

    If `rules_dir` is provided (or the default `rules/` directory exists),
    rules are loaded from Sigma YAML files and bound to Python impls via
    IMPL_REGISTRY. Otherwise we fall back to the hardcoded RULES list.
    """
    try:
        from sigma_loader import load_rules, DEFAULT_RULES_DIR
        target_dir = Path(rules_dir) if rules_dir else DEFAULT_RULES_DIR
        sigma_rules = load_rules(target_dir, impl_registry=IMPL_REGISTRY) if target_dir.exists() else []
    except ImportError:
        sigma_rules = []

    all_alerts = []
    if sigma_rules:
        for rule in sigma_rules:
            all_alerts.extend(rule.run(logs))
    else:
        for rule_func in RULES:
            all_alerts.extend(rule_func(logs))

    all_alerts.sort(key=lambda a: (SEVERITY_ORDER.get(a["severity"], 4), a["time"]))
    return all_alerts


def summarize(logs, alerts):
    """Build a structured summary dict (format-agnostic)."""
    event_counts = defaultdict(int)
    for log in logs:
        event_counts[log["event_id"]] += 1

    severity_counts = defaultdict(int)
    for alert in alerts:
        severity_counts[alert["severity"]] += 1

    return {
        "total_events": len(logs),
        "time_range": {
            "start": logs[0]["timestamp"] if logs else None,
            "end": logs[-1]["timestamp"] if logs else None,
        },
        "event_counts": dict(event_counts),
        "alert_count": len(alerts),
        "severity_counts": {
            "CRITICAL": severity_counts.get(CRITICAL, 0),
            "HIGH": severity_counts.get(HIGH, 0),
            "MEDIUM": severity_counts.get(MEDIUM, 0),
            "LOW": severity_counts.get(LOW, 0),
        },
    }


def print_report(logs, alerts, stream=sys.stdout):
    """Render the human-readable SOC report to a text stream."""
    summary = summarize(logs, alerts)
    sev = summary["severity_counts"]

    print("=" * 70, file=stream)
    print("  SOC LOG ANALYZER - Threat Detection Report", file=stream)
    print("=" * 70, file=stream)

    print(f"\nLoaded {summary['total_events']} events", file=stream)
    if logs:
        print(f"Time range: {summary['time_range']['start']} to {summary['time_range']['end']}", file=stream)

    print("\nEvent Summary:", file=stream)
    for eid, count in sorted(summary["event_counts"].items()):
        name = EVENT_NAMES.get(eid, "Other")
        print(f"  Event {eid} ({name:<30s}): {count}", file=stream)

    print(f"\n{'=' * 70}", file=stream)
    print(f"  ALERTS GENERATED: {summary['alert_count']}", file=stream)
    print(f"{'=' * 70}", file=stream)
    print(
        f"\n  CRITICAL: {sev['CRITICAL']}  |  HIGH: {sev['HIGH']}  |  "
        f"MEDIUM: {sev['MEDIUM']}  |  LOW: {sev['LOW']}\n",
        file=stream,
    )

    for i, alert in enumerate(alerts, 1):
        prefix = {CRITICAL: "!!!", HIGH: "!! ", MEDIUM: "!  ", LOW: "   "}.get(alert["severity"], "   ")
        print(f"  [{prefix}] Alert #{i}: {alert['rule']}", file=stream)
        print(f"        Severity : {alert['severity']}", file=stream)
        print(f"        MITRE    : {alert['mitre']}", file=stream)
        print(f"        Time     : {alert['time']}", file=stream)
        print(f"        Detail   : {alert['detail']}\n", file=stream)

    print("=" * 70, file=stream)
    print("  RECOMMENDED ACTIONS", file=stream)
    print("=" * 70, file=stream)
    if sev["CRITICAL"] > 0:
        print("  [!] CRITICAL alerts require IMMEDIATE investigation", file=stream)
        print("      -> Isolate affected hosts", file=stream)
        print("      -> Reset compromised credentials", file=stream)
        print("      -> Check for lateral movement", file=stream)
    if sev["HIGH"] > 0:
        print("  [!] HIGH alerts should be investigated within 1 hour", file=stream)
        print("      -> Verify with asset owners", file=stream)
        print("      -> Check related logs for context", file=stream)
    if sev["MEDIUM"] > 0:
        print("  [*] MEDIUM alerts should be reviewed within 4 hours", file=stream)
        print("      -> May be false positives - verify with user/team", file=stream)
    print("=" * 70, file=stream)


def write_json(logs, alerts, output_path):
    """Write a machine-readable JSON report (suitable for SIEM ingestion)."""
    payload = {
        "summary": summarize(logs, alerts),
        "alerts": alerts,
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)


def write_csv(alerts, output_path):
    """Write alerts as CSV for spreadsheet / ticketing import."""
    fields = ["rule", "severity", "mitre", "time", "detail"]
    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for alert in alerts:
            writer.writerow(alert)


def analyze(log_file, output_format="stdout", output_file=None, rules_dir=None):
    """Run the full analysis pipeline and emit results in the requested format."""
    logs = load_logs(log_file)
    alerts = run_rules(logs, rules_dir=rules_dir)

    if output_format == "stdout":
        print_report(logs, alerts)
    elif output_format == "json":
        target = output_file or "alerts.json"
        write_json(logs, alerts, target)
        print(f"[+] Wrote {len(alerts)} alerts to {target}", file=sys.stderr)
    elif output_format == "csv":
        target = output_file or "alerts.csv"
        write_csv(alerts, target)
        print(f"[+] Wrote {len(alerts)} alerts to {target}", file=sys.stderr)
    else:
        raise ValueError(f"Unknown output format: {output_format}")

    return alerts


def build_parser():
    parser = argparse.ArgumentParser(
        prog="soc-log-analyzer",
        description="Detect threats in Windows Security Event Logs using MITRE ATT&CK-mapped rules.",
    )
    parser.add_argument(
        "-i", "--input",
        default="security_events.json",
        help="Path to input log file (.json or .evtx). Default: security_events.json",
    )
    parser.add_argument(
        "-o", "--output",
        choices=["stdout", "json", "csv"],
        default="stdout",
        help="Output format. Default: stdout (human-readable report)",
    )
    parser.add_argument(
        "-f", "--output-file",
        default=None,
        help="Output file path (used with --output json|csv). Defaults to alerts.json / alerts.csv",
    )
    parser.add_argument(
        "-r", "--rules-dir",
        default=None,
        help="Directory of Sigma YAML rules. Defaults to ./rules (falls back to built-in Python rules).",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    if not Path(args.input).exists():
        print(f"[!] Input file not found: {args.input}", file=sys.stderr)
        return 2

    analyze(
        args.input,
        output_format=args.output,
        output_file=args.output_file,
        rules_dir=args.rules_dir,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
