"""
Log Generator - Creates realistic Windows Security Event Logs for testing.

Windows Event IDs (memorize these for SOC interviews):
  4624 = Successful login
  4625 = Failed login
  4720 = User account created
  4732 = User added to security group
  4672 = Special privileges assigned (admin login)
  4648 = Login using explicit credentials (pass-the-hash, runas)
"""

import argparse
import json
import random
import sys
from datetime import datetime, timedelta


# Simulated environment
USERS = ["jsmith", "admin", "svc_backup", "mjones", "agarcia", "klee", "root", "administrator"]
WORKSTATIONS = ["WS-PC01", "WS-PC02", "WS-PC03", "SRV-DC01", "SRV-FILE01", "SRV-WEB01"]
SOURCE_IPS = [
    "10.0.1.15", "10.0.1.22", "10.0.1.30",   # internal normal
    "10.0.1.50", "10.0.1.51",                   # internal suspicious
    "203.0.113.45", "198.51.100.12",             # external attackers
]
DOMAINS = ["CORP", "CORP", "CORP", "WORKGROUP"]


def generate_normal_login(timestamp):
    """Simulate a normal successful login during business hours."""
    return {
        "timestamp": timestamp.isoformat(),
        "event_id": 4624,
        "description": "Successful login",
        "username": random.choice(USERS[:5]),  # normal users
        "source_ip": random.choice(SOURCE_IPS[:3]),  # internal IPs
        "workstation": random.choice(WORKSTATIONS[:3]),
        "domain": "CORP",
        "logon_type": random.choice([2, 3, 10]),  # interactive, network, remote
    }


def generate_failed_login(timestamp, username=None, source_ip=None):
    """Simulate a failed login attempt."""
    return {
        "timestamp": timestamp.isoformat(),
        "event_id": 4625,
        "description": "Failed login",
        "username": username or random.choice(USERS),
        "source_ip": source_ip or random.choice(SOURCE_IPS),
        "workstation": random.choice(WORKSTATIONS),
        "domain": random.choice(DOMAINS),
        "logon_type": random.choice([2, 3, 10]),
        "failure_reason": random.choice([
            "Unknown user name or bad password",
            "Account locked out",
            "Account disabled",
        ]),
    }


def generate_account_created(timestamp):
    """Simulate a new user account being created."""
    return {
        "timestamp": timestamp.isoformat(),
        "event_id": 4720,
        "description": "User account created",
        "username": f"new_user_{random.randint(1, 99)}",
        "created_by": random.choice(["admin", "svc_backup", "jsmith"]),
        "source_ip": random.choice(SOURCE_IPS),
        "workstation": random.choice(WORKSTATIONS),
        "domain": "CORP",
    }


def generate_group_addition(timestamp):
    """Simulate a user being added to a privileged group."""
    return {
        "timestamp": timestamp.isoformat(),
        "event_id": 4732,
        "description": "Member added to security group",
        "username": random.choice(USERS),
        "group_name": random.choice(["Administrators", "Domain Admins", "Remote Desktop Users", "Backup Operators"]),
        "added_by": random.choice(["admin", "svc_backup"]),
        "source_ip": random.choice(SOURCE_IPS),
        "workstation": random.choice(WORKSTATIONS),
        "domain": "CORP",
    }


def generate_privilege_assigned(timestamp):
    """Simulate special admin privileges being assigned at login."""
    return {
        "timestamp": timestamp.isoformat(),
        "event_id": 4672,
        "description": "Special privileges assigned to new logon",
        "username": random.choice(["admin", "svc_backup", "administrator"]),
        "source_ip": random.choice(SOURCE_IPS),
        "workstation": random.choice(WORKSTATIONS),
        "domain": "CORP",
        "privileges": ["SeDebugPrivilege", "SeBackupPrivilege", "SeTakeOwnershipPrivilege"],
    }


def generate_logs(num_days=3, output_file="security_events.json"):
    """Generate a realistic mix of security events including attack patterns."""
    logs = []
    base_time = datetime.now() - timedelta(days=num_days)

    for day in range(num_days):
        day_start = base_time + timedelta(days=day)

        # --- Normal activity during business hours (8am - 6pm) ---
        for hour in range(8, 18):
            for _ in range(random.randint(3, 8)):
                t = day_start.replace(hour=hour, minute=random.randint(0, 59), second=random.randint(0, 59))
                logs.append(generate_normal_login(t))

            # Occasional failed login (normal — people mistype passwords)
            if random.random() < 0.3:
                t = day_start.replace(hour=hour, minute=random.randint(0, 59))
                logs.append(generate_failed_login(t))

        # --- ATTACK PATTERN 1: Brute force from external IP ---
        # An attacker tries many passwords against one account
        attack_hour = random.choice([1, 2, 3, 22, 23])  # late night
        attack_ip = "203.0.113.45"
        attack_start = day_start.replace(hour=attack_hour, minute=random.randint(0, 30))
        for i in range(random.randint(8, 20)):
            t = attack_start + timedelta(seconds=i * random.randint(2, 10))
            logs.append(generate_failed_login(t, username="admin", source_ip=attack_ip))
        # Attacker succeeds after brute force
        if random.random() < 0.4:
            t = attack_start + timedelta(minutes=5)
            log = generate_normal_login(t)
            log["username"] = "admin"
            log["source_ip"] = attack_ip
            logs.append(log)

        # --- ATTACK PATTERN 2: Account enumeration ---
        # Attacker tries different usernames from same IP
        if day == 1:
            enum_ip = "198.51.100.12"
            enum_start = day_start.replace(hour=14, minute=30)
            for i, user in enumerate(USERS):
                t = enum_start + timedelta(seconds=i * 5)
                logs.append(generate_failed_login(t, username=user, source_ip=enum_ip))

        # --- ATTACK PATTERN 3: After-hours admin login ---
        if day == 2:
            t = day_start.replace(hour=3, minute=15)
            suspicious_login = generate_normal_login(t)
            suspicious_login["username"] = "admin"
            suspicious_login["source_ip"] = "203.0.113.45"
            logs.append(suspicious_login)
            logs.append(generate_privilege_assigned(t))

        # --- ATTACK PATTERN 4: Privilege escalation ---
        if day == 1:
            t = day_start.replace(hour=15, minute=45)
            logs.append(generate_account_created(t))
            t2 = t + timedelta(minutes=2)
            group_log = generate_group_addition(t2)
            group_log["group_name"] = "Domain Admins"
            logs.append(group_log)

    # Sort by timestamp
    logs.sort(key=lambda x: x["timestamp"])

    with open(output_file, "w") as f:
        json.dump(logs, f, indent=2)

    print(f"Generated {len(logs)} security events -> {output_file}")
    print(f"Date range: {logs[0]['timestamp']} to {logs[-1]['timestamp']}")
    print(f"Event types: {dict((eid, sum(1 for l in logs if l['event_id'] == eid)) for eid in [4624, 4625, 4720, 4732, 4672])}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="generate-logs",
        description="Generate synthetic Windows Security Event Logs with embedded attack patterns.",
    )
    parser.add_argument("-o", "--output", default="security_events.json",
                        help="Output JSON file. Default: security_events.json")
    parser.add_argument("-d", "--days", type=int, default=3,
                        help="Number of days of activity to generate. Default: 3")
    parser.add_argument("-s", "--seed", type=int, default=None,
                        help="Random seed for reproducible output.")
    args = parser.parse_args(argv)

    if args.seed is not None:
        random.seed(args.seed)

    generate_logs(num_days=args.days, output_file=args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
