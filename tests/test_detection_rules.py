"""
Unit tests for the 5 detection rules in analyzer.py.

For each rule we cover:
  - happy path: the attack pattern IS detected
  - edge case: just below threshold / just at threshold
  - negative case: clean traffic produces no alert
  - severity escalation where applicable
"""

from datetime import datetime

import pytest

from analyzer import (
    detect_brute_force,
    detect_account_enumeration,
    detect_after_hours_login,
    detect_privilege_escalation,
    detect_external_ip_login,
    is_after_hours,
    is_external_ip,
    BRUTE_FORCE_THRESHOLD,
    ENUM_THRESHOLD,
    CRITICAL,
    HIGH,
    MEDIUM,
)
from tests.conftest import make_event, BASE_TIME, AFTER_HOURS_TIME, WEEKEND_TIME


# ──────────────────────────────────────────────
# Helper assertions
# ──────────────────────────────────────────────

def _alerts_by_rule(alerts, rule_name):
    return [a for a in alerts if a["rule"] == rule_name]


# ──────────────────────────────────────────────
# is_external_ip / is_after_hours utility checks
# ──────────────────────────────────────────────

class TestIpClassification:
    def test_internal_ips_are_not_external(self):
        for ip in ["10.0.1.5", "172.16.0.1", "192.168.1.100"]:
            assert is_external_ip(ip) is False

    def test_public_ips_are_external(self):
        for ip in ["203.0.113.45", "198.51.100.12", "8.8.8.8"]:
            assert is_external_ip(ip) is True

    def test_placeholders_are_not_external(self):
        """0.0.0.0, '-', loopback etc. should NOT be treated as external (FP fix)."""
        for ip in ["", "0.0.0.0", "-", "::1", "127.0.0.1", "localhost"]:
            assert is_external_ip(ip) is False


class TestAfterHours:
    def test_business_hours_weekday_is_not_after_hours(self):
        assert is_after_hours(datetime(2026, 4, 13, 10, 0)) is False  # Mon 10am

    def test_early_morning_weekday_is_after_hours(self):
        assert is_after_hours(datetime(2026, 4, 13, 3, 0)) is True  # Mon 3am

    def test_weekend_is_after_hours_even_at_noon(self):
        assert is_after_hours(datetime(2026, 4, 11, 12, 0)) is True  # Sat noon


# ──────────────────────────────────────────────
# Rule 1: Brute Force
# ──────────────────────────────────────────────

class TestBruteForce:
    def test_detects_brute_force_at_threshold(self):
        logs = [
            make_event(4625, offset_minutes=i * 0.5, source_ip="203.0.113.45", username="admin")
            for i in range(BRUTE_FORCE_THRESHOLD)
        ]
        alerts = detect_brute_force(logs)
        assert len(alerts) == 1
        assert alerts[0]["severity"] == HIGH
        assert alerts[0]["mitre"] == "T1110"
        assert alerts[0]["target_user"] == "admin"

    def test_below_threshold_does_not_alert(self):
        logs = [
            make_event(4625, offset_minutes=i * 0.5, source_ip="203.0.113.45", username="admin")
            for i in range(BRUTE_FORCE_THRESHOLD - 1)
        ]
        assert detect_brute_force(logs) == []

    def test_escalates_to_critical_when_followed_by_success(self):
        logs = [
            make_event(4625, offset_minutes=i * 0.5, source_ip="203.0.113.45", username="admin")
            for i in range(BRUTE_FORCE_THRESHOLD)
        ]
        # Successful login from same IP/user shortly after = compromise
        logs.append(make_event(4624, offset_minutes=8, source_ip="203.0.113.45", username="admin"))
        alerts = detect_brute_force(logs)
        assert len(alerts) == 1
        assert alerts[0]["severity"] == CRITICAL
        assert alerts[0]["success_after"] is True

    def test_different_users_do_not_trigger_brute_force(self):
        """Failing on many different users is enumeration, not brute force."""
        logs = [
            make_event(4625, offset_minutes=i * 0.5, source_ip="203.0.113.45", username=f"user{i}")
            for i in range(BRUTE_FORCE_THRESHOLD)
        ]
        assert detect_brute_force(logs) == []

    def test_spread_beyond_window_does_not_alert(self):
        """Failures too far apart don't count — brute force requires a burst."""
        logs = [
            make_event(4625, offset_minutes=i * 15, source_ip="203.0.113.45", username="admin")
            for i in range(BRUTE_FORCE_THRESHOLD)
        ]
        assert detect_brute_force(logs) == []


# ──────────────────────────────────────────────
# Rule 2: Account Enumeration
# ──────────────────────────────────────────────

class TestAccountEnumeration:
    def test_detects_password_spray(self):
        logs = [
            make_event(4625, offset_minutes=i * 0.5, source_ip="198.51.100.12", username=f"user{i}")
            for i in range(ENUM_THRESHOLD)
        ]
        alerts = detect_account_enumeration(logs)
        assert len(alerts) == 1
        assert alerts[0]["severity"] == HIGH
        assert alerts[0]["mitre"] == "T1110.003"

    def test_same_user_many_times_is_not_enumeration(self):
        """Hitting one user repeatedly is brute force, not enumeration."""
        logs = [
            make_event(4625, offset_minutes=i * 0.5, source_ip="198.51.100.12", username="admin")
            for i in range(10)
        ]
        assert detect_account_enumeration(logs) == []

    def test_below_user_threshold_does_not_alert(self):
        logs = [
            make_event(4625, offset_minutes=i * 0.5, source_ip="198.51.100.12", username=f"user{i}")
            for i in range(ENUM_THRESHOLD - 1)
        ]
        assert detect_account_enumeration(logs) == []


# ──────────────────────────────────────────────
# Rule 3: After-Hours Login
# ──────────────────────────────────────────────

class TestAfterHoursLogin:
    def test_external_login_at_3am_alerts(self):
        logs = [
            make_event(
                4624,
                base=AFTER_HOURS_TIME,
                username="jsmith",
                source_ip="203.0.113.45",
            )
        ]
        alerts = detect_after_hours_login(logs)
        assert len(alerts) == 1
        assert alerts[0]["mitre"] == "T1078"

    def test_privileged_external_after_hours_is_high(self):
        logs = [
            make_event(
                4624,
                base=AFTER_HOURS_TIME,
                username="admin",
                source_ip="203.0.113.45",
            )
        ]
        alerts = detect_after_hours_login(logs)
        assert alerts[0]["severity"] == HIGH
        assert alerts[0]["privileged_account"] is True
        assert alerts[0]["external"] is True

    def test_business_hours_login_does_not_alert(self):
        logs = [make_event(4624, base=BASE_TIME, username="jsmith", source_ip="10.0.1.15")]
        assert detect_after_hours_login(logs) == []

    def test_internal_standard_user_after_hours_does_not_alert(self):
        """Normal user on internal IP, slightly after hours = not suspicious enough."""
        logs = [
            make_event(
                4624,
                base=datetime(2026, 4, 13, 20, 0),  # 8pm, just past business hours
                username="jsmith",
                source_ip="10.0.1.15",
            )
        ]
        assert detect_after_hours_login(logs) == []


# ──────────────────────────────────────────────
# Rule 4: Privilege Escalation
# ──────────────────────────────────────────────

class TestPrivilegeEscalation:
    def test_new_account_added_to_domain_admins_is_critical(self):
        logs = [
            make_event(4720, offset_minutes=0, username="backdoor"),
            make_event(4732, offset_minutes=2, username="backdoor",
                       group_name="Domain Admins", added_by="attacker"),
        ]
        alerts = detect_privilege_escalation(logs)
        assert len(alerts) == 1
        assert alerts[0]["severity"] == CRITICAL
        assert alerts[0]["new_account"] is True

    def test_existing_user_added_to_admins_is_high(self):
        """No recent 4720 event → still suspicious but not CRITICAL."""
        logs = [
            make_event(4732, offset_minutes=0, username="jsmith",
                       group_name="Administrators", added_by="admin"),
        ]
        alerts = detect_privilege_escalation(logs)
        assert len(alerts) == 1
        assert alerts[0]["severity"] == HIGH
        assert alerts[0]["new_account"] is False

    def test_addition_to_non_privileged_group_does_not_alert(self):
        logs = [
            make_event(4732, offset_minutes=0, username="jsmith",
                       group_name="Remote Desktop Users", added_by="admin"),
        ]
        assert detect_privilege_escalation(logs) == []


# ──────────────────────────────────────────────
# Rule 5: External IP Login
# ──────────────────────────────────────────────

class TestExternalIpLogin:
    def test_external_ip_login_alerts(self):
        logs = [make_event(4624, username="jsmith", source_ip="203.0.113.45")]
        alerts = detect_external_ip_login(logs)
        assert len(alerts) == 1
        assert alerts[0]["severity"] == MEDIUM
        assert alerts[0]["mitre"] == "T1133"

    def test_internal_ip_login_does_not_alert(self):
        logs = [make_event(4624, username="jsmith", source_ip="10.0.1.15")]
        assert detect_external_ip_login(logs) == []

    def test_placeholder_ip_does_not_alert(self):
        """0.0.0.0 in real logs = missing/local source, not an external login."""
        logs = [make_event(4624, username="SYSTEM", source_ip="0.0.0.0")]
        assert detect_external_ip_login(logs) == []
