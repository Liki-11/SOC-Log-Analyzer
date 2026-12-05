"""
Shared pytest fixtures for the SOC Log Analyzer test suite.

The detection rules expect log dicts that already have a `_time` datetime
attached (normally done by analyzer.load_logs). `make_event` builds a single
log dict; `build_logs` accepts a list of (minutes_offset, event_dict) tuples
anchored at a base time, so tests read naturally in chronological order.
"""

import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

# Ensure the project root is importable when running `pytest` from anywhere.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


BASE_TIME = datetime(2026, 4, 13, 10, 0, 0)  # Monday, 10:00am (business hours)
AFTER_HOURS_TIME = datetime(2026, 4, 13, 3, 15, 0)  # Monday, 3:15am (off hours)
WEEKEND_TIME = datetime(2026, 4, 11, 14, 0, 0)  # Saturday afternoon


def make_event(event_id, offset_minutes=0, base=BASE_TIME, **kwargs):
    """
    Build a single log dict with the schema analyzer.py expects.
    offset_minutes is added to the base time so tests can express chronology.
    """
    t = base + timedelta(minutes=offset_minutes)
    event = {
        "event_id": event_id,
        "timestamp": t.isoformat(),
        "_time": t,
        "username": kwargs.pop("username", "jsmith"),
        "source_ip": kwargs.pop("source_ip", "10.0.1.15"),
        "workstation": kwargs.pop("workstation", "WS-PC01"),
        "domain": kwargs.pop("domain", "CORP"),
    }
    event.update(kwargs)
    return event


@pytest.fixture
def make_event_fn():
    """Expose make_event as a fixture for tests that prefer injection."""
    return make_event
