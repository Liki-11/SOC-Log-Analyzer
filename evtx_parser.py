"""
EVTX Parser - Reads real Windows .evtx Security log files and normalizes
them into the dict schema used by analyzer.py.

Only relevant SOC-interesting events are extracted:
  4624 / 4625  - Logon / Failed logon
  4648         - Logon using explicit credentials
  4672         - Special privileges assigned
  4720         - User account created
  4732         - Member added to security-enabled local group
"""

import xml.etree.ElementTree as ET
from datetime import datetime

from Evtx.Evtx import Evtx


EVENT_IDS_OF_INTEREST = {4624, 4625, 4648, 4672, 4720, 4732}

NAMESPACES = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _text(elem, xpath):
    """Safely extract text from a child element, or None."""
    found = elem.find(xpath, NAMESPACES)
    return found.text if found is not None else None


def _data_fields(event_elem):
    """Return {Name: Value} dict for all <Data Name="..."> entries under EventData."""
    fields = {}
    event_data = event_elem.find("e:EventData", NAMESPACES)
    if event_data is None:
        return fields
    for data in event_data.findall("e:Data", NAMESPACES):
        name = data.attrib.get("Name")
        if name:
            fields[name] = data.text or ""
    return fields


def _parse_system(event_elem):
    """Extract common fields from <System>."""
    system = event_elem.find("e:System", NAMESPACES)
    if system is None:
        return None

    event_id_raw = _text(system, "e:EventID")
    if event_id_raw is None:
        return None
    try:
        event_id = int(event_id_raw)
    except ValueError:
        return None

    time_elem = system.find("e:TimeCreated", NAMESPACES)
    timestamp = None
    if time_elem is not None:
        timestamp = time_elem.attrib.get("SystemTime")

    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "computer": _text(system, "e:Computer") or "",
    }


def _normalize_timestamp(ts):
    """Ensure timestamp is an ISO-8601 string that datetime.fromisoformat can parse."""
    if not ts:
        return datetime.now().isoformat()
    # Windows SystemTime often looks like "2023-05-14 03:22:15.123456" — make it ISO
    ts = ts.replace(" ", "T")
    # Strip trailing 'Z' or timezone suffix — fromisoformat in 3.11+ handles it, but be safe
    if ts.endswith("Z"):
        ts = ts[:-1]
    return ts


def _normalize_record(system_fields, data_fields):
    """
    Convert raw EVTX fields into the schema analyzer.py expects:
      timestamp, event_id, username, source_ip, workstation, domain, logon_type, ...
    """
    eid = system_fields["event_id"]
    ts = _normalize_timestamp(system_fields["timestamp"])

    base = {
        "timestamp": ts,
        "event_id": eid,
        "workstation": data_fields.get("WorkstationName") or system_fields.get("computer", ""),
        "domain": data_fields.get("TargetDomainName") or data_fields.get("SubjectDomainName") or "",
    }

    if eid in (4624, 4625):
        base.update({
            "description": "Successful login" if eid == 4624 else "Failed login",
            "username": data_fields.get("TargetUserName", ""),
            "source_ip": data_fields.get("IpAddress", "").strip("-") or "0.0.0.0",
            "logon_type": _safe_int(data_fields.get("LogonType")),
        })
        if eid == 4625:
            base["failure_reason"] = data_fields.get("FailureReason") or data_fields.get("Status", "")

    elif eid == 4648:
        base.update({
            "description": "Login using explicit credentials",
            "username": data_fields.get("TargetUserName", ""),
            "source_ip": data_fields.get("IpAddress", "").strip("-") or "0.0.0.0",
        })

    elif eid == 4672:
        base.update({
            "description": "Special privileges assigned to new logon",
            "username": data_fields.get("SubjectUserName", ""),
            "source_ip": "0.0.0.0",
            "privileges": (data_fields.get("PrivilegeList") or "").split(),
        })

    elif eid == 4720:
        base.update({
            "description": "User account created",
            "username": data_fields.get("TargetUserName", ""),
            "created_by": data_fields.get("SubjectUserName", ""),
            "source_ip": "0.0.0.0",
        })

    elif eid == 4732:
        base.update({
            "description": "Member added to security group",
            "username": data_fields.get("MemberName") or data_fields.get("TargetUserName", ""),
            "group_name": data_fields.get("TargetUserName") or data_fields.get("GroupName", ""),
            "added_by": data_fields.get("SubjectUserName", ""),
            "source_ip": "0.0.0.0",
        })

    return base


def _safe_int(value):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def parse_evtx(filepath):
    """
    Parse a .evtx file and return a list of normalized log dicts compatible
    with analyzer.load_logs() output. Filters to SOC-relevant event IDs only.
    """
    records = []
    with Evtx(filepath) as log:
        for record in log.records():
            try:
                xml_str = record.xml()
                root = ET.fromstring(xml_str)
            except ET.ParseError:
                continue

            system_fields = _parse_system(root)
            if system_fields is None:
                continue
            if system_fields["event_id"] not in EVENT_IDS_OF_INTEREST:
                continue

            data_fields = _data_fields(root)
            records.append(_normalize_record(system_fields, data_fields))

    records.sort(key=lambda r: r["timestamp"])
    return records
