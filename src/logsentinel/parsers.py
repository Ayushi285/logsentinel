"""Parsers for Linux auth logs, web access logs, Windows event exports and Suricata eve.json."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from .events import Event

# --------------------------------------------------------------------------- auth.log

SYSLOG_TS = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d) (?P<host>\S+) (?P<prog>[\w\-./]+)(?:\[\d+\])?: (?P<msg>.*)$")
ISO_TS = re.compile(r"^(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) (?P<host>\S+) (?P<prog>[\w\-./]+)(?:\[\d+\])?: (?P<msg>.*)$")

AUTH_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"Failed (?:password|publickey) for invalid user (?P<user>\S+) from (?P<ip>\S+)"), "invalid_user", "failure"),
    (re.compile(r"Failed (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)"), "auth_failure", "failure"),
    (re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"), "invalid_user", "failure"),
    (re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+)"), "auth_success", "success"),
    (re.compile(r"^\s*(?P<user>\S+) : (?:user NOT in sudoers|\d+ incorrect password attempts?)"), "sudo_denied", "failure"),
    (re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<command>.*)$"), "sudo_command", "success"),
    (re.compile(r"new user: name=(?P<user>[^,\s]+)"), "user_created", "success"),
    (re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>sudo|wheel|admin|root)'"), "group_add_admin", "success"),
]

MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _parse_iso(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_auth_line(line: str, year: int) -> Event | None:
    line = line.rstrip("\n")
    if m := SYSLOG_TS.match(line):
        h, mi, s = map(int, m["time"].split(":"))
        ts = datetime(year, MONTHS[m["mon"]], int(m["day"]), h, mi, s, tzinfo=timezone.utc)
    elif m := ISO_TS.match(line):
        ts = _parse_iso(m["iso"])
    else:
        return None
    msg = m["msg"]
    for pattern, action, outcome in AUTH_PATTERNS:
        if (p := pattern.search(msg)) is None:
            continue
        # sudo lines only come from the sudo program; avoid matching "user : ..." elsewhere
        if action.startswith("sudo") and not m["prog"].startswith("sudo"):
            continue
        g = p.groupdict()
        fields = {"program": m["prog"]}
        if "command" in g:
            fields["command"] = g["command"].strip()
        if "group" in g:
            fields["group"] = g["group"]
        return Event(ts, "auth", m["host"], action, outcome, g.get("ip", ""), g.get("user", ""), msg, line, fields)
    return None


# --------------------------------------------------------------------------- web access log

ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<ruser>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]+))?" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_access_line(line: str, host: str) -> Event | None:
    m = ACCESS.match(line.rstrip("\n"))
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    status = int(m["status"])
    path = m["path"]
    fields = {
        "method": m["method"],
        "path": path,
        "path_decoded": unquote_plus(path),
        "status": status,
        "user_agent": m["ua"] or "",
    }
    outcome = "failure" if status >= 400 else "success"
    msg = f'{m["method"]} {path} {status}'
    user = "" if m["ruser"] == "-" else m["ruser"]
    return Event(ts, "web", host, "http_request", outcome, m["ip"], user, msg, line.rstrip("\n"), fields)


# --------------------------------------------------------------------------- Windows events (JSON export)

WIN_ACTIONS = {
    4624: ("auth_success", "success"),
    4625: ("auth_failure", "failure"),
    4720: ("user_created", "success"),
    4728: ("group_add_admin", "success"),
    4732: ("group_add_admin", "success"),
    4756: ("group_add_admin", "success"),
    4688: ("process_create", "success"),
    1: ("process_create", "success"),       # Sysmon process create
    1102: ("log_cleared", "success"),
    104: ("log_cleared", "success"),
}


def parse_windows_record(rec: dict) -> Event | None:
    try:
        event_id = int(rec.get("EventID") or rec.get("Id"))
    except (TypeError, ValueError):
        return None
    action, outcome = WIN_ACTIONS.get(event_id, ("other", ""))
    ts = _parse_iso(str(rec.get("TimeCreated")))
    user = rec.get("TargetUserName") or rec.get("User") or rec.get("SubjectUserName") or ""
    if event_id in (4728, 4732, 4756) and rec.get("MemberName"):
        user = rec["MemberName"]
    ip = rec.get("IpAddress") or rec.get("SourceIp") or ""
    if ip in ("-", "::1", "127.0.0.1"):
        ip = ""
    fields = {"event_id": event_id}
    for k_src, k_dst in (("CommandLine", "command"), ("Image", "image"), ("NewProcessName", "image"),
                         ("ParentImage", "parent_image"), ("LogonType", "logon_type"), ("TargetGroup", "group"),
                         ("SubjectUserName", "actor")):
        if rec.get(k_src) not in (None, ""):
            fields[k_dst] = rec[k_src]
    msg = rec.get("Message") or f"EventID {event_id}"
    return Event(ts, "windows", rec.get("Computer", ""), action, outcome, ip, user, msg, json.dumps(rec), fields)


# --------------------------------------------------------------------------- Suricata eve.json

def parse_eve_record(rec: dict) -> Event | None:
    if rec.get("event_type") != "alert":
        return None
    a = rec.get("alert", {})
    fields = {
        "signature": a.get("signature", ""),
        "signature_id": a.get("signature_id"),
        "category": a.get("category", ""),
        "ids_severity": a.get("severity", 3),  # Suricata: 1 high, 3 low
        "dest_ip": rec.get("dest_ip", ""),
        "dest_port": rec.get("dest_port"),
        "proto": rec.get("proto", ""),
    }
    return Event(_parse_iso(rec["timestamp"]), "suricata", rec.get("host", "sensor"), "ids_alert", "",
                 rec.get("src_ip", ""), "", a.get("signature", ""), json.dumps(rec), fields)


# --------------------------------------------------------------------------- file dispatch

def _json_records(text: str) -> list[dict]:
    text = text.strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def detect_type(path: Path, first_line: str) -> str | None:
    name = path.name.lower()
    if "eve" in name and name.endswith((".json", ".jsonl")):
        return "suricata"
    if name.endswith((".json", ".jsonl")):
        return "suricata" if '"event_type"' in first_line else "windows"
    if "access" in name or ACCESS.match(first_line):
        return "web"
    if "auth" in name or "secure" in name or SYSLOG_TS.match(first_line) or ISO_TS.match(first_line):
        return "auth"
    return None


def parse_file(path: Path, year: int, kind: str | None = None) -> tuple[str | None, list[Event], int]:
    """Return (log type, events, unparsed line count)."""
    text = path.read_text(errors="replace")
    first = next((l for l in text.splitlines() if l.strip()), "")
    kind = kind or detect_type(path, first)
    events: list[Event] = []
    skipped = 0
    if kind == "auth":
        for line in text.splitlines():
            if not line.strip():
                continue
            e = parse_auth_line(line, year)
            events.append(e) if e else None
            skipped += e is None
    elif kind == "web":
        host = path.stem.split("_")[0] if "_" in path.stem else "web"
        for line in text.splitlines():
            if not line.strip():
                continue
            e = parse_access_line(line, host)
            events.append(e) if e else None
            skipped += e is None
    elif kind in ("windows", "suricata"):
        fn = parse_windows_record if kind == "windows" else parse_eve_record
        for rec in _json_records(text):
            e = fn(rec)
            if e:
                events.append(e)
    return kind, events, skipped


def load_paths(paths: list[Path], year: int) -> tuple[list[Event], dict[str, dict]]:
    files: list[Path] = []
    for p in paths:
        files += sorted(f for f in p.rglob("*") if f.is_file()) if p.is_dir() else [p]
    events: list[Event] = []
    stats: dict[str, dict] = {}
    for f in files:
        kind, evs, skipped = parse_file(f, year)
        if kind is None:
            continue
        events += evs
        stats[str(f)] = {"type": kind, "events": len(evs), "unparsed": skipped}
    events.sort(key=lambda e: e.ts)
    return events, stats
