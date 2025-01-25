"""Run rules over a time ordered event stream and produce alerts."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .events import Event
from .rules import Rule

MAX_SAMPLES = 25


@dataclass
class Alert:
    rule: Rule
    key: str                      # value of rule.group_by for this alert
    first: datetime
    last: datetime
    count: int = 0
    events: list[Event] = field(default_factory=list)   # up to MAX_SAMPLES
    severity: str = ""
    title: str = ""

    def __post_init__(self):
        self.severity = self.severity or self.rule.severity
        self.title = self.title or self.rule.title

    def add(self, e: Event) -> None:
        self.count += 1
        self.last = max(self.last, e.ts)
        if len(self.events) < MAX_SAMPLES:
            self.events.append(e)

    @property
    def src_ips(self) -> set[str]:
        return {e.src_ip for e in self.events if e.src_ip}

    @property
    def users(self) -> set[str]:
        return {e.user for e in self.events if e.user}

    @property
    def hosts(self) -> set[str]:
        return {e.host for e in self.events if e.host}


def _key(rule: Rule, e: Event) -> str:
    return str(e.get(rule.group_by) or "")


def run_rules(rules: list[Rule], events: list[Event]) -> list[Alert]:
    alerts: list[Alert] = []
    for rule in rules:
        if rule.type == "sequence":
            alerts += _sequence(rule, events)
        else:
            alerts += _threshold(rule, events)
    alerts.sort(key=lambda a: a.first)
    return alerts


def _threshold(rule: Rule, events: list[Event]) -> list[Alert]:
    """`match` rules are thresholds with count 1.

    A burst that keeps meeting the threshold extends one alert instead of
    creating a new alert per event; a gap longer than `window` starts a new one.
    """
    window = timedelta(seconds=rule.window)
    need = rule.count if rule.type == "threshold" else 1
    buffers: dict[str, deque[Event]] = defaultdict(deque)
    active: dict[str, Alert] = {}
    out: list[Alert] = []

    for e in events:
        if not rule.matches(e):
            continue
        key = _key(rule, e)
        if not key:
            continue
        buf = buffers[key]
        buf.append(e)
        while buf and e.ts - buf[0].ts > window:
            buf.popleft()

        current = active.get(key)
        if current and e.ts - current.last <= window:
            current.add(e)
            continue

        size = len({x.get(rule.distinct) for x in buf}) if rule.distinct else len(buf)
        if size >= need:
            alert = Alert(rule, key, buf[0].ts, e.ts)
            if rule.id == "LS-015":
                alert.title = f"IDS: {e.get('signature')}"
                if e.get("ids_severity") == 1:
                    alert.severity = "high"
            for x in buf:
                alert.add(x)
            active[key] = alert
            out.append(alert)
            buf.clear()
    return out


def _sequence(rule: Rule, events: list[Event]) -> list[Alert]:
    window = timedelta(seconds=rule.window)
    buffers: dict[str, deque[Event]] = defaultdict(deque)
    out: list[Alert] = []
    for e in events:
        key = _key(rule, e)
        if not key:
            continue
        if rule.matches(e):
            buffers[key].append(e)
            continue
        if rule.matches_then(e):
            buf = buffers[key]
            while buf and e.ts - buf[0].ts > window:
                buf.popleft()
            if len(buf) >= rule.count:
                alert = Alert(rule, key, buf[0].ts, e.ts)
                for x in list(buf)[-(MAX_SAMPLES - 1):]:
                    alert.add(x)
                alert.count = len(buf) + 1
                alert.events.append(e)
                out.append(alert)
                buf.clear()
    return out
