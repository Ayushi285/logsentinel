"""Group alerts into incidents and score them.

Correlation logic, in the order an analyst would do it:
1. Alerts that carry a source IP belong to that IP.
2. Alerts without an IP (sudo, new user, PowerShell) are attributed to the IP
   that last logged in to the same host as the same user, if that login was
   within SESSION_WINDOW and that IP is already suspicious (it raised its own
   alerts). This links "attacker logs in, then creates a user" without blaming
   ordinary office logins.
3. Remaining alerts are grouped by host.
4. Alerts for the same entity that are less than MERGE_GAP apart form one incident.
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .detect import Alert
from .events import Event
from .rules import SEVERITY_WEIGHT

SESSION_WINDOW = timedelta(hours=12)
MERGE_GAP = timedelta(hours=2)


@dataclass
class Incident:
    id: int
    entity: str
    alerts: list[Alert] = field(default_factory=list)
    attributed: dict[int, str] = field(default_factory=dict)   # id(alert) -> how it was linked

    @property
    def first(self) -> datetime:
        return min(a.first for a in self.alerts)

    @property
    def last(self) -> datetime:
        return max(a.last for a in self.alerts)

    @property
    def score(self) -> int:
        # strongest alert of each distinct rule, plus a bonus per extra ATT&CK tactic (multi stage attack)
        per_rule: dict[str, int] = {}
        for a in self.alerts:
            per_rule[a.rule.id] = max(per_rule.get(a.rule.id, 0), SEVERITY_WEIGHT[a.severity])
        bonus = 2 * max(0, len(self.tactics) - 1)
        return min(100, sum(per_rule.values()) + bonus)

    @property
    def severity(self) -> str:
        if any(a.severity == "critical" for a in self.alerts) or self.score >= 15:
            return "critical"
        if self.score >= 8:
            return "high"
        if self.score >= 3:
            return "medium"
        return "low"

    @property
    def tactics(self) -> list[str]:
        seen: list[str] = []
        for a in sorted(self.alerts, key=lambda a: a.first):
            t = (a.rule.attack or {}).get("tactic")
            if t and t not in seen:
                seen.append(t)
        return seen

    @property
    def techniques(self) -> list[str]:
        seen: list[str] = []
        for a in self.alerts:
            if a.rule.attack:
                label = f"{a.rule.attack['id']} {a.rule.attack['name']}"
                if label not in seen:
                    seen.append(label)
        return seen

    def iocs(self) -> dict[str, list[str]]:
        ips, users, hosts, commands, urls = set(), set(), set(), set(), set()
        for a in self.alerts:
            for e in a.events:
                ips.add(e.src_ip) if e.src_ip else None
                users.add(e.user) if e.user else None
                hosts.add(e.host) if e.host else None
                if cmd := e.get("command"):
                    commands.add(cmd)
                if a.rule.id in ("LS-007", "LS-008", "LS-009") and (p := e.get("path")):
                    urls.add(p)
        return {k: sorted(v) for k, v in
                {"ips": ips, "users": users, "hosts": hosts, "commands": commands, "urls": urls}.items() if v}

    def summary(self) -> str:
        parts = []
        for a in sorted(self.alerts, key=lambda a: a.first):
            parts.append(f"{a.first:%H:%M} {a.title.lower()} ({a.count} event{'s' if a.count != 1 else ''})")
        return f"{self.entity}: " + "; then ".join(parts) + "."


def _session_index(events: list[Event]) -> dict[tuple[str, str], list[tuple[datetime, str]]]:
    idx: dict[tuple[str, str], list[tuple[datetime, str]]] = defaultdict(list)
    for e in events:
        if e.action == "auth_success" and e.src_ip and e.user:
            idx[(e.host, e.user)].append((e.ts, e.src_ip))
    return idx


def _attribute(alert: Alert, sessions, suspicious: set[str]) -> tuple[str, str]:
    if ips := alert.src_ips:
        return sorted(ips)[0], ""
    for e in alert.events:
        # who did it: the sudo user, the Windows actor, or the account itself
        for user in filter(None, (e.get("actor"), e.user)):
            logins = sessions.get((e.host, user), [])
            i = bisect.bisect_right(logins, (e.ts, "￿")) - 1
            if i >= 0 and e.ts - logins[i][0] <= SESSION_WINDOW and logins[i][1] in suspicious:
                ts, ip = logins[i]
                return ip, f"linked via {user}@{e.host} login from {ip} at {ts:%H:%M}"
    host = sorted(alert.hosts)[0] if alert.hosts else "unknown"
    return f"host:{host}", ""


def correlate(alerts: list[Alert], events: list[Event]) -> list[Incident]:
    sessions = _session_index(events)
    suspicious = {ip for a in alerts for ip in a.src_ips}
    by_entity: dict[str, list[tuple[Alert, str]]] = defaultdict(list)
    for a in alerts:
        entity, how = _attribute(a, sessions, suspicious)
        by_entity[entity].append((a, how))

    # A host-only group (e.g. useradd with no login record) joins an IP incident on the same host if close in time.
    incidents: list[Incident] = []
    for entity, items in by_entity.items():
        items.sort(key=lambda x: x[0].first)
        current: Incident | None = None
        for a, how in items:
            if current is None or a.first - current.last > MERGE_GAP:
                current = Incident(0, entity)
                incidents.append(current)
            current.alerts.append(a)
            if how:
                current.attributed[id(a)] = how

    ip_incidents = [i for i in incidents if not i.entity.startswith("host:")]
    for inc in [i for i in incidents if i.entity.startswith("host:")]:
        host = inc.entity[5:]
        target = next((i for i in ip_incidents
                       if host in {h for a in i.alerts for h in a.hosts}
                       and inc.first - i.last <= MERGE_GAP and i.first - inc.last <= MERGE_GAP), None)
        if target:
            for a in inc.alerts:
                target.alerts.append(a)
                target.attributed[id(a)] = f"same host {host} within {int(MERGE_GAP.total_seconds() // 3600)} h"
            incidents.remove(inc)

    incidents.sort(key=lambda i: (-i.score, i.first))
    for n, inc in enumerate(incidents, 1):
        inc.id = n
    return incidents
