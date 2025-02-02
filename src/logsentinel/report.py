"""Output formats: Markdown triage report and JSON export."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from .correlate import Incident
from .detect import Alert
from .events import Event


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def markdown_report(events: list[Event], alerts: list[Alert], incidents: list[Incident], stats: dict) -> str:
    sev_counts = Counter(i.severity for i in incidents)
    lines = [
        "# LogSentinel Triage Report",
        "",
        f"Generated {_ts(datetime.now(timezone.utc))} UTC",
        "",
        "## Summary",
        "",
        f"- Log files: {len(stats)}",
        f"- Events parsed: {len(events)}" + (f" ({_ts(events[0].ts)} to {_ts(events[-1].ts)} UTC)" if events else ""),
        f"- Alerts raised: {len(alerts)}",
        f"- Incidents: {len(incidents)} (critical {sev_counts['critical']}, high {sev_counts['high']}, "
        f"medium {sev_counts['medium']}, low {sev_counts['low']})",
        "",
        "| File | Type | Events | Lines ignored |",
        "|---|---|---|---|",
    ]
    for f, s in stats.items():
        lines.append(f"| `{f.split('/')[-1]}` | {s['type']} | {s['events']} | {s['unparsed']} |")

    lines += ["", "## Incident queue", "", "| # | Severity | Score | Entity | First seen | Last seen | Alerts | Tactics |", "|---|---|---|---|---|---|---|---|"]
    for inc in incidents:
        lines.append(
            f"| {inc.id} | {inc.severity.upper()} | {inc.score} | {inc.entity} | {_ts(inc.first)} | "
            f"{_ts(inc.last)} | {len(inc.alerts)} | {', '.join(inc.tactics)} |"
        )

    for inc in incidents:
        lines += [
            "",
            f"## Incident {inc.id}: {inc.severity.upper()} | {inc.entity}",
            "",
            f"**Summary:** {inc.summary()}",
            "",
            f"**MITRE ATT&CK:** {'; '.join(inc.techniques) or 'n/a'}",
            "",
            "### Timeline",
            "",
            "| Time (UTC) | Rule | Alert | Severity | Events | Link |",
            "|---|---|---|---|---|---|",
        ]
        for a in sorted(inc.alerts, key=lambda a: a.first):
            span = _ts(a.first) if a.first == a.last else f"{_ts(a.first)} to {a.last:%H:%M:%S}"
            lines.append(f"| {span} | {a.rule.id} | {a.title} | {a.severity} | {a.count} | {inc.attributed.get(id(a), 'direct')} |")

        iocs = inc.iocs()
        if iocs:
            lines += ["", "### Indicators", ""]
            for k, vals in iocs.items():
                shown = ", ".join(f"`{v}`" for v in vals[:10])
                more = f" (+{len(vals) - 10} more)" if len(vals) > 10 else ""
                lines.append(f"- **{k}:** {shown}{more}")

        lines += ["", "### Evidence (sample log lines)", "", "```"]
        for a in sorted(inc.alerts, key=lambda a: a.first):
            for e in a.events[:3]:
                lines.append(e.raw[:240])
        lines += ["```", "", "### Recommended response", ""]
        seen = set()
        for a in sorted(inc.alerts, key=lambda a: -SEV.get(a.severity, 0)):
            if a.rule.response and a.rule.id not in seen:
                seen.add(a.rule.id)
                lines.append(f"- **{a.rule.id}:** {a.rule.response}")
        lines += ["", "### Analyst decision", "", "- [ ] True positive, escalated to L2", "- [ ] True positive, contained at L1",
                  "- [ ] False positive (reason: )", "- Notes:"]
    return "\n".join(lines) + "\n"


SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def json_report(alerts: list[Alert], incidents: list[Incident]) -> str:
    def alert_dict(a: Alert) -> dict:
        return {
            "rule_id": a.rule.id, "title": a.title, "severity": a.severity, "key": a.key,
            "first": a.first.isoformat(), "last": a.last.isoformat(), "count": a.count,
            "attack": a.rule.attack, "src_ips": sorted(a.src_ips), "users": sorted(a.users), "hosts": sorted(a.hosts),
        }
    return json.dumps({
        "incidents": [{
            "id": i.id, "entity": i.entity, "severity": i.severity, "score": i.score,
            "first": i.first.isoformat(), "last": i.last.isoformat(), "tactics": i.tactics,
            "techniques": i.techniques, "summary": i.summary(), "iocs": i.iocs(),
            "alerts": [alert_dict(a) for a in sorted(i.alerts, key=lambda a: a.first)],
        } for i in incidents],
        "alert_count": len(alerts),
    }, indent=2)
