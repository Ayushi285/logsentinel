"""Command line: `logsentinel analyze | rules | sample`."""

from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .correlate import correlate
from .detect import run_rules
from .parsers import load_paths
from .html_report import html_report
from .report import json_report, markdown_report
from .rules import load_rules
from .sample import generate

SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan"}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="logsentinel", description="Log analysis and alert triage")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="parse logs, run detections, correlate incidents")
    a.add_argument("paths", nargs="+", type=Path, help="log files or folders")
    a.add_argument("--rules", help="custom rules YAML (default: built in)")
    a.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog lines without one")
    a.add_argument("--min-severity", choices=["low", "medium", "high", "critical"], default="low")
    a.add_argument("--md", type=Path, help="write Markdown triage report")
    a.add_argument("--json", type=Path, help="write JSON export")
    a.add_argument("--html", type=Path, help="write interactive HTML report")

    r = sub.add_parser("rules", help="list detection rules")
    r.add_argument("--rules")

    s = sub.add_parser("sample", help="generate sample logs with hidden attacks")
    s.add_argument("out", type=Path, nargs="?", default=Path("samples"))
    s.add_argument("--seed", type=int, default=7)

    args = p.parse_args(argv)
    con = Console()

    if args.cmd == "sample":
        counts = generate(args.out, args.seed)
        for name, n in counts.items():
            con.print(f"  {args.out / name}: {n} lines")
        con.print(f"Answer key: {args.out / 'ANSWER_KEY.md'} (try to find the attacks before reading it)")
        return 0

    rules = load_rules(args.rules)
    if args.cmd == "rules":
        t = Table(title=f"{len(rules)} detection rules")
        for col in ("ID", "Title", "Severity", "Type", "ATT&CK"):
            t.add_column(col)
        for rule in rules:
            att = f"{rule.attack['id']} ({rule.attack['tactic']})" if rule.attack else "per signature"
            t.add_row(rule.id, rule.title, f"[{SEV_STYLE[rule.severity]}]{rule.severity}[/]", rule.type, att)
        con.print(t)
        return 0

    events, stats = load_paths(args.paths, args.year)
    if not events:
        con.print("[red]No events parsed. Check the paths and log formats.[/]")
        return 1
    alerts = run_rules(rules, events)
    incidents = correlate(alerts, events)
    order = ["low", "medium", "high", "critical"]
    shown = [i for i in incidents if order.index(i.severity) >= order.index(args.min_severity)]

    con.print(f"Parsed [bold]{len(events)}[/] events from {len(stats)} files, "
              f"[bold]{len(alerts)}[/] alerts, [bold]{len(incidents)}[/] incidents")
    t = Table(show_lines=False)
    for col in ("#", "Severity", "Score", "Entity", "First seen (UTC)", "Alerts", "Summary"):
        t.add_column(col, overflow="fold")
    for inc in shown:
        t.add_row(str(inc.id), f"[{SEV_STYLE[inc.severity]}]{inc.severity.upper()}[/]", str(inc.score), inc.entity,
                  f"{inc.first:%m-%d %H:%M}", str(len(inc.alerts)), inc.summary())
    con.print(t)

    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(markdown_report(events, alerts, incidents, stats))
        con.print(f"Markdown report: {args.md}")
    if args.html:
        args.html.parent.mkdir(parents=True, exist_ok=True)
        args.html.write_text(html_report(events, alerts, incidents, stats, rules))
        con.print(f"HTML report: {args.html}")
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json_report(alerts, incidents))
        con.print(f"JSON export: {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
