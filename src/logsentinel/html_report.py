"""Self contained HTML triage report (no external assets, works offline)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from html import escape

from .correlate import Incident
from .detect import Alert
from .events import Event
from .rules import Rule

TACTICS = ["Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
           "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Exfiltration"]
SOURCE_COLORS = {"auth": "var(--c-auth)", "web": "var(--c-web)", "windows": "var(--c-win)", "suricata": "var(--c-ids)"}
SEV_ORDER = ["critical", "high", "medium", "low"]


def _e(x) -> str:
    return escape(str(x))


def _hm(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%H:%M:%S")


# --------------------------------------------------------------------------- chart

def _activity_svg(events: list[Event], alerts: list[Alert]) -> str:
    start = events[0].ts.replace(minute=0, second=0, microsecond=0)
    end = events[-1].ts.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    hours = max(1, int((end - start).total_seconds() // 3600))
    buckets = [Counter() for _ in range(hours)]
    for e in events:
        buckets[min(hours - 1, int((e.ts - start).total_seconds() // 3600))][e.source] += 1
    peak = max(sum(b.values()) for b in buckets) or 1

    W, H, top, bottom, left = 1000, 270, 92, 26, 40
    ch = H - top - bottom
    bw = (W - left) / hours
    out = [f'<svg viewBox="0 0 {W} {H}" class="activity" role="img" aria-label="Events per hour with alert markers">']
    out.append(f'<line x1="{left}" x2="{W}" y1="{top - 14}" y2="{top - 14}" class="sep"/>')
    for frac in (0.25, 0.5, 0.75, 1.0):  # grid
        y = top + ch - ch * frac
        out.append(f'<line x1="{left}" x2="{W}" y1="{y:.1f}" y2="{y:.1f}" class="grid"/>'
                   f'<text x="{left - 6}" y="{y + 3:.1f}" class="axis" text-anchor="end">{round(peak * frac)}</text>')
    for i, b in enumerate(buckets):
        x = left + i * bw + 1.5
        y = top + ch
        for src in ("auth", "web", "windows", "suricata"):
            n = b.get(src, 0)
            if not n:
                continue
            h = ch * n / peak
            y -= h
            out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw - 3:.1f}" height="{h:.1f}" rx="1.5" fill="{SOURCE_COLORS[src]}">'
                       f'<title>{(start + timedelta(hours=i)):%H:00} {src}: {n} events</title></rect>')
        if i % max(1, hours // 12) == 0:
            out.append(f'<text x="{x + (bw - 3) / 2:.1f}" y="{H - 8}" class="axis" text-anchor="middle">{(start + timedelta(hours=i)):%H:00}</text>')
    # alert lanes
    lane_y = {"critical": 14, "high": 28, "medium": 42, "low": 56}
    for sev, y in lane_y.items():
        out.append(f'<text x="{left - 6}" y="{y + 3}" class="axis lane" text-anchor="end">{ {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW"}[sev] }</text>'
                   f'<line x1="{left}" x2="{W}" y1="{y}" y2="{y}" class="lane-line"/>')
    span = (end - start).total_seconds()
    for a in alerts:
        x = left + (W - left) * (a.first - start).total_seconds() / span
        out.append(f'<circle cx="{x:.1f}" cy="{lane_y[a.severity]}" r="5" class="dot {a.severity}">'
                   f'<title>{_hm(a.first)} {_e(a.title)} ({a.count} events)</title></circle>')
    out.append("</svg>")
    return "".join(out)


# --------------------------------------------------------------------------- sections

def _attack_matrix(rules: list[Rule], alerts: list[Alert]) -> str:
    hits = Counter(a.rule.id for a in alerts)
    cols = []
    for tactic in TACTICS:
        techs: dict[str, dict] = {}
        for r in rules:
            if r.attack and r.attack.get("tactic") == tactic:
                t = techs.setdefault(r.attack["id"], {"name": r.attack["name"], "hits": 0, "rules": []})
                t["hits"] += hits.get(r.id, 0)
                t["rules"].append(r.id)
        cells = "".join(
            f'<div class="tech {"hit" if t["hits"] else ""}" title="{_e(", ".join(t["rules"]))}">'
            f'<span class="tid">{_e(tid)}</span><span class="tname">{_e(t["name"].split(": ")[-1])}</span>'
            f'{f"<span class=tcount>{t["hits"]}</span>" if t["hits"] else ""}</div>'
            for tid, t in techs.items()
        ) or '<div class="tech empty">not covered</div>'
        cols.append(f'<div class="tactic"><div class="tactic-name">{_e(tactic)}</div>{cells}</div>')
    return f'<div class="matrix">{"".join(cols)}</div>'


def _incident_card(inc: Incident, open_: bool) -> str:
    chain = '<span class="arrow">→</span>'.join(f'<span class="chip tactic-chip">{_e(t)}</span>' for t in inc.tactics)
    timeline = []
    for a in sorted(inc.alerts, key=lambda a: a.first):
        link = inc.attributed.get(id(a))
        att = f'<span class="mono dim">{_e(a.rule.attack["id"])}</span>' if a.rule.attack else ""
        timeline.append(
            f'<li class="{a.severity}"><span class="t mono">{_hm(a.first)}</span>'
            f'<div><div class="tl-title">{_e(a.title)} <span class="badge {a.severity}">{a.severity}</span></div>'
            f'<div class="dim small"><span class="mono">{_e(a.rule.id)}</span> · {a.count} event{"s" if a.count != 1 else ""} {att}'
            f'{f" · <em>{_e(link)}</em>" if link else ""}</div></div></li>'
        )
    iocs = "".join(
        f'<div class="ioc-row"><span class="ioc-k">{_e(k)}</span><div>'
        + "".join(f'<code class="ioc">{_e(v[:90])}</code>' for v in vals[:8])
        + (f'<span class="dim small"> +{len(vals) - 8} more</span>' if len(vals) > 8 else "")
        + "</div></div>"
        for k, vals in inc.iocs().items()
    )
    evidence = "\n".join(_e(e.raw[:200]) for a in sorted(inc.alerts, key=lambda a: a.first) for e in a.events[:2])
    seen, resp = set(), []
    for a in sorted(inc.alerts, key=lambda a: SEV_ORDER.index(a.severity)):
        if a.rule.response and a.rule.id not in seen:
            seen.add(a.rule.id)
            resp.append(f'<li><span class="mono dim">{_e(a.rule.id)}</span> {_e(a.rule.response)}</li>')
    pct = min(100, inc.score * 100 // 40)
    return f"""
<details class="incident {inc.severity}" data-sev="{inc.severity}" {"open" if open_ else ""}>
  <summary>
    <div class="score" style="--p:{pct}"><span>{inc.score}</span></div>
    <div class="inc-head">
      <div class="inc-title"><span class="mono dim">INC-{inc.id:03d}</span> <span class="entity mono">{_e(inc.entity)}</span>
        <span class="badge {inc.severity}">{inc.severity}</span></div>
      <div class="chain">{chain}</div>
    </div>
    <div class="inc-meta mono dim">{inc.first:%H:%M} → {inc.last:%H:%M}<br>{len(inc.alerts)} alert{"s" if len(inc.alerts) != 1 else ""}</div>
  </summary>
  <div class="inc-body">
    <div>
      <h4>Attack timeline</h4>
      <ol class="timeline">{"".join(timeline)}</ol>
      <h4>Recommended response</h4>
      <ul class="resp">{"".join(resp)}</ul>
    </div>
    <div>
      <h4>Indicators of compromise</h4>
      <div class="iocs">{iocs}</div>
      <h4>Evidence</h4>
      <pre class="evidence">{evidence}</pre>
      <h4>MITRE ATT&amp;CK</h4>
      <div>{"".join(f'<span class="chip">{_e(t)}</span>' for t in inc.techniques) or '<span class="dim">n/a</span>'}</div>
    </div>
  </div>
</details>"""


def html_report(events: list[Event], alerts: list[Alert], incidents: list[Incident], stats: dict, rules: list[Rule]) -> str:
    sev = Counter(i.severity for i in incidents)
    sources = Counter(e.source for e in events)
    attackers = {i.entity for i in incidents if not i.entity.startswith("host:")}
    span = f"{events[0].ts:%Y-%m-%d %H:%M} → {events[-1].ts:%Y-%m-%d %H:%M} UTC"
    kpis = [
        ("Events parsed", f"{len(events):,}", f"{len(stats)} log files"),
        ("Alerts", str(len(alerts)), f"{len(rules)} rules active"),
        ("Incidents", str(len(incidents)), f"{sev['critical']} critical · {sev['high']} high"),
        ("Suspicious entities", str(len(attackers)), "IPs with alerts"),
        ("Noise reduction", f"{100 - 100 * len(incidents) / max(1, len(events)):.2f}%", f"{len(events):,} events → {len(incidents)} incidents"),
    ]
    kpi_html = "".join(f'<div class="kpi"><div class="kpi-label">{l}</div><div class="kpi-value mono">{v}</div><div class="kpi-sub dim">{s}</div></div>'
                       for l, v, s in kpis)
    legend = "".join(f'<span class="legend"><i style="background:{c}"></i>{s} <span class="mono dim">{sources.get(s, 0):,}</span></span>'
                     for s, c in SOURCE_COLORS.items())
    filters = '<button class="f active" data-f="all">All</button>' + "".join(
        f'<button class="f" data-f="{s}"><i class="sw {s}"></i>{s.title()} <span class="mono">{sev[s]}</span></button>' for s in SEV_ORDER)
    cards = "".join(_incident_card(i, n == 0) for n, i in enumerate(incidents))
    files = "".join(f'<tr><td class="mono">{_e(f.split("/")[-1])}</td><td>{_e(s["type"])}</td><td class="mono num">{s["events"]:,}</td><td class="mono num dim">{s["unparsed"]:,}</td></tr>'
                    for f, s in stats.items())
    return TEMPLATE.format(span=_e(span), generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                           kpis=kpi_html, chart=_activity_svg(events, alerts), legend=legend,
                           matrix=_attack_matrix(rules, alerts), filters=filters, cards=cards, files=files)


TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogSentinel Triage Report</title>
<style>
:root {{
  color-scheme: dark;
  --bg: #070b12; --bg2: #0c121c; --panel: #0f1723; --panel2: #131d2b; --border: #1f2a3a; --border2: #2a3850;
  --text: #dbe5f2; --dim: #7d8ba1; --accent: #22d3ee; --accent2: #818cf8;
  --crit: #ff4d6d; --high: #ff8a3d; --med: #facc15; --low: #38bdf8; --ok: #34d399;
  --c-auth: #818cf8; --c-web: #22d3ee; --c-win: #34d399; --c-ids: #f472b6;
  --mono: ui-monospace, "JetBrains Mono", "SF Mono", Menlo, Consolas, monospace;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: radial-gradient(1200px 600px at 10% -10%, #0e2233 0%, transparent 60%),
        radial-gradient(900px 500px at 100% 0%, #1a1640 0%, transparent 55%), var(--bg);
       color: var(--text); font: 14px/1.5 Inter, system-ui, -apple-system, "Segoe UI", sans-serif; min-height: 100vh; }}
body::before {{ content: ""; position: fixed; inset: 0; pointer-events: none;
  background-image: linear-gradient(rgba(255,255,255,.025) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,.025) 1px, transparent 1px);
  background-size: 32px 32px; mask-image: linear-gradient(to bottom, black, transparent 70%); }}
.wrap {{ max-width: 1240px; margin: 0 auto; padding: 28px 20px 60px; position: relative; }}
.mono {{ font-family: var(--mono); }} .dim {{ color: var(--dim); }} .small {{ font-size: 12px; }} .num {{ text-align: right; }}
header {{ display: flex; justify-content: space-between; align-items: flex-end; flex-wrap: wrap; gap: 16px; margin-bottom: 26px; }}
.brand {{ display: flex; align-items: center; gap: 14px; }}
.logo {{ width: 44px; height: 44px; border-radius: 12px; display: grid; place-items: center;
  background: linear-gradient(135deg, var(--accent), var(--accent2)); box-shadow: 0 0 24px rgba(34,211,238,.35); }}
.logo svg {{ width: 26px; height: 26px; }}
h1 {{ margin: 0; font-size: 22px; font-weight: 600; letter-spacing: -.01em; }}
h1 span {{ color: var(--accent); font-family: var(--mono); font-weight: 500; font-size: 15px; margin-left: 6px; }}
h2 {{ font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: .12em; color: var(--dim); margin: 34px 0 12px;
  display: flex; align-items: center; gap: 10px; }}
h2::after {{ content: ""; flex: 1; height: 1px; background: linear-gradient(90deg, var(--border2), transparent); }}
h4 {{ margin: 18px 0 8px; font-size: 11px; text-transform: uppercase; letter-spacing: .12em; color: var(--dim); font-weight: 600; }}
.meta {{ text-align: right; font-family: var(--mono); font-size: 12px; color: var(--dim); }}
.status {{ display: inline-flex; align-items: center; gap: 6px; color: var(--ok); }}
.status i {{ width: 7px; height: 7px; border-radius: 50%; background: var(--ok); box-shadow: 0 0 8px var(--ok); }}
.card {{ background: linear-gradient(180deg, var(--panel2), var(--panel)); border: 1px solid var(--border); border-radius: 14px; padding: 18px; }}
.kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }}
.kpi {{ background: linear-gradient(180deg, var(--panel2), var(--panel)); border: 1px solid var(--border); border-radius: 14px; padding: 16px 18px; position: relative; overflow: hidden; }}
.kpi::before {{ content: ""; position: absolute; left: 0; top: 0; height: 2px; width: 100%; background: linear-gradient(90deg, var(--accent), transparent); opacity: .7; }}
.kpi-label {{ font-size: 12px; color: var(--dim); }}
.kpi-value {{ font-size: 28px; font-weight: 600; margin: 4px 0 2px; letter-spacing: -.02em; }}
.kpi-sub {{ font-size: 12px; }}
.activity {{ width: 100%; height: auto; display: block; }}
.grid {{ stroke: var(--border); stroke-dasharray: 2 4; }} .sep {{ stroke: var(--border2); }} .lane-line {{ stroke: var(--border); }}
.axis {{ fill: var(--dim); font: 10px var(--mono); }} .lane {{ font-size: 9px; }}
.dot {{ stroke: var(--bg); stroke-width: 1.5; }}
.dot.critical {{ fill: var(--crit); filter: drop-shadow(0 0 4px var(--crit)); }} .dot.high {{ fill: var(--high); }} .dot.medium {{ fill: var(--med); }} .dot.low {{ fill: var(--low); }}
.legends {{ display: flex; gap: 18px; flex-wrap: wrap; margin-top: 10px; font-size: 12px; }}
.legend i {{ display: inline-block; width: 10px; height: 10px; border-radius: 3px; margin-right: 6px; vertical-align: -1px; }}
.matrix {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }}
.tactic-name {{ font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .08em; color: var(--dim); padding: 0 2px 8px; border-bottom: 1px solid var(--border); margin-bottom: 8px; }}
.tech {{ position: relative; border: 1px solid var(--border); background: var(--bg2); border-radius: 8px; padding: 7px 9px; margin-bottom: 6px; font-size: 12px; }}
.tech .tid {{ display: block; font: 10px var(--mono); color: var(--dim); }}
.tech.hit {{ border-color: rgba(255,77,109,.55); background: linear-gradient(135deg, rgba(255,77,109,.18), rgba(255,138,61,.08)); }}
.tech.hit .tid {{ color: #ffb3c0; }}
.tech.empty {{ color: var(--dim); font-style: italic; border-style: dashed; }}
.tcount {{ position: absolute; right: 7px; top: 6px; font: 600 11px var(--mono); background: var(--crit); color: #fff; border-radius: 999px; padding: 0 7px; }}
.filters {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }}
.f {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 999px; padding: 6px 14px; font: inherit; font-size: 13px; cursor: pointer; display: inline-flex; gap: 6px; align-items: center; }}
.f:hover {{ border-color: var(--border2); }} .f.active {{ border-color: var(--accent); box-shadow: 0 0 0 3px rgba(34,211,238,.12); }}
.sw {{ width: 8px; height: 8px; border-radius: 50%; display: inline-block; }}
.sw.critical {{ background: var(--crit); }} .sw.high {{ background: var(--high); }} .sw.medium {{ background: var(--med); }} .sw.low {{ background: var(--low); }}
.incident {{ background: linear-gradient(180deg, var(--panel2), var(--panel)); border: 1px solid var(--border); border-radius: 14px; margin-bottom: 10px; overflow: hidden; border-left: 3px solid var(--dim); }}
.incident.critical {{ border-left-color: var(--crit); box-shadow: inset 4px 0 18px -10px var(--crit); }} .incident.high {{ border-left-color: var(--high); }}
.incident.medium {{ border-left-color: var(--med); }} .incident.low {{ border-left-color: var(--low); }}
summary {{ list-style: none; cursor: pointer; display: grid; grid-template-columns: 54px 1fr auto; gap: 16px; align-items: center; padding: 14px 18px; }}
summary::-webkit-details-marker {{ display: none; }}
summary:hover {{ background: rgba(255,255,255,.02); }}
.score {{ --c: var(--dim); width: 48px; height: 48px; border-radius: 50%; display: grid; place-items: center;
  background: conic-gradient(var(--c) calc(var(--p) * 1%), var(--border) 0); }}
.score span {{ width: 38px; height: 38px; border-radius: 50%; background: var(--panel); display: grid; place-items: center; font: 600 14px var(--mono); }}
.critical .score {{ --c: var(--crit); }} .high .score {{ --c: var(--high); }} .medium .score {{ --c: var(--med); }} .low .score {{ --c: var(--low); }}
.inc-title {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
.entity {{ font-size: 15px; font-weight: 600; }}
.inc-meta {{ text-align: right; font-size: 12px; }}
.chain {{ margin-top: 6px; display: flex; flex-wrap: wrap; align-items: center; gap: 4px; }}
.arrow {{ color: var(--dim); font-size: 12px; }}
.badge {{ font: 600 10px var(--mono); text-transform: uppercase; letter-spacing: .06em; padding: 2px 8px; border-radius: 999px; border: 1px solid; }}
.badge.critical {{ color: var(--crit); border-color: rgba(255,77,109,.5); background: rgba(255,77,109,.1); }}
.badge.high {{ color: var(--high); border-color: rgba(255,138,61,.5); background: rgba(255,138,61,.1); }}
.badge.medium {{ color: var(--med); border-color: rgba(250,204,21,.45); background: rgba(250,204,21,.08); }}
.badge.low {{ color: var(--low); border-color: rgba(56,189,248,.45); background: rgba(56,189,248,.08); }}
.chip {{ display: inline-block; font-size: 11px; padding: 2px 9px; border-radius: 6px; background: var(--bg2); border: 1px solid var(--border); margin: 0 4px 4px 0; }}
.tactic-chip {{ color: #c7d2fe; border-color: rgba(129,140,248,.35); background: rgba(129,140,248,.08); margin: 0; }}
.inc-body {{ display: grid; grid-template-columns: 1fr 1fr; gap: 28px; padding: 4px 18px 20px 88px; border-top: 1px solid var(--border); }}
.timeline {{ list-style: none; margin: 0; padding: 0; position: relative; }}
.timeline::before {{ content: ""; position: absolute; left: 66px; top: 6px; bottom: 6px; width: 1px; background: var(--border2); }}
.timeline li {{ display: grid; grid-template-columns: 58px 1fr; gap: 22px; padding: 6px 0; position: relative; }}
.timeline li::before {{ content: ""; position: absolute; left: 62px; top: 12px; width: 9px; height: 9px; border-radius: 50%; background: var(--dim); box-shadow: 0 0 0 3px var(--panel); }}
.timeline li.critical::before {{ background: var(--crit); box-shadow: 0 0 0 3px var(--panel), 0 0 10px var(--crit); }}
.timeline li.high::before {{ background: var(--high); }} .timeline li.medium::before {{ background: var(--med); }} .timeline li.low::before {{ background: var(--low); }}
.t {{ font-size: 12px; color: var(--dim); padding-top: 1px; }}
.tl-title {{ font-weight: 500; }}
.iocs {{ display: grid; gap: 6px; }}
.ioc-row {{ display: grid; grid-template-columns: 76px 1fr; gap: 8px; align-items: start; }}
.ioc-k {{ font: 600 10px var(--mono); text-transform: uppercase; color: var(--dim); padding-top: 4px; }}
code.ioc {{ display: inline-block; font: 12px var(--mono); background: rgba(34,211,238,.07); color: #a5f3fc; border: 1px solid rgba(34,211,238,.22); border-radius: 6px; padding: 1px 7px; margin: 0 4px 4px 0; word-break: break-all; }}
pre.evidence {{ margin: 0; background: #05080d; border: 1px solid var(--border); border-radius: 10px; padding: 12px; font: 11.5px/1.6 var(--mono); color: #9fb3c8; white-space: pre-wrap; word-break: break-all; max-height: 220px; overflow: auto; }}
.resp {{ margin: 0; padding-left: 18px; }} .resp li {{ margin-bottom: 6px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
th {{ color: var(--dim); font-weight: 500; font-size: 12px; }}
footer {{ margin-top: 40px; color: var(--dim); font-size: 12px; text-align: center; font-family: var(--mono); }}
@media (max-width: 820px) {{ .inc-body {{ grid-template-columns: 1fr; padding-left: 18px; }} summary {{ grid-template-columns: 48px 1fr; }} .inc-meta {{ display: none; }} .meta {{ text-align: left; }} }}
@media print {{ body {{ background: #070b12; }} details {{ break-inside: avoid; }} }}
</style></head>
<body><div class="wrap">
<header>
  <div class="brand">
    <div class="logo"><svg viewBox="0 0 24 24" fill="none" stroke="#04121a" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5l-8-3z"/><path d="M8 12h2l1.5-3 2 6 1.5-3h1"/></svg></div>
    <div><h1>LogSentinel <span>// triage report</span></h1><div class="dim small mono">{span}</div></div>
  </div>
  <div class="meta"><span class="status"><i></i>analysis complete</span><br>generated {generated}</div>
</header>

<section class="kpis">{kpis}</section>

<h2>Activity &amp; alerts</h2>
<div class="card">{chart}<div class="legends">{legend}<span class="legend dim">● dots are alerts by severity lane</span></div></div>

<h2>MITRE ATT&amp;CK coverage</h2>
<div class="card">{matrix}<div class="legends dim"><span>Bordered red = technique detected in this dataset · number = alerts</span></div></div>

<h2>Incident queue</h2>
<div class="filters">{filters}</div>
<div id="incidents">{cards}</div>

<h2>Data sources</h2>
<div class="card"><table><thead><tr><th>File</th><th>Parser</th><th class="num">Events</th><th class="num">Lines ignored</th></tr></thead><tbody>{files}</tbody></table></div>

<footer>LogSentinel · rule based detection · MITRE ATT&amp;CK mapped · all data processed locally</footer>
</div>
<script>
document.querySelectorAll('.f').forEach(b => b.addEventListener('click', () => {{
  document.querySelectorAll('.f').forEach(x => x.classList.remove('active'));
  b.classList.add('active');
  const f = b.dataset.f;
  document.querySelectorAll('.incident').forEach(c => c.style.display = (f === 'all' || c.dataset.sev === f) ? '' : 'none');
}}));
</script>
</body></html>
"""
