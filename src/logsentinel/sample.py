"""Generate a realistic one day sample dataset with hidden attack scenarios.

All IPs used for attackers are from documentation ranges (RFC 5737) or
well known scanner test hosts, so the data is safe to publish.

Scenarios hidden in the noise (answer key in SCENARIOS):
  A  203.0.113.45   SSH brute force against root, never succeeds
  B  198.51.100.23  web attacks (SQLi, traversal), then SSH brute force, success as
                    'deploy', sudo useradd backdoor, add backdoor to sudo group
  C  192.0.2.77     password spraying across many usernames
  D  45.33.32.156   Nikto scan + 404 flood, Suricata scan alerts
  E  WS-07          encoded PowerShell, then Security log cleared (Windows)
  F  10.0.0.66      RDP brute force against Administrator (Windows 4625)
  G  bob            sudo denied (insider curiosity, low)
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

DAY = datetime(2026, 12, 1, tzinfo=timezone.utc)
STAFF = ["alice", "bob", "carol", "deploy", "dave"]
OFFICE_IPS = [f"10.0.0.{i}" for i in (11, 12, 13, 14, 21, 22)]
VISITOR_IPS = [f"172.16.{a}.{b}" for a in range(1, 4) for b in (5, 17, 33, 48, 90)]
PAGES = ["/", "/index.html", "/about", "/products", "/products?id=3", "/contact", "/login", "/static/app.css",
         "/static/app.js", "/images/logo.png", "/blog", "/blog/post-1", "/api/health"]
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

SCENARIOS = {
    "A": "203.0.113.45 SSH brute force on root (no success)",
    "B": "198.51.100.23 web attacks then SSH brute force, login as deploy, backdoor user with sudo",
    "C": "192.0.2.77 password spraying",
    "D": "45.33.32.156 Nikto scan, 404 flood, Suricata alerts",
    "E": "WS-07 encoded PowerShell then Security log cleared",
    "F": "10.0.0.66 RDP brute force on Administrator",
    "G": "bob sudo denied",
}


class _Writer:
    def __init__(self):
        self.auth: list[tuple[datetime, str]] = []
        self.web: list[tuple[datetime, str]] = []
        self.win: list[tuple[datetime, dict]] = []
        self.eve: list[tuple[datetime, dict]] = []
        self.pid = 2000

    def _pid(self) -> int:
        self.pid += random.randint(1, 40)
        return self.pid

    def sshd(self, ts, msg, host="web01"):
        self.auth.append((ts, f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} sshd[{self._pid()}]: {msg}"))

    def prog(self, ts, prog, msg, host="web01"):
        self.auth.append((ts, f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} {prog}: {msg}"))

    def http(self, ts, ip, path, status, size=None, ua=BROWSER_UA, method="GET"):
        size = size if size is not None else random.randint(300, 9000)
        self.web.append((ts, f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'))

    def winevt(self, ts, **rec):
        rec = {"TimeCreated": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), **rec}
        self.win.append((ts, rec))

    def suricata(self, ts, src, dst, port, sig, sid, cat, sev):
        self.eve.append((ts, {"timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000000+0000"), "event_type": "alert",
                              "src_ip": src, "src_port": random.randint(30000, 65000), "dest_ip": dst,
                              "dest_port": port, "proto": "TCP", "host": "sensor01",
                              "alert": {"signature": sig, "signature_id": sid, "category": cat, "severity": sev}}))


def _background(w: _Writer) -> None:
    for _ in range(140):  # normal SSH logins during office hours, a few typos
        ts = DAY + timedelta(hours=random.uniform(8, 18.5))
        user, ip = random.choice(STAFF), random.choice(OFFICE_IPS)
        if random.random() < 0.1:
            w.sshd(ts, f"Failed password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")
            ts += timedelta(seconds=random.randint(4, 20))
        w.sshd(ts, f"Accepted publickey for {user} from {ip} port {random.randint(40000, 60000)} ssh2: ED25519 SHA256:x")
        w.sshd(ts, f"pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)")
        if random.random() < 0.3:
            t2 = ts + timedelta(minutes=random.randint(1, 30))
            cmd = random.choice(["/usr/bin/systemctl restart nginx", "/usr/bin/apt update", "/usr/bin/journalctl -u nginx"])
            w.prog(t2, "sudo", f"   {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}")
    for _ in range(2500):  # normal web traffic
        ts = DAY + timedelta(seconds=random.uniform(0, 86399))
        status = 404 if random.random() < 0.02 else 200
        w.http(ts, random.choice(VISITOR_IPS + OFFICE_IPS), random.choice(PAGES), status)
    for _ in range(120):  # normal Windows logons
        ts = DAY + timedelta(hours=random.uniform(7.5, 18))
        w.winevt(ts, EventID=4624, Computer=random.choice(["WS-03", "WS-07", "WS-11", "DC01"]),
                 TargetUserName=random.choice(["alice", "carol", "jdoe", "msmith"]), IpAddress=random.choice(OFFICE_IPS),
                 LogonType=random.choice([2, 3, 10]))
    for _ in range(40):
        ts = DAY + timedelta(hours=random.uniform(8, 18))
        w.winevt(ts, EventID=4688, Computer=random.choice(["WS-03", "WS-07", "WS-11"]), SubjectUserName="jdoe",
                 NewProcessName="C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
                 CommandLine='"EXCEL.EXE" /dde')


def _scenarios(w: _Writer) -> None:
    # A: brute force on root, 02:00, 60 attempts, no success
    t = DAY + timedelta(hours=2, minutes=3)
    for _ in range(60):
        t += timedelta(seconds=random.uniform(1.5, 4))
        w.sshd(t, f"Failed password for root from 203.0.113.45 port {random.randint(30000, 60000)} ssh2")

    # B: web recon and attacks at 01:20, then SSH brute force, then success and persistence
    ip = "198.51.100.23"
    t = DAY + timedelta(hours=1, minutes=20)
    for path, status in [("/products?id=3%27", 500), ("/products?id=3%20OR%201=1", 200),
                         ("/products?id=3%20UNION%20SELECT%20username,password%20FROM%20users--", 200),
                         ("/products?id=3;%20DROP%20TABLE%20users", 500),
                         ("/download?file=../../../../etc/passwd", 200), ("/.env", 404), ("/.git/config", 403)]:
        t += timedelta(seconds=random.randint(5, 40))
        w.http(t, ip, path, status, ua="Mozilla/5.0 (X11; Linux x86_64)")
    t = DAY + timedelta(hours=1, minutes=48)
    for user in ["admin"] * 6 + ["deploy"] * 16:
        t += timedelta(seconds=random.uniform(2, 6))
        w.sshd(t, f"Failed password for {user} from {ip} port {random.randint(30000, 60000)} ssh2")
    t += timedelta(seconds=7)
    w.sshd(t, f"Accepted password for deploy from {ip} port 51544 ssh2")
    t += timedelta(minutes=3)
    w.prog(t, "sudo", "   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/useradd -m -s /bin/bash backdoor")
    w.prog(t + timedelta(seconds=1), f"useradd[{w._pid()}]", "new user: name=backdoor, UID=1007, GID=1007, home=/home/backdoor, shell=/bin/bash, from=/dev/pts/1")
    t += timedelta(minutes=1)
    w.prog(t, "sudo", "   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo backdoor")
    w.prog(t + timedelta(seconds=1), f"usermod[{w._pid()}]", "add 'backdoor' to group 'sudo'")
    w.prog(t + timedelta(seconds=1), f"usermod[{w._pid()}]", "add 'backdoor' to shadow group 'sudo'")

    # C: password spraying at 04:10 from one IP across many usernames
    t = DAY + timedelta(hours=4, minutes=10)
    for user in ["admin", "test", "oracle", "postgres", "ubuntu", "git", "jenkins", "alice", "support", "guest"]:
        t += timedelta(seconds=random.uniform(20, 60))
        if user in STAFF:
            w.sshd(t, f"Failed password for {user} from 192.0.2.77 port {random.randint(30000, 60000)} ssh2")
        else:
            w.sshd(t, f"Invalid user {user} from 192.0.2.77 port {random.randint(30000, 60000)}")
            w.sshd(t, f"Failed password for invalid user {user} from 192.0.2.77 port {random.randint(30000, 60000)} ssh2")

    # D: Nikto scan at 11:30
    t = DAY + timedelta(hours=11, minutes=30)
    w.suricata(t - timedelta(seconds=40), "45.33.32.156", "10.0.0.5", 80, "ET SCAN Possible Nmap User-Agent Observed", 2024364, "Web Application Attack", 2)
    for i in range(80):
        t += timedelta(seconds=random.uniform(0.5, 2))
        w.http(t, "45.33.32.156", random.choice(["/admin/", "/phpmyadmin/", "/wp-login.php", "/backup.zip", "/cgi-bin/test.cgi",
                                                 f"/old/{i}.php", "/config.php.bak", "/server-status"]), 404,
               size=196, ua="Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000%03d)" % i)
    w.suricata(t, "45.33.32.156", "10.0.0.5", 80, "ET SCAN Nikto Web App Scan in Progress", 2002677, "Web Application Attack", 1)

    # E: encoded PowerShell on WS-07 at 14:05, log cleared 14:20
    t = DAY + timedelta(hours=14, minutes=5)
    w.winevt(t, EventID=4688, Computer="WS-07", SubjectUserName="jdoe", ParentImage="C:\\Windows\\System32\\cmd.exe",
             NewProcessName="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
             CommandLine="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA")
    w.winevt(t + timedelta(minutes=15), EventID=1102, Computer="WS-07", SubjectUserName="jdoe",
             Message="The audit log was cleared.")

    # F: RDP brute force from internal host 10.0.0.66 at 22:40
    t = DAY + timedelta(hours=22, minutes=40)
    for _ in range(25):
        t += timedelta(seconds=random.uniform(1, 3))
        w.winevt(t, EventID=4625, Computer="DC01", TargetUserName="Administrator", IpAddress="10.0.0.66", LogonType=10)

    # G: bob tries sudo on a file he should not touch
    t = DAY + timedelta(hours=15, minutes=12)
    w.prog(t, "sudo", "   bob : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/cat /etc/shadow")


def generate(out_dir: str | Path, seed: int = 7) -> dict[str, int]:
    random.seed(seed)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    w = _Writer()
    _background(w)
    _scenarios(w)
    counts = {}
    for name, rows, fmt in [("auth.log", w.auth, str), ("web01_access.log", w.web, str),
                            ("windows_security.jsonl", w.win, json.dumps), ("eve.json", w.eve, json.dumps)]:
        rows.sort(key=lambda r: r[0])
        (out / name).write_text("\n".join(fmt(r) for _, r in rows) + "\n")
        counts[name] = len(rows)
    (out / "ANSWER_KEY.md").write_text("# Hidden scenarios\n\n" + "\n".join(f"- **{k}** {v}" for k, v in SCENARIOS.items()) + "\n")
    return counts
