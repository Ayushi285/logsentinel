from datetime import datetime, timezone

import pytest

from logsentinel.correlate import correlate
from logsentinel.detect import run_rules
from logsentinel.html_report import html_report
from logsentinel.parsers import load_paths, parse_access_line, parse_auth_line, parse_windows_record
from logsentinel.rules import load_rules
from logsentinel.sample import generate


# ---------------------------------------------------------------- parsers

def test_auth_failed_and_accepted():
    e = parse_auth_line("Dec  1 02:03:05 web01 sshd[2211]: Failed password for root from 203.0.113.45 port 51000 ssh2", 2026)
    assert (e.action, e.user, e.src_ip, e.host) == ("auth_failure", "root", "203.0.113.45", "web01")
    assert e.ts == datetime(2026, 12, 1, 2, 3, 5, tzinfo=timezone.utc)
    e = parse_auth_line("Dec  1 02:10:00 web01 sshd[2]: Accepted publickey for alice from 10.0.0.11 port 5 ssh2: ED25519", 2026)
    assert (e.action, e.outcome) == ("auth_success", "success")


def test_auth_invalid_user_and_iso_timestamp():
    e = parse_auth_line("2026-12-01T04:10:00.123456+00:00 web01 sshd[9]: Failed password for invalid user oracle from 192.0.2.77 port 1 ssh2", 2026)
    assert (e.action, e.user) == ("invalid_user", "oracle")


def test_sudo_lines():
    ok = parse_auth_line("Dec  1 01:52:34 web01 sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/useradd -m backdoor", 2026)
    assert ok.action == "sudo_command" and ok.user == "deploy" and ok.fields["command"].startswith("/usr/sbin/useradd")
    denied = parse_auth_line("Dec  1 15:12:00 web01 sudo:   bob : user NOT in sudoers ; TTY=pts/2 ; COMMAND=/bin/cat /etc/shadow", 2026)
    assert denied.action == "sudo_denied" and denied.user == "bob"


def test_noise_lines_ignored():
    assert parse_auth_line("Dec  1 02:00:00 web01 CRON[1]: pam_unix(cron:session): session opened", 2026) is None


def test_access_log_decoding():
    e = parse_access_line('198.51.100.23 - - [01/Dec/2026:01:20:25 +0000] "GET /p?id=3%20OR%201=1 HTTP/1.1" 200 512 "-" "curl/8"', "web01")
    assert e.fields["status"] == 200 and e.fields["path_decoded"] == "/p?id=3 OR 1=1"


def test_windows_mapping():
    e = parse_windows_record({"TimeCreated": "2026-12-01T22:40:01Z", "EventID": 4625, "Computer": "DC01",
                              "TargetUserName": "Administrator", "IpAddress": "10.0.0.66"})
    assert (e.action, e.user, e.src_ip) == ("auth_failure", "Administrator", "10.0.0.66")


# ---------------------------------------------------------------- detection

@pytest.fixture(scope="module")
def analysed(tmp_path_factory):
    d = tmp_path_factory.mktemp("samples")
    generate(d)
    events, stats = load_paths([d], 2026)
    rules = load_rules()
    alerts = run_rules(rules, events)
    return events, stats, rules, alerts, correlate(alerts, events)


def test_every_hidden_scenario_is_found(analysed):
    *_, incidents = analysed
    by_entity = {i.entity: i for i in incidents}
    rules_for = lambda ent: {a.rule.id for a in by_entity[ent].alerts}
    assert {"LS-001", "LS-003", "LS-005", "LS-006", "LS-007", "LS-009"} <= rules_for("198.51.100.23")   # B
    assert by_entity["198.51.100.23"].severity == "critical"
    assert rules_for("203.0.113.45") == {"LS-001"}                                                      # A
    assert "LS-002" in rules_for("192.0.2.77")                                                          # C
    assert {"LS-010", "LS-011", "LS-015"} <= rules_for("45.33.32.156")                                  # D
    assert rules_for("host:WS-07") == {"LS-012", "LS-013"}                                              # E
    assert rules_for("10.0.0.66") == {"LS-001"}                                                         # F
    assert rules_for("host:web01") == {"LS-004"}                                                        # G
    assert len(incidents) == 7


def test_no_false_positive_on_normal_office_traffic(analysed):
    *_, incidents = analysed
    office = {f"10.0.0.{i}" for i in (11, 12, 13, 14, 21, 22)}
    assert not office & {i.entity for i in incidents}


def test_critical_incident_ranked_first(analysed):
    *_, incidents = analysed
    assert incidents[0].entity == "198.51.100.23" and incidents[0].id == 1


def test_html_report_renders(analysed):
    events, stats, rules, alerts, incidents = analysed
    html = html_report(events, alerts, incidents, stats, rules)
    assert html.startswith("<!doctype html>") and "INC-001" in html and "T1110.001" in html
    assert "<script>alert" not in html  # log content is escaped
