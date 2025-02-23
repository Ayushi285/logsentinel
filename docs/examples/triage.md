# LogSentinel Triage Report

Generated 2026-12-02 14:28:28 UTC

## Summary

- Log files: 4
- Events parsed: 3090 (2026-12-01 00:02:10 to 2026-12-01 23:59:22 UTC)
- Alerts raised: 17
- Incidents: 7 (critical 1, high 2, medium 4, low 0)

| File | Type | Events | Lines ignored |
|---|---|---|---|
| `auth.log` | auth | 314 | 140 |
| `eve.json` | suricata | 2 | 0 |
| `web01_access.log` | web | 2587 | 0 |
| `windows_security.jsonl` | windows | 187 | 0 |

## Incident queue

| # | Severity | Score | Entity | First seen | Last seen | Alerts | Tactics |
|---|---|---|---|---|---|---|---|
| 1 | CRITICAL | 42 | 198.51.100.23 | 2026-12-01 01:20:25 | 2026-12-01 01:53:34 | 7 | Initial Access, Credential Access, Persistence |
| 2 | HIGH | 14 | host:WS-07 | 2026-12-01 14:05:00 | 2026-12-01 14:20:00 | 2 | Execution, Defense Evasion |
| 3 | HIGH | 12 | 192.0.2.77 | 2026-12-01 04:10:43 | 2026-12-01 04:17:31 | 2 | Credential Access |
| 4 | MEDIUM | 7 | 45.33.32.156 | 2026-12-01 11:29:20 | 2026-12-01 11:31:37 | 3 | Reconnaissance |
| 5 | MEDIUM | 6 | 203.0.113.45 | 2026-12-01 02:03:02 | 2026-12-01 02:05:46 | 1 | Credential Access |
| 6 | MEDIUM | 6 | 10.0.0.66 | 2026-12-01 22:40:02 | 2026-12-01 22:40:50 | 1 | Credential Access |
| 7 | MEDIUM | 3 | host:web01 | 2026-12-01 15:12:00 | 2026-12-01 15:12:00 | 1 | Privilege Escalation |

## Incident 1: CRITICAL | 198.51.100.23

**Summary:** 198.51.100.23: 01:20 sql injection attempt (3 events); then 01:20 path traversal / sensitive file access (3 events); then 01:48 ssh / rdp brute force (22 events); then 01:48 successful login after brute force (23 events); then 01:49 login outside business hours (1 event); then 01:52 local account created (1 event); then 01:53 account added to admin group (2 events).

**MITRE ATT&CK:** T1190 Exploit Public-Facing Application; T1110.001 Brute Force: Password Guessing; T1078 Valid Accounts; T1136.001 Create Account: Local Account; T1098 Account Manipulation

### Timeline

| Time (UTC) | Rule | Alert | Severity | Events | Link |
|---|---|---|---|---|---|
| 2026-12-01 01:20:25 to 01:20:48 | LS-007 | SQL injection attempt | high | 3 | direct |
| 2026-12-01 01:20:54 to 01:21:35 | LS-009 | Path traversal / sensitive file access | high | 3 | direct |
| 2026-12-01 01:48:02 to 01:49:26 | LS-001 | SSH / RDP brute force | high | 22 | direct |
| 2026-12-01 01:48:02 to 01:49:33 | LS-003 | Successful login after brute force | critical | 23 | direct |
| 2026-12-01 01:49:33 | LS-014 | Login outside business hours | low | 1 | direct |
| 2026-12-01 01:52:34 | LS-005 | Local account created | medium | 1 | same host web01 within 2 h |
| 2026-12-01 01:53:34 | LS-006 | Account added to admin group | high | 2 | same host web01 within 2 h |

### Indicators

- **ips:** `198.51.100.23`
- **users:** `admin`, `backdoor`, `deploy`
- **hosts:** `web01`
- **urls:** `/.env`, `/.git/config`, `/download?file=../../../../etc/passwd`, `/products?id=3%20OR%201=1`, `/products?id=3%20UNION%20SELECT%20username,password%20FROM%20users--`, `/products?id=3;%20DROP%20TABLE%20users`

### Evidence (sample log lines)

```
198.51.100.23 - - [01/Dec/2026:01:20:25 +0000] "GET /products?id=3%20OR%201=1 HTTP/1.1" 200 8903 "-" "Mozilla/5.0 (X11; Linux x86_64)"
198.51.100.23 - - [01/Dec/2026:01:20:34 +0000] "GET /products?id=3%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 2066 "-" "Mozilla/5.0 (X11; Linux x86_64)"
198.51.100.23 - - [01/Dec/2026:01:20:48 +0000] "GET /products?id=3;%20DROP%20TABLE%20users HTTP/1.1" 500 1260 "-" "Mozilla/5.0 (X11; Linux x86_64)"
198.51.100.23 - - [01/Dec/2026:01:20:54 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 200 630 "-" "Mozilla/5.0 (X11; Linux x86_64)"
198.51.100.23 - - [01/Dec/2026:01:20:59 +0000] "GET /.env HTTP/1.1" 404 512 "-" "Mozilla/5.0 (X11; Linux x86_64)"
198.51.100.23 - - [01/Dec/2026:01:21:35 +0000] "GET /.git/config HTTP/1.1" 403 2762 "-" "Mozilla/5.0 (X11; Linux x86_64)"
Dec  1 01:48:02 web01 sshd[8877]: Failed password for admin from 198.51.100.23 port 57087 ssh2
Dec  1 01:48:04 web01 sshd[8889]: Failed password for admin from 198.51.100.23 port 36293 ssh2
Dec  1 01:48:09 web01 sshd[8892]: Failed password for admin from 198.51.100.23 port 33425 ssh2
Dec  1 01:48:02 web01 sshd[8877]: Failed password for admin from 198.51.100.23 port 57087 ssh2
Dec  1 01:48:04 web01 sshd[8889]: Failed password for admin from 198.51.100.23 port 36293 ssh2
Dec  1 01:48:09 web01 sshd[8892]: Failed password for admin from 198.51.100.23 port 33425 ssh2
Dec  1 01:49:33 web01 sshd[9327]: Accepted password for deploy from 198.51.100.23 port 51544 ssh2
Dec  1 01:52:34 web01 useradd[9345]: new user: name=backdoor, UID=1007, GID=1007, home=/home/backdoor, shell=/bin/bash, from=/dev/pts/1
Dec  1 01:53:34 web01 usermod[9361]: add 'backdoor' to group 'sudo'
Dec  1 01:53:34 web01 usermod[9371]: add 'backdoor' to shadow group 'sudo'
```

### Recommended response

- **LS-003:** Treat the account as compromised. Disable it, kill active sessions, reset credentials, and review everything done after the login. Escalate to L2 immediately.
- **LS-007:** Block the source IP at the WAF, check responses with status 200 and large size for data leakage, review the application for parameterised queries.
- **LS-009:** Check whether any matching request returned 200. If so, assume the file was read and rotate any secrets it contained.
- **LS-001:** Block the source IP at the firewall, check whether any login from it succeeded, confirm the targeted account is not compromised.
- **LS-006:** Verify the change was approved. Remove unapproved admin membership and review the actor's recent activity.
- **LS-005:** Verify the account against a change ticket. Unknown accounts should be disabled and investigated.
- **LS-014:** Confirm with the user. Combine with other alerts for the same account before escalating.

### Analyst decision

- [ ] True positive, escalated to L2
- [ ] True positive, contained at L1
- [ ] False positive (reason: )
- Notes:

## Incident 2: HIGH | host:WS-07

**Summary:** host:WS-07: 14:05 encoded or suspicious powershell (1 event); then 14:20 security log cleared (1 event).

**MITRE ATT&CK:** T1059.001 Command and Scripting Interpreter: PowerShell; T1070.001 Indicator Removal: Clear Windows Event Logs

### Timeline

| Time (UTC) | Rule | Alert | Severity | Events | Link |
|---|---|---|---|---|---|
| 2026-12-01 14:05:00 | LS-012 | Encoded or suspicious PowerShell | high | 1 | direct |
| 2026-12-01 14:20:00 | LS-013 | Security log cleared | high | 1 | direct |

### Indicators

- **users:** `jdoe`
- **hosts:** `WS-07`
- **commands:** `powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA`

### Evidence (sample log lines)

```
{"TimeCreated": "2026-12-01T14:05:00Z", "EventID": 4688, "Computer": "WS-07", "SubjectUserName": "jdoe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "C
{"TimeCreated": "2026-12-01T14:20:00Z", "EventID": 1102, "Computer": "WS-07", "SubjectUserName": "jdoe", "Message": "The audit log was cleared."}
```

### Recommended response

- **LS-012:** Isolate the host, decode the command, collect the process tree and check for network connections it made.
- **LS-013:** Treat as likely compromise. Isolate the host and pull logs from the SIEM copy, since local logs are gone.

### Analyst decision

- [ ] True positive, escalated to L2
- [ ] True positive, contained at L1
- [ ] False positive (reason: )
- Notes:

## Incident 3: HIGH | 192.0.2.77

**Summary:** 192.0.2.77: 04:10 ssh / rdp brute force (19 events); then 04:10 password spraying (19 events).

**MITRE ATT&CK:** T1110.001 Brute Force: Password Guessing; T1110.003 Brute Force: Password Spraying

### Timeline

| Time (UTC) | Rule | Alert | Severity | Events | Link |
|---|---|---|---|---|---|
| 2026-12-01 04:10:43 to 04:17:31 | LS-001 | SSH / RDP brute force | high | 19 | direct |
| 2026-12-01 04:10:43 to 04:17:31 | LS-002 | Password spraying | high | 19 | direct |

### Indicators

- **ips:** `192.0.2.77`
- **users:** `admin`, `alice`, `git`, `guest`, `jenkins`, `oracle`, `postgres`, `support`, `test`, `ubuntu`
- **hosts:** `web01`

### Evidence (sample log lines)

```
Dec  1 04:10:43 web01 sshd[9372]: Invalid user admin from 192.0.2.77 port 43947
Dec  1 04:10:43 web01 sshd[9409]: Failed password for invalid user admin from 192.0.2.77 port 33405 ssh2
Dec  1 04:11:19 web01 sshd[9439]: Invalid user test from 192.0.2.77 port 57292
Dec  1 04:10:43 web01 sshd[9372]: Invalid user admin from 192.0.2.77 port 43947
Dec  1 04:10:43 web01 sshd[9409]: Failed password for invalid user admin from 192.0.2.77 port 33405 ssh2
Dec  1 04:11:19 web01 sshd[9439]: Invalid user test from 192.0.2.77 port 57292
```

### Recommended response

- **LS-001:** Block the source IP at the firewall, check whether any login from it succeeded, confirm the targeted account is not compromised.
- **LS-002:** Block the source IP, review every targeted account for successful logins, enforce MFA and lockout policy.

### Analyst decision

- [ ] True positive, escalated to L2
- [ ] True positive, contained at L1
- [ ] False positive (reason: )
- Notes:

## Incident 4: MEDIUM | 45.33.32.156

**Summary:** 45.33.32.156: 11:29 ids: et scan possible nmap user-agent observed (2 events); then 11:30 web vulnerability scanner (80 events); then 11:30 excessive 404 responses (content discovery) (80 events).

**MITRE ATT&CK:** T1595.002 Active Scanning: Vulnerability Scanning; T1595.003 Active Scanning: Wordlist Scanning

### Timeline

| Time (UTC) | Rule | Alert | Severity | Events | Link |
|---|---|---|---|---|---|
| 2026-12-01 11:29:20 to 11:31:37 | LS-015 | IDS: ET SCAN Possible Nmap User-Agent Observed | medium | 2 | direct |
| 2026-12-01 11:30:01 to 11:31:37 | LS-010 | Web vulnerability scanner | medium | 80 | direct |
| 2026-12-01 11:30:01 to 11:31:37 | LS-011 | Excessive 404 responses (content discovery) | low | 80 | direct |

### Indicators

- **ips:** `45.33.32.156`
- **hosts:** `sensor01`, `web01`

### Evidence (sample log lines)

```
{"timestamp": "2026-12-01T11:29:20.000000+0000", "event_type": "alert", "src_ip": "45.33.32.156", "src_port": 44699, "dest_ip": "10.0.0.5", "dest_port": 80, "proto": "TCP", "host": "sensor01", "alert": {"signature": "ET SCAN Possible Nmap U
{"timestamp": "2026-12-01T11:31:37.000000+0000", "event_type": "alert", "src_ip": "45.33.32.156", "src_port": 30527, "dest_ip": "10.0.0.5", "dest_port": 80, "proto": "TCP", "host": "sensor01", "alert": {"signature": "ET SCAN Nikto Web App S
45.33.32.156 - - [01/Dec/2026:11:30:01 +0000] "GET /admin/ HTTP/1.1" 404 196 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000000)"
45.33.32.156 - - [01/Dec/2026:11:30:02 +0000] "GET /backup.zip HTTP/1.1" 404 196 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)"
45.33.32.156 - - [01/Dec/2026:11:30:03 +0000] "GET /server-status HTTP/1.1" 404 196 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000002)"
45.33.32.156 - - [01/Dec/2026:11:30:01 +0000] "GET /admin/ HTTP/1.1" 404 196 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000000)"
45.33.32.156 - - [01/Dec/2026:11:30:02 +0000] "GET /backup.zip HTTP/1.1" 404 196 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)"
45.33.32.156 - - [01/Dec/2026:11:30:03 +0000] "GET /server-status HTTP/1.1" 404 196 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000002)"
```

### Recommended response

- **LS-015:** Review the signature, check the destination host for follow up activity, and tune the rule if it is a known false positive.
- **LS-010:** Block or rate limit the source IP; watch for follow up exploitation attempts from the same address.
- **LS-011:** Rate limit the source; confirm no sensitive paths returned 200 during the scan.

### Analyst decision

- [ ] True positive, escalated to L2
- [ ] True positive, contained at L1
- [ ] False positive (reason: )
- Notes:

## Incident 5: MEDIUM | 203.0.113.45

**Summary:** 203.0.113.45: 02:03 ssh / rdp brute force (60 events).

**MITRE ATT&CK:** T1110.001 Brute Force: Password Guessing

### Timeline

| Time (UTC) | Rule | Alert | Severity | Events | Link |
|---|---|---|---|---|---|
| 2026-12-01 02:03:02 to 02:05:46 | LS-001 | SSH / RDP brute force | high | 60 | direct |

### Indicators

- **ips:** `203.0.113.45`
- **users:** `root`
- **hosts:** `web01`

### Evidence (sample log lines)

```
Dec  1 02:03:02 web01 sshd[7529]: Failed password for root from 203.0.113.45 port 30511 ssh2
Dec  1 02:03:06 web01 sshd[7560]: Failed password for root from 203.0.113.45 port 42169 ssh2
Dec  1 02:03:07 web01 sshd[7585]: Failed password for root from 203.0.113.45 port 46061 ssh2
```

### Recommended response

- **LS-001:** Block the source IP at the firewall, check whether any login from it succeeded, confirm the targeted account is not compromised.

### Analyst decision

- [ ] True positive, escalated to L2
- [ ] True positive, contained at L1
- [ ] False positive (reason: )
- Notes:

## Incident 6: MEDIUM | 10.0.0.66

**Summary:** 10.0.0.66: 22:40 ssh / rdp brute force (25 events).

**MITRE ATT&CK:** T1110.001 Brute Force: Password Guessing

### Timeline

| Time (UTC) | Rule | Alert | Severity | Events | Link |
|---|---|---|---|---|---|
| 2026-12-01 22:40:02 to 22:40:50 | LS-001 | SSH / RDP brute force | high | 25 | direct |

### Indicators

- **ips:** `10.0.0.66`
- **users:** `Administrator`
- **hosts:** `DC01`

### Evidence (sample log lines)

```
{"TimeCreated": "2026-12-01T22:40:02Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "Administrator", "IpAddress": "10.0.0.66", "LogonType": 10}
{"TimeCreated": "2026-12-01T22:40:04Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "Administrator", "IpAddress": "10.0.0.66", "LogonType": 10}
{"TimeCreated": "2026-12-01T22:40:06Z", "EventID": 4625, "Computer": "DC01", "TargetUserName": "Administrator", "IpAddress": "10.0.0.66", "LogonType": 10}
```

### Recommended response

- **LS-001:** Block the source IP at the firewall, check whether any login from it succeeded, confirm the targeted account is not compromised.

### Analyst decision

- [ ] True positive, escalated to L2
- [ ] True positive, contained at L1
- [ ] False positive (reason: )
- Notes:

## Incident 7: MEDIUM | host:web01

**Summary:** host:web01: 15:12 sudo access denied (1 event).

**MITRE ATT&CK:** T1548.003 Abuse Elevation Control Mechanism: Sudo

### Timeline

| Time (UTC) | Rule | Alert | Severity | Events | Link |
|---|---|---|---|---|---|
| 2026-12-01 15:12:00 | LS-004 | Sudo access denied | medium | 1 | direct |

### Indicators

- **users:** `bob`
- **hosts:** `web01`

### Evidence (sample log lines)

```
Dec  1 15:12:00 web01 sudo:    bob : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/cat /etc/shadow
```

### Recommended response

- **LS-004:** Confirm with the user whether the attempt was expected; repeated attempts may indicate a compromised account.

### Analyst decision

- [ ] True positive, escalated to L2
- [ ] True positive, contained at L1
- [ ] False positive (reason: )
- Notes:
