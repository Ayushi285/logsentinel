"""Normalised event schema shared by every parser."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

# Action vocabulary. Every parser maps its log lines onto these.
ACTIONS = {
    "auth_failure",      # failed login (SSH, Windows 4625)
    "auth_success",      # successful login (SSH, Windows 4624)
    "invalid_user",      # login attempt for a user that does not exist
    "sudo_command",      # command run through sudo
    "sudo_denied",       # user not allowed to sudo
    "user_created",      # new local account
    "group_add_admin",   # account added to sudo/wheel/Administrators
    "http_request",      # web server access log line
    "process_create",    # Windows 4688 / Sysmon 1
    "log_cleared",       # Windows 1102 / 104
    "ids_alert",         # Suricata alert
    "other",
}


@dataclass
class Event:
    ts: datetime
    source: str                 # auth, web, windows, suricata
    host: str
    action: str
    outcome: str = ""           # success / failure / ""
    src_ip: str = ""
    user: str = ""
    message: str = ""
    raw: str = ""
    fields: dict = field(default_factory=dict)  # source specific extras: path, status, command ...

    def get(self, name: str):
        """Look up a top level attribute or an extra field (used by rules)."""
        if name == "hour":
            return f"{self.ts.hour:02d}"
        if name in self.__dataclass_fields__ and name != "fields":
            return getattr(self, name)
        return self.fields.get(name)
