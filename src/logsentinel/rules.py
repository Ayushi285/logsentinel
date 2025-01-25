"""Load detection rules from YAML and test events against them."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

import yaml

from .events import Event

SEVERITY_WEIGHT = {"low": 1, "medium": 3, "high": 6, "critical": 10}
RULE_TYPES = {"match", "threshold", "sequence"}


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    type: str
    where: dict = field(default_factory=dict)
    match: dict = field(default_factory=dict)
    group_by: str = "src_ip"
    count: int = 1
    distinct: str | None = None
    window: int = 300
    then: dict | None = None
    attack: dict | None = None
    response: str = ""
    _regex: dict = field(default_factory=dict, repr=False)
    _then_regex: dict = field(default_factory=dict, repr=False)

    def __post_init__(self):
        if self.type not in RULE_TYPES:
            raise ValueError(f"{self.id}: unknown type {self.type!r}")
        if self.severity not in SEVERITY_WEIGHT:
            raise ValueError(f"{self.id}: unknown severity {self.severity!r}")
        if self.type == "sequence" and not self.then:
            raise ValueError(f"{self.id}: sequence rules need 'then'")
        self._regex = {k: re.compile(v, re.I) for k, v in self.match.items()}

    def matches(self, e: Event) -> bool:
        return _where(self.where, e) and all(
            (v := e.get(k)) is not None and rx.search(str(v)) for k, rx in self._regex.items()
        )

    def matches_then(self, e: Event) -> bool:
        return bool(self.then) and _where(self.then, e)


def _where(cond: dict, e: Event) -> bool:
    for k, expected in cond.items():
        actual = e.get(k)
        if isinstance(expected, list):
            if actual not in expected:
                return False
        elif actual != expected:
            return False
    return True


def load_rules(path: str | Path | None = None) -> list[Rule]:
    if path is None:
        text = resources.files("logsentinel").joinpath("rulesets/default.yaml").read_text()
    else:
        text = Path(path).read_text()
    rules = [Rule(**raw) for raw in yaml.safe_load(text)]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids")
    return rules
