"""Join findings into cases and decide which ones look machine-paced.

Findings are keyed by whatever the rule could see: a source address, a
principal, a session, an account-name stem. One intrusion usually shows up
under several of those keys, so cases are the connected components of a
graph whose nodes are addresses and principals and whose edges are findings
that saw both.

A case is called ``machine-paced`` only when at least three evidence
families agree, or two families of which one is a direct fingerprint or the
iteration pattern. Every single rule has an innocent explanation; agreement
across families mostly does not.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal

from .codes import CODES
from .detect import Finding

Verdict = Literal["machine-paced", "review", "low"]
WEIGHT = {"high": 3, "medium": 2, "low": 1}
STRONG_FAMILIES = frozenset({"fingerprint", "iteration"})


@dataclass(slots=True)
class Case:
    id: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def families(self) -> set[str]:
        return {f.family for f in self.findings}

    @property
    def score(self) -> int:
        return sum(WEIGHT[f.severity] for f in {f.code: f for f in self.findings}.values())

    @property
    def first(self) -> dt.datetime:
        return min(f.first for f in self.findings)

    @property
    def last(self) -> dt.datetime:
        return max(f.last for f in self.findings)

    @property
    def srcs(self) -> set[str]:
        return {s for f in self.findings for s in f.srcs}

    @property
    def principals(self) -> set[str]:
        return {p for f in self.findings for p in f.principals}

    @property
    def verdict(self) -> Verdict:
        fam = self.families - {"infra"} if self._ioc_only_infra() else self.families
        if len(fam) >= 3 or (len(fam) >= 2 and fam & STRONG_FAMILIES):
            return "machine-paced"
        if any(f.severity == "high" for f in self.findings):
            return "review"
        return "low"

    def _ioc_only_infra(self) -> bool:
        infra = [f for f in self.findings if f.family == "infra"]
        return bool(infra) and all(f.code == "MP-IOC-IP" for f in infra)

    def as_dict(self) -> dict[str, object]:
        return {
            "case": self.id,
            "verdict": self.verdict,
            "score": self.score,
            "families": sorted(self.families),
            "first": self.first.isoformat(),
            "last": self.last.isoformat(),
            "minutes": round((self.last - self.first).total_seconds() / 60, 1),
            "srcs": sorted(self.srcs),
            "principals": sorted(self.principals),
            "codes": sorted({f.code for f in self.findings}),
            "findings": [f.as_dict() for f in sorted(self.findings, key=lambda x: (x.first, x.code))],
        }


class _DSU:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if rb < ra:
                ra, rb = rb, ra
            self.parent[rb] = ra


def build_cases(findings: Iterable[Finding]) -> list[Case]:
    """Connected components over addresses and principals; ordered by verdict, then score."""
    items = list(findings)
    dsu = _DSU()
    for f in items:
        nodes = [f"src:{s}" for s in sorted(f.srcs)] + [f"principal:{p}" for p in sorted(f.principals)]
        nodes = nodes or [f.actor]
        for n in nodes[1:]:
            dsu.union(nodes[0], n)
        dsu.find(nodes[0])
    groups: dict[str, list[Finding]] = {}
    for f in items:
        nodes = [f"src:{s}" for s in sorted(f.srcs)] + [f"principal:{p}" for p in sorted(f.principals)]
        root = dsu.find((nodes or [f.actor])[0])
        groups.setdefault(root, []).append(f)
    order = {"machine-paced": 0, "review": 1, "low": 2}
    cases = [Case(root, fs) for root, fs in groups.items()]
    cases.sort(key=lambda c: (order[c.verdict], -c.score, c.first, c.id))
    for i, c in enumerate(cases, 1):
        c.id = f"case-{i:03d}"
    return cases


def describe(code: str) -> str:
    c = CODES[code]
    return f"{c.code} ({c.family}, {c.severity}): {c.title}"
