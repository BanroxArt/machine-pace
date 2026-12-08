"""Evidence bundle for reporting: the PSA's own list of what to send when reporting.

The "Report It" section of PSA I-120526-PSA lists eight headings of
information the FBI asks for on incidents involving suspected agentic
frameworks. The bundle maps each heading to the evidence the tool has
(findings, counts, timings) and leaves the rest marked "not in these logs"
so a responder knows what to collect from elsewhere.
"""

from __future__ import annotations

from dataclasses import dataclass

from .cases import Case

HEADINGS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "Infrastructure Artifacts",
        "Source code or screenshots of suspected console interfaces and configuration files",
        (),
    ),
    (
        "Authentication and Access Logs",
        "user agent strings from suspicious authentication attempts; IP login information and "
        "associated timestamps",
        ("MP-SPRAY", "MP-UA-SWITCH", "MP-UA-ARTEX", "MP-UA-FRIENDLY", "MP-UA-DOMAIN"),
    ),
    (
        "Application and API Activity",
        "evidence of sequential lookups or unusually high numbers of records accessed per session, "
        "as well as rate limit violations or volumetric anomalies in API calls",
        ("MP-SEQ-LOOKUP", "MP-RECORDS-HIGH", "MP-BURST", "MP-API-FANOUT"),
    ),
    (
        "LLM and SI Infrastructure Indicators",
        "Provide evidence of outbound connections to LLM API endpoints and self-hosted LLM gateway "
        "or reseller software (CLIProxyAPI, New API).",
        ("MP-LLM-EGRESS",),
    ),
    (
        "Cloud and Container Activity",
        "cloud resource deployment validation dry-runs across multiple resource types, and test "
        "object write/delete operations in cloud storage with sub-second timing",
        ("MP-CLOUD-DRYRUN", "MP-STORAGE-PROBE"),
    ),
    (
        "Exploitation and Persistence Artifacts",
        "Include newly created accounts with suspicious naming patterns",
        ("MP-SEQ-ACCOUNTS", "MP-IDP-CHANGE"),
    ),
    (
        "Attack Characteristics",
        "Compressed bursts of activity; high volumes of failed attempts with iterative, incremental "
        "changes; evidence of multiple sub-agents overwriting each other or generating duplicate "
        "requests; mass notification/email broadcasts from compromised applications",
        ("MP-BURST", "MP-FAIL-MUTATE", "MP-THINK-TIME", "MP-DUP-SUBAGENT", "MP-MASS-NOTIFY", "MP-FRESH-CRED"),
    ),
    (
        "Loss and Impact Information",
        "time from initial suspicious activity to detection",
        (),
    ),
)


@dataclass(frozen=True, slots=True)
class Item:
    code: str
    first: str
    last: str
    evidence: tuple[str, ...]
    lines: tuple[int, ...]


def _iso_gap(case: Case) -> str:
    secs = (case.last - case.first).total_seconds()
    span = f"{case.first.isoformat()} to {case.last.isoformat()}"
    return f"{secs / 60:.1f} min from first to last finding ({span})"


def bundle(case: Case) -> dict[str, object]:
    by_code: dict[str, list[Item]] = {}
    for f in case.findings:
        by_code.setdefault(f.code, []).append(
            Item(f.code, f.first.isoformat(), f.last.isoformat(), tuple(f.evidence), tuple(f.lines))
        )
    sections: list[dict[str, object]] = []
    for title, quote, codes in HEADINGS:
        hits = [
            {
                "code": it.code,
                "first": it.first,
                "last": it.last,
                "evidence": list(it.evidence),
                "lines": list(it.lines),
            }
            for c in codes
            for it in by_code.get(c, [])
        ]
        sec: dict[str, object] = {"heading": title, "psa_asks_for": quote, "evidence": hits}
        if title == "Loss and Impact Information":
            sec["timings"] = _iso_gap(case)
            sec["not_in_these_logs"] = (
                "compromised accounts and affected users, data exfiltrated, time to containment, "
                "attempted loss amounts: add from the case file"
            )
        elif not hits:
            sec["not_in_these_logs"] = "no evidence from the logs supplied; collect from elsewhere"
        sections.append(sec)
    return {
        "case": case.id,
        "verdict": case.verdict,
        "srcs": sorted(case.srcs),
        "principals": sorted(case.principals),
        "sections": sections,
        "note": "Built from the headings the FBI lists for reporting suspected agentic-framework "
        "incidents. Strip customer data before sharing. Engineering checklist, not legal advice.",
    }
