"""Finding codes, each tied to the sentence in the FBI PSA it comes from.

``family`` groups codes by the kind of evidence. A case is called
machine-paced only when at least three families agree, or two when one of them
is fingerprint or iteration, because any single behaviour here can have a benign
explanation (a load test bursts, a migration creates numbered accounts, a CI job
writes and deletes a probe object).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Family = Literal["speed", "iteration", "parallelism", "automation", "credential", "fingerprint", "infra"]
Severity = Literal["low", "medium", "high"]

PSA = "FBI PSA I-120526-PSA, 5 December 2026, https://www.ic3.gov/PSA/2026/PSA261205"


@dataclass(frozen=True, slots=True)
class Code:
    code: str
    family: Family
    severity: Severity
    title: str
    quote: str
    source: str = PSA


_ALL = (
    Code(
        "MP-UA-ARTEX",
        "fingerprint",
        "high",
        "User agent contains the word artex",
        'May include the word "artex" in: User Agents',
    ),
    Code(
        "MP-UA-FRIENDLY",
        "fingerprint",
        "medium",
        "User agent carries a friendly keyword such as authorized or security-scan",
        "Network telemetry may contain anomalous User Agent strings with copied domain names and "
        'friendly keywords ("authorized", "security-scan" etc.).',
    ),
    Code(
        "MP-UA-DOMAIN",
        "fingerprint",
        "medium",
        "User agent contains one of your own domain names",
        "Network telemetry may contain anomalous User Agent strings with copied domain names",
    ),
    Code(
        "MP-UA-SWITCH",
        "fingerprint",
        "medium",
        "One source changed user agent after a reconnaissance phase",
        "Threat actors using SI enhanced attack tools may modify or spoof User Agents after initial "
        "domain enumeration or reconnaissance.",
    ),
    Code(
        "MP-BURST",
        "speed",
        "medium",
        "Request rate from one actor above the configured burst threshold",
        "Rapid burst of network traffic",
    ),
    Code(
        "MP-API-FANOUT",
        "speed",
        "medium",
        "Many distinct API endpoints queried in a short window",
        "Querying multiple APIs in rapid succession",
    ),
    Code(
        "MP-THINK-TIME",
        "speed",
        "high",
        "Failed requests answered by a changed request faster than the configured think time (default 1 s)",
        "Common characteristics identifying agentic SI behavior include higher speed decisions, "
        "rapid modifications of failed requests, and use of newly discovered credentials.",
    ),
    Code(
        "MP-FAIL-MUTATE",
        "iteration",
        "high",
        "Run of failed requests, each a small edit of the one before",
        "high volumes of failed attempts with iterative, incremental changes",
    ),
    Code(
        "MP-DUP-SUBAGENT",
        "parallelism",
        "medium",
        "Same request from parallel sessions, or conflicting writes to one resource",
        "evidence of multiple sub-agents overwriting each other or generating duplicate requests",
    ),
    Code(
        "MP-SEQ-ACCOUNTS",
        "automation",
        "high",
        "Accounts created within seconds whose names share a stem and a running number (two PSA items)",
        "Quick (within seconds) creation of account names",
    ),
    Code(
        "MP-SEQ-LOOKUP",
        "automation",
        "high",
        "Record identifiers walked in order within one session",
        "Alert on sequential lookups and unusually high numbers of records accessed per session.",
    ),
    Code(
        "MP-RECORDS-HIGH",
        "automation",
        "medium",
        "Records returned to one session above the configured ceiling",
        "Alert on sequential lookups and unusually high numbers of records accessed per session.",
    ),
    Code(
        "MP-STORAGE-PROBE",
        "automation",
        "medium",
        "Object written and deleted within the configured window (default 1 s; sub-second in the PSA)",
        "test object write/delete operations in cloud storage with sub-second timing",
    ),
    Code(
        "MP-CLOUD-DRYRUN",
        "automation",
        "high",
        "Deployment dry-runs across several resource types (the PSA gives no timing for these)",
        "cloud resource deployment validation dry-runs across multiple resource types",
    ),
    Code(
        "MP-MASS-NOTIFY",
        "automation",
        "high",
        "Notification or email volume from one application far above its ceiling",
        "mass notification/email broadcasts from compromised applications",
    ),
    Code(
        "MP-SPRAY",
        "credential",
        "high",
        "One source failing sign-in against many accounts, then succeeding (spraying, validation)",
        "Conduct password-spraying and credential-validation operations using proxy infrastructure",
    ),
    Code(
        "MP-FRESH-CRED",
        "credential",
        "high",
        "Credential used soon after this source validated it, from new infrastructure or many APIs",
        "Common characteristics identifying agentic SI behavior include higher speed decisions, "
        "rapid modifications of failed requests, and use of newly discovered credentials.",
    ),
    Code(
        "MP-IDP-CHANGE",
        "credential",
        "medium",
        "Identity-platform change of the kind the PSA asks you to review",
        "Application or service principal credential additions",
    ),
    Code(
        "MP-LLM-EGRESS",
        "infra",
        "medium",
        "Outbound call to an LLM API or an OpenAI-compatible gateway from a host not allowed to",
        "outbound connections to LLM API endpoints and self-hosted LLM gateway or reseller software "
        "(CLIProxyAPI, New API)",
    ),
    Code(
        "MP-IOC-IP",
        "infra",
        "low",
        "Source address is on the PSA's historical IP list; corroborate before acting",
        "The FBI recommends organizations investigate or vet IOCs prior to taking action, such as "
        "blocking IP addresses.",
    ),
)

CODES: dict[str, Code] = {c.code: c for c in _ALL}
FAMILIES: tuple[Family, ...] = (
    "speed",
    "iteration",
    "parallelism",
    "automation",
    "credential",
    "fingerprint",
    "infra",
)
