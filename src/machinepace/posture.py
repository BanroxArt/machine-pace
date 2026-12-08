"""The PSA's recommendations as a checklist, with the sentence each one comes from.

Input is a TOML table ``[controls]`` of control ids to true/false. Anything
missing or false is reported with the PSA sentence and, where one exists, the
machine-pace code that gives you evidence for it in the meantime.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from .model import InputError


@dataclass(frozen=True, slots=True)
class Control:
    id: str
    area: str
    quote: str
    codes: tuple[str, ...] = ()


CONTROLS: tuple[Control, ...] = (
    Control(
        "exposure-paths",
        "approach",
        "Remediation includes eliminating exposures that sit directly on paths to critical systems "
        "and sensitive data, rather than simply working down generic severity lists.",
    ),
    Control(
        "automatic-containment",
        "approach",
        "Core containment actions, like revoking compromised credentials and isolating affected systems, "
        "should be configured to execute automatically to mitigate an attack quickly.",
        ("MP-SPRAY", "MP-FRESH-CRED"),
    ),
    Control(
        "short-lived-machine-credentials",
        "approach",
        "Remediation includes eliminating permanent, open-ended machine credentials in favor of short-lived "
        "tokens with tight, task-specific permissions.",
    ),
    Control(
        "untrusted-input-cannot-act",
        "approach",
        "Any internal system that reads untrusted external information must be architecturally barred from "
        "initiating payments, modifying records, or changing system settings without human validation.",
    ),
    Control(
        "automated-testing",
        "approach",
        "instituting automated testing in network environments can help uncover logical privilege-escalation "
        "routes before automated adversaries can find and exploit them.",
    ),
    Control(
        "internet-asset-inventory",
        "attack surface",
        "Inventory all internet-facing applications, including peripheral systems: partner and supplier "
        "portals, mobile application backends, employee-facing applications, sales-support systems, legacy "
        "services, third-party integrations, and applications created across different business units.",
    ),
    Control(
        "admin-interfaces-restricted",
        "attack surface",
        "Restrict cloud administration consoles, network device management interfaces, application "
        "publishing interfaces, hypervisor management consoles, backup platforms, and other sensitive "
        "services to trusted networks, private connectivity, or dedicated administrative access paths.",
    ),
    Control(
        "no-basic-auth-deploy",
        "attack surface",
        "Disable basic authentication for publishing and deployment where not required.",
    ),
    Control(
        "scm-network-restricted",
        "attack surface",
        "Restrict source code management (SCM) access to approved management networks or deployment "
        "infrastructure.",
    ),
    Control(
        "public-ip-governance",
        "attack surface",
        "Establish governance controls around public IP address allocation.",
    ),
    Control(
        "zero-trust-access",
        "attack surface",
        "Move enterprise applications behind Zero Trust access solutions to eliminate direct external "
        "exposure where feasible.",
    ),
    Control(
        "least-privilege-consent",
        "identity",
        "Apply least privilege principles to multi-tenant application permissions and consent grants.",
        ("MP-IDP-CHANGE",),
    ),
    Control(
        "service-principal-signins-split",
        "identity",
        "Review successful and failed service principal sign-ins separately.",
        ("MP-SPRAY",),
    ),
    Control(
        "identity-audit-review",
        "identity",
        "Review identity platform audit records for the following events:",
        ("MP-IDP-CHANGE",),
    ),
    Control(
        "certificate-enrollment-approval",
        "identity",
        "Require certificate manager or certificate authority approval for higher-risk enrollment scenarios.",
    ),
    Control(
        "high-impact-api-guardrails",
        "application",
        "Implement guardrails around high-impact business APIs: rate limits, recipient limits, transaction "
        "thresholds, and abuse controls appropriate to the function.",
        ("MP-BURST", "MP-MASS-NOTIFY"),
    ),
    Control(
        "volume-baseline-alert",
        "application",
        "Alert when an application operates materially outside normal volume baseline.",
        ("MP-BURST", "MP-API-FANOUT", "MP-MASS-NOTIFY"),
    ),
    Control(
        "sequential-lookup-alert",
        "application",
        "Alert on sequential lookups and unusually high numbers of records accessed per session.",
        ("MP-SEQ-LOOKUP", "MP-RECORDS-HIGH"),
    ),
    Control(
        "server-side-authorization",
        "application",
        "Enforce server-side authorization checks for access to customer records.",
    ),
    Control(
        "minimal-response-fields",
        "application",
        "Limit responses to only the data fields required for the operation.",
        ("MP-RECORDS-HIGH",),
    ),
    Control(
        "no-verbose-errors",
        "application",
        "Avoid returning detailed stack traces, compiler messages, database error messages, internal file "
        "paths, or framework version details to unauthenticated users.",
        ("MP-FAIL-MUTATE",),
    ),
    Control(
        "continuous-secret-scanning",
        "application",
        "Implement continuous automated scanning of repositories, container images, build artifacts, and "
        "pipelines for exposed secrets.",
    ),
    Control(
        "evidence-preservation",
        "response",
        "Preserve available identity platform sign-in and audit records, audit system records, SIEM data, "
        "and previously configured application programming interface (API) telemetry.",
    ),
    Control(
        "no-delete-first",
        "response",
        "Do not delete enterprise application registrations as a first response action; preserve "
        "configuration data and evidence before making irreversible changes.",
    ),
)
BY_ID = {c.id: c for c in CONTROLS}


def load_posture(path: Path) -> dict[str, bool]:
    try:
        doc = tomllib.loads(path.read_text("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise InputError(f"{path.name}: not valid TOML") from exc
    table = doc.get("controls", {})
    if not isinstance(table, dict):
        raise InputError(f"{path.name}: [controls] must be a table")
    out: dict[str, bool] = {}
    for k, v in table.items():
        if k not in BY_ID:
            raise InputError(f"{path.name}: unknown control {k!r}")
        if not isinstance(v, bool):
            raise InputError(f"{path.name}: {k} must be true or false")
        out[k] = v
    return out


def gaps(state: dict[str, bool]) -> list[Control]:
    """Controls that are false or not listed, in PSA order."""
    return [c for c in CONTROLS if not state.get(c.id, False)]
