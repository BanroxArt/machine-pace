"""Event model and log readers.

Every reader produces :class:`Event` values in one normalised shape. The hunt
never looks at raw lines, so adding a log source means writing a reader, not
touching the detectors.

Timestamps must carry a zone. A naive timestamp is rejected: the detectors
compare sub-second gaps across sources, and a silent local-time guess would
shift one source by hours against another.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, Literal

Kind = Literal["http", "auth", "account_create", "storage", "cloud", "egress", "audit"]
KINDS: frozenset[str] = frozenset({"http", "auth", "account_create", "storage", "cloud", "egress", "audit"})
MAX_LINE = 64 * 1024
MAX_FIELD = 4096


class InputError(ValueError):
    """A log line or file the readers cannot use. Carries the line number."""


@dataclass(frozen=True, slots=True)
class Event:
    """One normalised log event.

    ``src`` is the client address as text (validated as an IP when present).
    ``target`` is the request path with query for ``http``; the object key for
    ``storage``; the API operation for ``cloud``; the URL path for ``egress``.
    ``ok`` is the outcome as the log recorded it: for ``http`` it is derived
    from the status code when the line does not say.
    """

    ts: dt.datetime
    kind: str
    src: str = ""
    principal: str = ""
    session: str = ""
    ua: str = ""
    method: str = ""
    target: str = ""
    status: int = 0
    ok: bool = True
    host: str = ""
    name: str = ""
    op: str = ""
    error: str = ""
    resource_type: str = ""
    body_hash: str = ""
    records: int = 0
    line: int = 0

    @property
    def failed(self) -> bool:
        return not self.ok

    def actor(self) -> str:
        """Key used to group behaviour: the principal if known, else the source."""
        return f"principal:{self.principal}" if self.principal else f"src:{self.src or '-'}"


def parse_ts(value: object, where: str) -> dt.datetime:
    if not isinstance(value, str) or not value:
        raise InputError(f"{where}: ts must be an ISO 8601 string with a zone")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        ts = dt.datetime.fromisoformat(text)
    except ValueError as exc:
        raise InputError(f"{where}: ts {value[:40]!r} is not ISO 8601") from exc
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise InputError(f"{where}: ts {value[:40]!r} has no zone")
    return ts.astimezone(dt.UTC)


def _text(obj: dict[str, Any], key: str, where: str) -> str:
    v = obj.get(key, "")
    if v is None:
        return ""
    if not isinstance(v, str):
        raise InputError(f"{where}: {key} must be a string")
    if len(v) > MAX_FIELD:
        raise InputError(f"{where}: {key} longer than {MAX_FIELD} characters")
    return v


def _int(obj: dict[str, Any], key: str, where: str) -> int:
    v = obj.get(key, 0)
    if v is None:
        return 0
    if isinstance(v, bool) or not isinstance(v, int):
        raise InputError(f"{where}: {key} must be an integer")
    if v < 0 or v > 10**9:
        raise InputError(f"{where}: {key} out of range")
    return v


def _src(value: str, where: str) -> str:
    if not value:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise InputError(f"{where}: src {value[:60]!r} is not an IP address") from exc


def event_from_obj(obj: object, line: int) -> Event:
    where = f"line {line}"
    if not isinstance(obj, dict):
        raise InputError(f"{where}: expected a JSON object")
    kind = obj.get("kind", "http")
    if kind not in KINDS:
        raise InputError(f"{where}: kind {str(kind)[:30]!r} not one of {sorted(KINDS)}")
    status = _int(obj, "status", where)
    if status and not 100 <= status <= 599:
        raise InputError(f"{where}: status {status} is not an HTTP status")
    ok_raw = obj.get("ok")
    if ok_raw is None:
        outcome = _text(obj, "outcome", where).lower()
        if outcome:
            ok = outcome in {"success", "succeeded", "ok", "allow", "allowed"}
        elif status:
            ok = status < 400
        else:
            ok = not _text(obj, "error", where)
    elif isinstance(ok_raw, bool):
        ok = ok_raw
    else:
        raise InputError(f"{where}: ok must be true or false")
    return Event(
        ts=parse_ts(obj.get("ts"), where),
        kind=str(kind),
        src=_src(_text(obj, "src", where), where),
        principal=_text(obj, "principal", where),
        session=_text(obj, "session", where),
        ua=_text(obj, "ua", where),
        method=_text(obj, "method", where).upper(),
        target=_text(obj, "target", where),
        status=status,
        ok=ok,
        host=_text(obj, "host", where).lower().rstrip("."),
        name=_text(obj, "name", where),
        op=_text(obj, "op", where).lower(),
        error=_text(obj, "error", where),
        resource_type=_text(obj, "resource_type", where),
        body_hash=_text(obj, "body_hash", where),
        records=_int(obj, "records", where),
        line=line,
    )


def parse_jsonl(lines: Iterable[str]) -> Iterator[Event]:
    """Read normalised JSONL (see docs/format.md). Blank lines are skipped."""
    for n, raw in enumerate(lines, 1):
        if len(raw) > MAX_LINE:
            raise InputError(f"line {n}: longer than {MAX_LINE} bytes")
        text = raw.strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise InputError(f"line {n}: not JSON") from exc
        yield event_from_obj(obj, n)


# NCSA combined log format, as written by nginx and Apache by default.
_COMBINED = re.compile(
    r'^(?P<src>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)
_CLF_TS = "%d/%b/%Y:%H:%M:%S %z"


def parse_combined(lines: Iterable[str]) -> Iterator[Event]:
    """Read NCSA combined access logs. The authenticated user, if any, becomes the principal."""
    for n, raw in enumerate(lines, 1):
        if len(raw) > MAX_LINE:
            raise InputError(f"line {n}: longer than {MAX_LINE} bytes")
        text = raw.rstrip("\r\n")
        if not text.strip():
            continue
        m = _COMBINED.match(text)
        if not m:
            raise InputError(f"line {n}: not combined log format")
        try:
            ts = dt.datetime.strptime(m["ts"], _CLF_TS).astimezone(dt.UTC)
        except ValueError as exc:
            raise InputError(f"line {n}: bad timestamp") from exc
        parts = m["req"].split(" ")
        method, target = (parts[0].upper(), parts[1]) if len(parts) >= 2 else ("", m["req"])
        status = int(m["status"])
        if not 100 <= status <= 599:
            raise InputError(f"line {n}: status {status} is not an HTTP status")
        user = m["user"]
        yield Event(
            ts=ts,
            kind="http",
            src=_src(m["src"], f"line {n}"),
            principal="" if user == "-" else user[:MAX_FIELD],
            ua=(m["ua"] or "")[:MAX_FIELD],
            method=method[:16],
            target=target[:MAX_FIELD],
            status=status,
            ok=status < 400,
            line=n,
        )
