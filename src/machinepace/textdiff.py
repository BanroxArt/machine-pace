"""Request templates, bounded edit distance and a short description of what changed.

An agent that gets a 400 or 401 rewrites one parameter and sends again. A
person retyping a URL changes it too, but seconds later. A client library
retries the same bytes. The detectors need to tell those apart cheaply, so
the distance here is bounded: it stops as soon as it knows two requests are
further apart than the threshold.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

MAX_COMPARE = 512
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_NUM = re.compile(r"^\d+$")
_TOKENISH = re.compile(r"^[A-Za-z0-9_\-]{24,}$")
_TRAILING_NUM = re.compile(r"^(?P<stem>.*?)(?P<num>\d{1,12})$")


def split_target(target: str) -> tuple[str, list[tuple[str, str]]]:
    """Path and query pairs. Never raises on odd input."""
    try:
        parts = urlsplit(target)
        path, query = parts.path, parts.query
    except ValueError:
        path, _, query = target.partition("?")
    try:
        pairs = parse_qsl(query, keep_blank_values=True)
    except ValueError:
        pairs = []
    return path or "/", pairs


def template(target: str) -> str:
    """Path with identifiers replaced by ``{}`` and the query dropped.

    ``/v1/accounts/1042/statements`` and ``/v1/accounts/1043/statements`` share
    a template; ``/v1/accounts`` and ``/v1/payees`` do not.
    """
    path, _ = split_target(target)
    out = []
    for seg in path.split("/"):
        if _NUM.match(seg) or _UUID.match(seg) or _HEX.match(seg) or _TOKENISH.match(seg):
            out.append("{}")
        else:
            out.append(seg)
    return "/".join(out)


def numeric_slot(target: str) -> tuple[str, int] | None:
    """Template and the value of the single numeric identifier in a path, if there is exactly one.

    Falls back to a single numeric query value (``?id=1042``) when the path has none.
    """
    path, pairs = split_target(target)
    segs = path.split("/")
    nums = [i for i, s in enumerate(segs) if _NUM.match(s) and len(s) <= 12]
    if len(nums) == 1:
        i = nums[0]
        tpl = "/".join("{}" if j == i else s for j, s in enumerate(segs))
        return tpl, int(segs[i])
    if not nums:
        qnums = [(k, v) for k, v in pairs if _NUM.match(v) and len(v) <= 12]
        if len(qnums) == 1:
            k, v = qnums[0]
            return f"{template(target)}?{k}={{}}", int(v)
    return None


def bounded_distance(a: str, b: str, limit: int) -> int:
    """Levenshtein distance, or ``limit + 1`` as soon as it must exceed ``limit``.

    Banded dynamic programme (Ukkonen): only cells within ``limit`` of the
    diagonal can hold a value at or under the limit, so the cost is
    O(limit * len) instead of O(len^2).
    """
    a, b = a[:MAX_COMPARE], b[:MAX_COMPARE]
    if limit < 0:
        return 0 if a == b else 1
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    if a == b:
        return 0
    big = limit + 1
    prev = [j if j <= limit else big for j in range(len(b) + 1)]
    for i in range(1, len(a) + 1):
        lo = max(1, i - limit)
        hi = min(len(b), i + limit)
        cur = [big] * (len(b) + 1)
        cur[0] = i if i <= limit else big
        row_min = cur[0]
        ca = a[i - 1]
        for j in range(lo, hi + 1):
            cost = 0 if ca == b[j - 1] else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            cur[j] = v if v <= limit else big
            row_min = min(row_min, cur[j])
        if row_min > limit:
            return big
        prev = cur
    return prev[len(b)] if prev[len(b)] <= limit else big


def relative_distance(a: str, b: str, ratio: float) -> float | None:
    """Edit distance over the longer length, or None when it is above ``ratio``."""
    a, b = a[:MAX_COMPARE], b[:MAX_COMPARE]
    longest = max(len(a), len(b), 1)
    limit = int(ratio * longest)
    d = bounded_distance(a, b, limit)
    if d > limit:
        return None
    return d / longest


def describe_change(a: str, b: str) -> str:
    """One-line description of how request ``b`` differs from ``a``, for evidence."""
    pa, qa = split_target(a)
    pb, qb = split_target(b)
    notes: list[str] = []
    sa, sb = pa.split("/"), pb.split("/")
    if len(sa) == len(sb):
        for i, (x, y) in enumerate(zip(sa, sb, strict=True)):
            if x != y:
                notes.append(f"path[{i}] {x[:40]!r}->{y[:40]!r}")
    elif pa != pb:
        notes.append(f"path {pa[:60]!r}->{pb[:60]!r}")
    da, db = dict(qa), dict(qb)
    for k in sorted(set(da) | set(db)):
        if da.get(k) != db.get(k):
            if k not in da:
                notes.append(f"+{k[:30]}")
            elif k not in db:
                notes.append(f"-{k[:30]}")
            else:
                notes.append(f"{k[:30]} {da[k][:30]!r}->{db[k][:30]!r}")
    return "; ".join(notes[:4]) or "body or method only"


def name_stem(name: str) -> tuple[str, int] | None:
    """Split ``svc-audit-07`` into (``svc-audit-``, 7). None if there is no trailing number."""
    m = _TRAILING_NUM.match(name.strip().casefold())
    if not m or not m["stem"]:
        return None
    return m["stem"], int(m["num"])
