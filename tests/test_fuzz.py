from __future__ import annotations

import random

from hypothesis import given, settings
from hypothesis import strategies as st

from machinepace.cases import build_cases
from machinepace.codes import CODES
from machinepace.detect import Hunt, scan
from machinepace.model import Event

from .conftest import ev

kinds = st.sampled_from(["http", "auth", "account_create", "storage", "cloud", "egress", "audit"])
srcs = st.sampled_from(["192.0.2.1", "192.0.2.2", "198.51.100.3", ""])
words = st.sampled_from(
    ["", "a", "svc-1", "svc-2", "/v1/chat/completions", "/c/1", "/c/2", "put", "delete", "validate"]
)


@st.composite
def events(draw: st.DrawFn) -> list[Event]:
    n = draw(st.integers(0, 120))
    t = 0.0
    out = []
    for _ in range(n):
        t += draw(st.floats(0, 3, allow_nan=False))
        out.append(
            ev(
                t,
                kind=draw(kinds),
                src=draw(srcs),
                principal=draw(st.sampled_from(["", "p1", "p2", "jlee"])),
                session=draw(st.sampled_from(["", "s1", "s2"])),
                ua=draw(st.sampled_from(["", "artex", "x (authorized)", "Mozilla/5.0"])),
                method=draw(st.sampled_from(["GET", "PUT", "POST", ""])),
                target=draw(words),
                status=draw(st.sampled_from([0, 200, 400, 401, 404, 503])),
                name=draw(words),
                op=draw(words),
                error=draw(st.sampled_from(["", "Client.DryRunOperation"])),
                resource_type=draw(st.sampled_from(["", "ec2", "rds", "lambda"])),
                records=draw(st.integers(0, 400)),
                host=draw(st.sampled_from(["", "api.openai.com", "example.net"])),
            )
        )
    return out


@settings(max_examples=150, deadline=None)
@given(events())
def test_hunt_never_raises_and_findings_are_sane(evs: list[Event]) -> None:
    found = scan(evs)
    for f in found:
        assert f.code in CODES
        assert f.first <= f.last
        assert f.count >= 1
        assert len(f.evidence) <= 8 and len(f.lines) <= 50
    for c in build_cases(found):
        assert c.verdict in ("machine-paced", "review", "low")


@settings(max_examples=60, deadline=None)
@given(events(), st.integers(0, 2**32 - 1))
def test_shuffling_distinct_timestamps_does_not_change_findings(evs: list[Event], seed: int) -> None:
    seen = set()
    uniq = []
    for e in evs:
        if e.ts not in seen:
            seen.add(e.ts)
            uniq.append(e)
    shuffled = list(uniq)
    random.Random(seed).shuffle(shuffled)

    def key(fs: list) -> list:  # type: ignore[type-arg]
        return sorted((f.code, f.actor, f.first, f.last, f.count) for f in fs)

    assert key(scan(uniq)) == key(scan(shuffled))


def test_streaming_equals_batch() -> None:
    evs = [ev(i * 0.1, src="192.0.2.1", target=f"/x?limit={i}", status=400) for i in range(30)]
    h = Hunt()
    for e in evs:
        h.observe(e)
    assert [(f.code, f.count) for f in sorted(h.findings, key=lambda f: (f.first, f.code))] == [
        (f.code, f.count) for f in scan(evs)
    ]
