from __future__ import annotations

import contextlib
import datetime as dt
import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from machinepace.model import InputError, parse_combined, parse_jsonl


def test_jsonl_basic_and_defaults() -> None:
    (e,) = parse_jsonl(
        [json.dumps({"ts": "2026-12-07T14:00:00.250Z", "src": "192.0.2.1", "target": "/x", "status": 404})]
    )
    assert e.kind == "http" and e.failed and e.status == 404
    assert e.ts == dt.datetime(2026, 12, 7, 14, 0, 0, 250000, tzinfo=dt.UTC)
    assert e.line == 1


def test_offset_is_normalised_to_utc() -> None:
    (e,) = parse_jsonl(['{"ts": "2026-12-07T06:00:00-08:00", "kind": "auth", "outcome": "success"}'])
    assert e.ts.hour == 14 and e.ok


def test_auth_outcome_and_error_default() -> None:
    (a, c) = parse_jsonl(
        [
            '{"ts": "2026-12-07T14:00:00Z", "kind": "auth", "outcome": "failure"}',
            '{"ts": "2026-12-07T14:00:00Z", "kind": "cloud", "error": "Client.DryRunOperation"}',
        ]
    )
    assert a.failed and c.failed


@pytest.mark.parametrize(
    ("line", "msg"),
    [
        ('{"ts": "2026-12-07T14:00:00"}', "no zone"),
        ('{"ts": "yesterday"}', "not ISO"),
        ('{"ts": "2026-12-07T14:00:00Z", "kind": "smtp"}', "kind"),
        ('{"ts": "2026-12-07T14:00:00Z", "src": "not-an-ip"}', "not an IP"),
        ('{"ts": "2026-12-07T14:00:00Z", "status": 700}', "not an HTTP status"),
        ('{"ts": "2026-12-07T14:00:00Z", "records": -1}', "out of range"),
        ('{"ts": "2026-12-07T14:00:00Z", "ok": "yes"}', "true or false"),
        ("[1, 2]", "JSON object"),
        ("{", "not JSON"),
    ],
)
def test_jsonl_rejects(line: str, msg: str) -> None:
    with pytest.raises(InputError, match=msg):
        list(parse_jsonl([line]))


def test_blank_lines_skipped() -> None:
    assert list(parse_jsonl(["", "  \n"])) == []


def test_combined() -> None:
    line = (
        '198.51.100.23 - jlee [07/Dec/2026:14:25:00 +0000] "GET /api/v2/accounts?limit=50 HTTP/1.1" 400 31 '
        '"-" "artex-auth-pentest"'
    )
    (e,) = parse_combined([line])
    assert (e.src, e.principal, e.method, e.target, e.status, e.ua) == (
        "198.51.100.23",
        "jlee",
        "GET",
        "/api/v2/accounts?limit=50",
        400,
        "artex-auth-pentest",
    )
    assert e.failed


def test_combined_rejects_garbage() -> None:
    with pytest.raises(InputError, match="combined"):
        list(parse_combined(["hello world"]))


@given(st.text(max_size=300))
def test_readers_raise_only_input_error(s: str) -> None:
    for reader in (parse_jsonl, parse_combined):
        with contextlib.suppress(InputError):
            list(reader(s.splitlines() or [s]))


@given(
    st.dictionaries(
        st.sampled_from(["ts", "kind", "src", "status", "records", "ok", "ua", "target", "outcome"]),
        st.one_of(st.none(), st.booleans(), st.integers(-5, 10**10), st.text(max_size=30)),
    )
)
def test_objects_raise_only_input_error(obj: dict[str, object]) -> None:
    with contextlib.suppress(InputError):
        list(parse_jsonl([json.dumps(obj)]))
