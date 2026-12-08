from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from machinepace.textdiff import (
    bounded_distance,
    describe_change,
    name_stem,
    numeric_slot,
    relative_distance,
    template,
)


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


short = st.text(alphabet="ab/?=&01", max_size=24)


@settings(max_examples=400)
@given(short, short, st.integers(min_value=0, max_value=12))
def test_banded_distance_matches_full_within_bound(a: str, b: str, limit: int) -> None:
    full = levenshtein(a, b)
    got = bounded_distance(a, b, limit)
    if full <= limit:
        assert got == full
    else:
        assert got == limit + 1


@given(short, short)
def test_distance_is_symmetric(a: str, b: str) -> None:
    assert bounded_distance(a, b, 30) == bounded_distance(b, a, 30)


def test_relative_distance() -> None:
    assert relative_distance("GET /a?limit=500", "GET /a?limit=50", 0.34) is not None
    assert relative_distance("GET /a", "POST /very/different/path", 0.34) is None
    assert relative_distance("", "", 0.3) == 0.0


def test_long_inputs_are_capped() -> None:
    a = "x" * 10_000
    assert bounded_distance(a, a + "y", 3) == 0  # both truncated to the same 512 characters


def test_template() -> None:
    assert template("/v1/accounts/1042/statements?x=1") == "/v1/accounts/{}/statements"
    assert template("/v1/items/3f2a9c1e-1b2c-4d5e-8f90-1234567890ab") == "/v1/items/{}"
    assert template("/v1/accounts") != template("/v1/payees")
    assert template("") == "/"


def test_numeric_slot() -> None:
    assert numeric_slot("/api/v1/customers/40001") == ("/api/v1/customers/{}", 40001)
    assert numeric_slot("/api/v1/a/1/b/2") is None
    assert numeric_slot("/api/v1/customers?id=7") == ("/api/v1/customers?id={}", 7)
    assert numeric_slot("/api/v1/customers") is None


def test_describe_change() -> None:
    assert describe_change("/a?limit=500&f=x", "/a?limit=50&f=x") == "limit '500'->'50'"
    assert describe_change("/v1/users", "/v1/admin") == "path[2] 'users'->'admin'"
    assert describe_change("/a?x=1", "/a?x=1&y=2") == "+y"
    assert describe_change("/a", "/a") == "body or method only"


def test_name_stem() -> None:
    assert name_stem("svc-sync-07") == ("svc-sync-", 7)
    assert name_stem("Admin2") == ("admin", 2)
    assert name_stem("12345") is None
    assert name_stem("alice") is None


@given(st.text(max_size=200))
def test_helpers_never_raise(s: str) -> None:
    template(s)
    numeric_slot(s)
    describe_change(s, s[::-1])
    name_stem(s)
