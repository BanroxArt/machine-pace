from __future__ import annotations

from machinepace.cases import build_cases
from machinepace.detect import Finding, scan

from .conftest import T0, ev


def f(code: str, src: str = "", principal: str = "") -> Finding:
    x = Finding(code, f"src:{src}" if src else f"principal:{principal}", T0, T0)
    if src:
        x.srcs.add(src)
    if principal:
        x.principals.add(principal)
    return x


def test_three_families_make_machine_paced() -> None:
    (c,) = build_cases(
        [f("MP-BURST", "192.0.2.1"), f("MP-SEQ-LOOKUP", "192.0.2.1"), f("MP-DUP-SUBAGENT", "192.0.2.1")]
    )
    assert c.verdict == "machine-paced" and c.families == {"speed", "automation", "parallelism"}


def test_two_families_with_iteration() -> None:
    (c,) = build_cases([f("MP-BURST", "192.0.2.1"), f("MP-FAIL-MUTATE", "192.0.2.1")])
    assert c.verdict == "machine-paced"


def test_two_families_with_fingerprint() -> None:
    (c,) = build_cases([f("MP-BURST", "192.0.2.1"), f("MP-UA-ARTEX", "192.0.2.1")])
    assert c.verdict == "machine-paced" and c.families == {"speed", "fingerprint"}


def test_two_weak_families_is_not_enough() -> None:
    (c,) = build_cases([f("MP-BURST", "192.0.2.1"), f("MP-RECORDS-HIGH", "192.0.2.1")])
    assert c.verdict == "low"


def test_ioc_does_not_count_as_a_family() -> None:
    (c,) = build_cases(
        [f("MP-IOC-IP", "192.0.2.1"), f("MP-BURST", "192.0.2.1"), f("MP-RECORDS-HIGH", "192.0.2.1")]
    )
    assert c.verdict == "low"


def test_single_high_is_review() -> None:
    (c,) = build_cases([f("MP-SEQ-ACCOUNTS", "192.0.2.1")])
    assert c.verdict == "review"


def test_principal_links_addresses() -> None:
    a = f("MP-SPRAY", "203.0.113.77")
    a.principals.add("jlee")
    b = f("MP-FRESH-CRED", "192.0.2.150")
    b.principals.add("jlee")
    other = f("MP-BURST", "198.51.100.9")
    cases = build_cases([a, b, other])
    assert len(cases) == 2
    joined = next(c for c in cases if "jlee" in c.principals)
    assert joined.srcs == {"203.0.113.77", "192.0.2.150"}


def test_case_ids_are_ordered_by_verdict() -> None:
    cases = build_cases(
        [
            f("MP-BURST", "192.0.2.9"),
            f("MP-SEQ-ACCOUNTS", "192.0.2.8"),
            f("MP-FAIL-MUTATE", "192.0.2.7"),
            f("MP-UA-ARTEX", "192.0.2.7"),
        ]
    )
    assert [c.verdict for c in cases] == ["machine-paced", "review", "low"]
    assert [c.id for c in cases] == ["case-001", "case-002", "case-003"]


def test_as_dict_roundtrip_fields() -> None:
    findings = scan([ev(i * 0.05, src="192.0.2.1", target="/a") for i in range(45)])
    (c,) = build_cases(findings)
    d = c.as_dict()
    assert d["codes"] == ["MP-BURST"] and d["verdict"] == "low"
