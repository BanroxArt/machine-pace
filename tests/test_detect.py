from __future__ import annotations

import pytest

from machinepace.detect import Hunt, HuntConfig, scan
from machinepace.ioc import load_iocs
from machinepace.model import Event

from .conftest import ev

A = "198.51.100.23"
B = "203.0.113.77"
C = "192.0.2.150"


def codes(events: list[Event], cfg: HuntConfig | None = None, iocs: bool = False) -> set[str]:
    return {f.code for f in scan(events, cfg, load_iocs() if iocs else None)}


def test_artex_and_friendly_user_agents() -> None:
    got = codes(
        [
            ev(0, src=A, ua="artex-auth-pentest", target="/", status=401),
            ev(1, src=B, ua="Mozilla/5.0 (compatible; security-scan; authorized)", target="/"),
            ev(2, src=C, ua="Mozilla/5.0 Cartexa/1.0", target="/"),
        ]
    )
    assert got == {"MP-UA-ARTEX", "MP-UA-FRIENDLY"}


def test_allowed_scanner_is_skipped() -> None:
    cfg = HuntConfig(allowed_scanner_srcs=(B,))
    assert (
        codes(
            [
                ev(i * 0.1, src=B, ua="Pentest/1 (authorized)", target=f"/p/{i}", status=404)
                for i in range(60)
            ],
            cfg,
        )
        == set()
    )


def test_ua_domain() -> None:
    cfg = HuntConfig(own_domains=("bank-portal.example.net",))
    assert "MP-UA-DOMAIN" in codes([ev(0, src=A, ua="scan for BANK-PORTAL.example.net", target="/")], cfg)


def test_ua_switch_needs_failures() -> None:
    uas = ["ua-one/1", "ua-two/2", "ua-three/3"]
    quiet = [ev(i * 20, src=A, ua=uas[i % 3], target="/", status=200) for i in range(9)]
    assert "MP-UA-SWITCH" not in codes(quiet)
    noisy = [ev(i * 20, src=A, ua=uas[i % 3], target=f"/x{i}", status=404) for i in range(9)]
    assert "MP-UA-SWITCH" in codes(noisy)


def test_burst_and_human_pace() -> None:
    fast = [ev(i * 0.05, src=A, target="/a", status=200) for i in range(50)]
    assert "MP-BURST" in codes(fast)
    human = [ev(i * 3.0, src=A, target="/a", status=200) for i in range(200)]
    assert "MP-BURST" not in codes(human)


def test_fanout_counts_templates_not_ids() -> None:
    walk = [ev(i * 0.5, src=A, target=f"/api/v1/customers/{i}", status=200) for i in range(30)]
    assert "MP-API-FANOUT" not in codes(walk)
    spread = [ev(i * 0.5, src=A, target=f"/api/v1/thing{i}", status=404) for i in range(15)]
    assert "MP-API-FANOUT" in codes(spread)


def _mutating(gap: float, n: int = 8) -> list[Event]:
    out = []
    for i in range(n):
        out.append(
            ev(
                i * gap,
                src=A,
                method="GET",
                target=f"/api/v2/accounts?limit={500 - i}&f=x",
                status=400,
                line=i + 1,
            )
        )
    return out


def test_fail_mutate_and_think_time_fast() -> None:
    got = codes(_mutating(0.3))
    assert {"MP-FAIL-MUTATE", "MP-THINK-TIME"} <= got


def test_person_editing_slowly_has_no_think_time() -> None:
    got = codes(_mutating(8.0))
    assert "MP-THINK-TIME" not in got
    # The edits still form a run: iteration is visible even at human pace.
    assert "MP-FAIL-MUTATE" in got


def test_identical_retries_are_not_decisions() -> None:
    retries = [
        ev(i * 0.2, src=A, method="GET", target="/api/v2/accounts?limit=500", status=503) for i in range(20)
    ]
    got = codes(retries)
    assert "MP-THINK-TIME" not in got and "MP-FAIL-MUTATE" not in got


def test_success_breaks_a_mutation_run() -> None:
    evs = _mutating(0.3, 4)
    evs.append(ev(1.3, src=A, target="/ok", status=200))
    evs += [
        ev(1.5 + i * 0.3, src=A, target=f"/api/v2/accounts?limit={400 - i}&f=x", status=400) for i in range(3)
    ]
    assert "MP-FAIL-MUTATE" not in codes(evs)


def test_mutation_evidence_says_what_changed() -> None:
    (f,) = [f for f in scan(_mutating(0.3)) if f.code == "MP-FAIL-MUTATE"]
    assert "limit '" in f.evidence[0] and f.count >= 1 and f.lines


def test_duplicate_sessions_and_conflicting_writes() -> None:
    evs = [
        ev(0.0, src=C, principal="jlee", session="s1", method="GET", target="/export"),
        ev(0.2, src=C, principal="jlee", session="s2", method="GET", target="/export"),
        ev(1.0, src=C, principal="jlee", session="s1", method="PUT", target="/profile/jlee", body_hash="aa"),
        ev(1.1, src=C, principal="jlee", session="s2", method="PUT", target="/profile/jlee", body_hash="bb"),
    ]
    found = [f for f in scan(evs) if f.code == "MP-DUP-SUBAGENT"]
    assert len(found) == 1 and found[0].count == 2
    assert any("overwritten" in x for x in found[0].evidence)


def test_same_session_repeat_is_not_duplicate() -> None:
    evs = [ev(i * 0.1, src=C, principal="p", session="s1", method="GET", target="/export") for i in range(5)]
    assert "MP-DUP-SUBAGENT" not in codes(evs)


def test_sequential_accounts() -> None:
    fast = [ev(i * 1.2, kind="account_create", src=C, name=f"svc-sync-{i:02d}") for i in range(1, 5)]
    assert "MP-SEQ-ACCOUNTS" in codes(fast)
    slow = [ev(i * 120, kind="account_create", src=C, name=f"batch-worker-{i:02d}") for i in range(1, 5)]
    assert "MP-SEQ-ACCOUNTS" not in codes(slow)
    unrelated = [ev(i, kind="account_create", src=C, name=n) for i, n in enumerate(["ann7", "bob3", "cy9"])]
    assert "MP-SEQ-ACCOUNTS" not in codes(unrelated)


def test_sequential_lookup_and_records() -> None:
    walk = [
        ev(
            i * 0.2,
            src=C,
            principal="jlee",
            session="s1",
            method="GET",
            target=f"/c/{40001 + 2 * i}",
            records=60,
        )
        for i in range(10)
    ]
    assert {"MP-SEQ-LOOKUP", "MP-RECORDS-HIGH"} <= codes(walk)
    shuffled_ids = [7, 3, 9, 1, 12, 5, 30, 2, 18, 11]
    rand = [
        ev(i * 0.2, src=C, session="s1", method="GET", target=f"/c/{n}") for i, n in enumerate(shuffled_ids)
    ]
    assert "MP-SEQ-LOOKUP" not in codes(rand)


def test_storage_probe() -> None:
    fast = [
        ev(0.0, kind="storage", principal="p", op="put", target="k/probe"),
        ev(0.4, kind="storage", principal="p", op="delete", target="k/probe"),
    ]
    assert codes(fast) == {"MP-STORAGE-PROBE"}
    slow = [
        ev(0.0, kind="storage", principal="p", op="put", target="k/probe"),
        ev(5.0, kind="storage", principal="p", op="delete", target="k/probe"),
    ]
    assert codes(slow) == set()


def test_dryrun_needs_several_resource_types() -> None:
    two = [
        ev(
            i,
            kind="cloud",
            principal="p",
            target="RunInstances",
            resource_type=t,
            error="Client.DryRunOperation",
            ok=False,
        )
        for i, t in enumerate(["ec2", "ec2", "rds"])
    ]
    assert codes(two) == set()
    three = [*two, ev(5, kind="cloud", principal="p", op="validate", resource_type="lambda")]
    assert codes(three) == {"MP-CLOUD-DRYRUN"}


def test_mass_notify_only_when_configured() -> None:
    evs = [
        ev(i, src=C, principal="app", method="POST", target="/api/v1/notify/email", records=300)
        for i in range(5)
    ]
    assert "MP-MASS-NOTIFY" not in codes(evs)
    assert "MP-MASS-NOTIFY" in codes(evs, HuntConfig(notify_targets=("/api/v1/notify",)))


def _spray(success_src: str = B) -> list[Event]:
    evs = [ev(i * 5.0, kind="auth", src=B, principal=f"user{i}", ok=False) for i in range(9)]
    evs.append(ev(50.0, kind="auth", src=success_src, principal="jlee", ok=True))
    return evs


def test_spray_then_fresh_credential_from_new_address() -> None:
    evs = [*_spray(), ev(80.0, src=C, principal="jlee", target="/api/v1/payees", status=200)]
    found = {f.code: f for f in scan(evs)}
    assert "MP-SPRAY" in found and "MP-FRESH-CRED" in found
    assert any("validated" in x for x in found["MP-SPRAY"].evidence)
    assert found["MP-FRESH-CRED"].actor == "principal:jlee"


def test_fresh_credential_window_expires() -> None:
    evs = [*_spray(), ev(50.0 + 3600, src=C, principal="jlee", target="/api/v1/payees", status=200)]
    assert "MP-FRESH-CRED" not in codes(evs)


def test_one_user_mistyping_is_not_spray() -> None:
    evs = [ev(i * 6, kind="auth", src=B, principal="member60", ok=i == 2) for i in range(3)]
    assert codes(evs) == set()


def test_idp_change() -> None:
    assert codes([ev(0, kind="audit", principal="p", op="add_credential", target="app:x")]) == {
        "MP-IDP-CHANGE"
    }
    assert codes([ev(0, kind="audit", principal="p", op="read", target="app:x")]) == set()


@pytest.mark.parametrize(
    ("host", "path", "hit"),
    [
        ("api.openai.com", "/v1/chat/completions", True),
        ("eastus.openai.azure.com", "/openai/deployments/x/chat/completions", True),
        ("llm-gw.example.net", "/v1/messages", True),
        ("llm-gw.example.net", "/v1beta/models/gemini-x:generateContent", True),
        ("files.example.net", "/v1/chat/history", False),
        ("cdn.example.net", "/assets/app.js", False),
    ],
)
def test_llm_egress(host: str, path: str, hit: bool) -> None:
    got = codes([ev(0, kind="egress", src="192.0.2.10", host=host, target=path, method="POST")])
    assert ("MP-LLM-EGRESS" in got) is hit
    allowed = HuntConfig(llm_allowed_srcs=("192.0.2.10",))
    assert codes([ev(0, kind="egress", src="192.0.2.10", host=host, target=path)], allowed) == set()


def test_ioc_match_is_low_and_says_window() -> None:
    lst = load_iocs()
    ip = sorted(str(a) for a in lst.addresses)[0]
    (f,) = scan([ev(0, src=ip, target="/", status=200)], None, lst)
    assert f.code == "MP-IOC-IP" and f.severity == "low"
    assert "inside" in f.evidence[0] and "vet before blocking" in f.evidence[0]


def test_ioc_list_matches_psa_count() -> None:
    lst = load_iocs()
    assert len(lst.addresses) == 102
    assert lst.url == "https://www.ic3.gov/PSA/2026/PSA261205"
    assert "vet IOCs prior to taking action" in lst.caveat


def test_observe_requires_time_order() -> None:
    h = Hunt()
    h.observe(ev(5, src=A, target="/"))
    with pytest.raises(ValueError, match="time order"):
        h.observe(ev(1, src=A, target="/"))


def test_episodes_merge_and_split() -> None:
    first = [ev(i * 0.05, src=A, target="/a") for i in range(45)]
    later = [ev(5000 + i * 0.05, src=A, target="/a") for i in range(45)]
    bursts = [f for f in scan(first + later) if f.code == "MP-BURST"]
    assert len(bursts) == 2
    assert all(f.first <= f.last for f in bursts)
    assert all(len(f.evidence) <= 8 for f in bursts)


def test_state_stays_flat_on_a_long_stream() -> None:
    h = Hunt()
    sizes = []
    for i in range(20_000):
        h.observe(
            ev(
                i * 1.0,
                src=f"192.0.2.{i % 250}",
                principal=f"p{i}",
                session=f"s{i}",
                method="PUT",
                target=f"/r/{i}",
                body_hash="x",
                status=404 if i % 3 else 200,
            )
        )
        if i % 5000 == 4999:
            sizes.append(h.state_size())
    # Every key is new, so without the sweep state would grow with the stream.
    assert max(sizes[1:]) <= sizes[0] * 1.5
