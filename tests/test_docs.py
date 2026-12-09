from __future__ import annotations

import re
from pathlib import Path

from machinepace.bundle import HEADINGS
from machinepace.codes import CODES
from machinepace.posture import CONTROLS

ROOT = Path(__file__).resolve().parents[1]


def _fold(s: str) -> str:
    return re.sub(r"\s+", " ", s)


EXCERPTS = _fold((ROOT / "docs" / "psa-excerpts.md").read_text("utf-8"))


def test_every_code_documented() -> None:
    codes_md = (ROOT / "docs" / "codes.md").read_text("utf-8")
    readme = (ROOT / "README.md").read_text("utf-8")
    llms = (ROOT / "llms.txt").read_text("utf-8")
    for c in CODES:
        assert f"## {c}" in codes_md, c
        assert c in readme, c
        assert c in llms, c
    documented = set(re.findall(r"^## (MP-[A-Z0-9-]+)$", codes_md, re.M))
    assert documented == set(CODES)


def test_every_quote_is_in_the_excerpts() -> None:
    quotes = [c.quote for c in CODES.values()] + [c.quote for c in CONTROLS] + [q for _, q, _ in HEADINGS]
    for q in quotes:
        assert _fold(q) in EXCERPTS, q[:60]


def test_codes_md_quotes_match_codes_py() -> None:
    codes_md = _fold((ROOT / "docs" / "codes.md").read_text("utf-8"))
    for c in CODES.values():
        assert _fold(f'PSA: "{c.quote}"') in codes_md, c.code


def test_bundle_headings_point_at_known_codes() -> None:
    for _, _, codes in HEADINGS:
        assert set(codes) <= set(CODES)
    for c in CONTROLS:
        assert set(c.codes) <= set(CODES)


def test_attribution_and_disclaimer() -> None:
    for name in ("README.md", "llms.txt"):
        text = (ROOT / name).read_text("utf-8")
        assert "Built and maintained by Art Akopian, CEO of [Banrox](https://banrox.com)." in text
        assert "Engineering checklist, not legal advice." in text
    assert "not legal advice" in (ROOT / "SKILL.md").read_text("utf-8")


def test_wording_follows_the_psa() -> None:
    readme = _fold((ROOT / "README.md").read_text("utf-8"))
    codes_md = _fold((ROOT / "docs" / "codes.md").read_text("utf-8"))
    # The case rule is stated exactly.
    assert (
        "at least three families agree, or when two families agree and one of them is fingerprint" in readme
    )
    # The 102 is our count, the 1-second window is the tool's default, and banks are not named by the PSA.
    assert "the FBI gives no count" in readme
    assert "the tool's own default" in readme or "the tool's default" in readme
    assert "does not name banks or lenders" in readme
    assert "every bank and lender" not in readme
    # Accounts within seconds and sequential numbering are two PSA items; credentials use the PSA's term.
    assert "sequential numerical markers across multiple names" in codes_md
    assert "newly discovered credentials" in readme
    # Sub-second timing belongs to the storage test only.
    assert "no timing" in codes_md and "only this write/delete test has sub-second timing" in codes_md
