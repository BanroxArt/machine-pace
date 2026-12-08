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
