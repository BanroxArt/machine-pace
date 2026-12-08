from __future__ import annotations

import json
from pathlib import Path

import pytest

from machinepace.cli import main

EX = Path(__file__).resolve().parents[1] / "examples"
DAY = str(EX / "day.jsonl")
CFG = str(EX / "hunt.toml")


def test_scan_exit_and_text(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", DAY, "--config", CFG]) == 1
    out = capsys.readouterr().out
    assert "machine-paced" in out and "MP-THINK-TIME" in out and "not legal advice" in out
    assert "MP-LLM-EGRESS" not in out  # low cases are hidden without --all


def test_scan_json(capsys: pytest.CaptureFixture[str]) -> None:
    main(["scan", DAY, "--config", CFG, "--json"])
    rows = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert [r["verdict"] for r in rows].count("machine-paced") == 2
    assert all(r["findings"][0]["source"].startswith("FBI PSA I-120526-PSA") for r in rows)


def test_scan_quiet_log_exits_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "q.jsonl"
    p.write_text('{"ts": "2026-12-07T14:00:00Z", "src": "192.0.2.1", "target": "/", "status": 200}\n')
    assert main(["scan", str(p), "--no-iocs"]) == 0
    capsys.readouterr()


def test_bad_input_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "bad.jsonl"
    p.write_text('{"ts": "2026-12-07T14:00:00"}\n')
    assert main(["scan", str(p)]) == 2
    assert "no zone" in capsys.readouterr().err
    c = tmp_path / "c.toml"
    c.write_text("[hunt]\nburst_count = 0\n")
    assert main(["scan", DAY, "--config", str(c)]) == 2
    c.write_text("[hunt]\nnot_a_setting = 1\n")
    assert main(["scan", DAY, "--config", str(c)]) == 2
    capsys.readouterr()


def test_bundle_headings(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["bundle", DAY, "--config", CFG, "--case", "case-002"]) == 0
    b = json.loads(capsys.readouterr().out)
    heads = [s["heading"] for s in b["sections"]]
    assert heads[0] == "Infrastructure Artifacts" and heads[-1] == "Loss and Impact Information"
    assert len(heads) == 8
    attack = next(s for s in b["sections"] if s["heading"] == "Attack Characteristics")
    assert any(e["code"] == "MP-FAIL-MUTATE" for e in attack["evidence"])
    infra = b["sections"][0]
    assert "not_in_these_logs" in infra
    assert main(["bundle", DAY, "--case", "case-999"]) == 2
    capsys.readouterr()


def test_posture(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["posture", str(EX / "posture.toml")]) == 1
    out = capsys.readouterr().out
    assert "sequential-lookup-alert" in out and "MP-SEQ-LOOKUP" in out
    assert "internet-asset-inventory" not in out


def test_posture_rejects_unknown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "p.toml"
    p.write_text("[controls]\nmade-up = true\n")
    assert main(["posture", str(p)]) == 2
    capsys.readouterr()


def test_codes_iocs_synth(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["codes"]) == 0
    assert "MP-FRESH-CRED" in capsys.readouterr().out
    assert main(["iocs"]) == 0
    assert "102 addresses" in capsys.readouterr().out
    out = tmp_path / "d.jsonl"
    assert main(["synth", str(out)]) == 0
    assert out.read_text() == (EX / "day.jsonl").read_text()
    capsys.readouterr()


def test_combined_format(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    lines = []
    for i in range(8):
        sec = f"{i // 3:02d}"
        lines.append(
            f"198.51.100.23 - - [07/Dec/2026:14:25:{sec} +0000] "
            f'"GET /api/v2/a?limit={500 - i} HTTP/1.1" 400 10 "-" "x/1"'
        )
    p = tmp_path / "access.log"
    p.write_text("\n".join(lines) + "\n")
    assert main(["scan", str(p), "--format", "combined", "--json", "--no-iocs"]) in (0, 1)
    out = capsys.readouterr().out
    assert "MP-FAIL-MUTATE" in out
