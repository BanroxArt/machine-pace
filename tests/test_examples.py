from __future__ import annotations

import json
from pathlib import Path

from machinepace.cases import build_cases
from machinepace.config import load_config
from machinepace.detect import scan
from machinepace.ioc import load_iocs
from machinepace.model import parse_jsonl
from machinepace.synth import BROWSER, RECON_SRC, SCANNER, SPRAY_SRC, USE_SRC, VICTIM, generate

EX = Path(__file__).resolve().parents[1] / "examples"


def _cases():  # type: ignore[no-untyped-def]
    events = list(parse_jsonl((EX / "day.jsonl").read_text("utf-8").splitlines()))
    return build_cases(scan(events, load_config(EX / "hunt.toml"), load_iocs()))


def test_example_file_is_the_generator_output() -> None:
    rows = [json.dumps(r, sort_keys=True) for r in generate()]
    assert (EX / "day.jsonl").read_text("utf-8").splitlines() == rows


def test_two_machine_paced_cases_and_their_actors() -> None:
    cases = _cases()
    paced = [c for c in cases if c.verdict == "machine-paced"]
    assert len(paced) == 2
    spray_case = next(c for c in paced if VICTIM in c.principals)
    assert {SPRAY_SRC, USE_SRC} <= spray_case.srcs
    assert {
        "MP-SPRAY",
        "MP-FRESH-CRED",
        "MP-SEQ-LOOKUP",
        "MP-DUP-SUBAGENT",
        "MP-SEQ-ACCOUNTS",
        "MP-STORAGE-PROBE",
        "MP-CLOUD-DRYRUN",
        "MP-IDP-CHANGE",
    } <= {f.code for f in spray_case.findings}
    recon = next(c for c in paced if RECON_SRC in c.srcs)
    assert {"MP-FAIL-MUTATE", "MP-THINK-TIME", "MP-UA-ARTEX", "MP-UA-FRIENDLY", "MP-API-FANOUT"} <= {
        f.code for f in recon.findings
    }


def test_benign_traffic_stays_quiet() -> None:
    noisy = {s for c in _cases() if c.verdict != "low" for s in c.srcs}
    benign = {"192.0.2.5", "192.0.2.60", SCANNER} | {f"192.0.2.{20 + u}" for u in range(12)}
    assert not noisy & benign
    assert BROWSER  # imported for the generator contract


def test_llm_egress_is_its_own_low_case() -> None:
    low = [c for c in _cases() if c.verdict == "low"]
    assert any({f.code for f in c.findings} == {"MP-LLM-EGRESS"} for c in low)
