"""Throughput on a long synthetic stream: many copies of the example day, shifted in time."""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import time

from machinepace.detect import Hunt
from machinepace.ioc import load_iocs
from machinepace.model import parse_jsonl
from machinepace.synth import generate


def main() -> None:
    day = list(parse_jsonl(json.dumps(r) for r in generate()))
    day.sort(key=lambda e: e.ts)
    copies = 50
    hunt = Hunt(iocs=load_iocs())
    t0 = time.perf_counter()
    n = 0
    for k in range(copies):
        shift = dt.timedelta(days=k)
        for e in day:
            hunt.observe(dataclasses.replace(e, ts=e.ts + shift))
            n += 1
    secs = time.perf_counter() - t0
    print(f"{n} events in {secs:.2f} s ({n / secs:,.0f}/s), {len(hunt.findings)} findings")


if __name__ == "__main__":
    main()
