"""Command line: ``mpace scan``, ``bundle``, ``posture``, ``codes``, ``iocs``, ``synth``.

Exit codes: 0 nothing machine-paced, 1 at least one machine-paced case (or a
posture gap), 2 bad input.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path

from . import DISCLAIMER
from .bundle import bundle
from .cases import Case, build_cases
from .codes import CODES
from .config import load_config
from .detect import HuntConfig, scan
from .ioc import load_iocs
from .model import Event, InputError, parse_combined, parse_jsonl
from .posture import gaps, load_posture


def _read(path: str, fmt: str) -> Iterator[Event]:
    fh = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")  # noqa: SIM115
    try:
        reader = parse_combined if fmt == "combined" else parse_jsonl
        yield from reader(fh)
    finally:
        if fh is not sys.stdin:
            fh.close()


def _cases(args: argparse.Namespace) -> list[Case]:
    cfg = load_config(Path(args.config)) if args.config else HuntConfig()
    iocs = None if args.no_iocs else load_iocs()
    events: list[Event] = []
    for p in args.logs:
        events.extend(_read(p, args.format))
    return build_cases(scan(events, cfg, iocs))


def _print_case(c: Case) -> None:
    print(
        f"{c.id}  {c.verdict:<13} score {c.score:<3} {c.first.isoformat()} .. {c.last.isoformat()}"
        f"  families: {', '.join(sorted(c.families))}"
    )
    who = sorted(c.srcs)[:5] + sorted(c.principals)[:5]
    print(f"    actors: {', '.join(who) or '-'}")
    for f in sorted(c.findings, key=lambda x: (x.first, x.code)):
        ev = f.evidence[0] if f.evidence else ""
        print(f"    {f.first.strftime('%H:%M:%S.%f')[:-3]} {f.code:<17} x{f.count:<4} {ev[:150]}")


def cmd_scan(args: argparse.Namespace) -> int:
    cases = _cases(args)
    if args.json:
        for c in cases:
            print(json.dumps(c.as_dict(), sort_keys=True))
    else:
        for c in cases:
            if args.all or c.verdict != "low":
                _print_case(c)
        shown = sum(1 for c in cases if c.verdict == "machine-paced")
        print(f"\n{len(cases)} case(s), {shown} machine-paced. {DISCLAIMER}")
    return 1 if any(c.verdict == "machine-paced" for c in cases) else 0


def cmd_bundle(args: argparse.Namespace) -> int:
    cases = _cases(args)
    pick = (
        [c for c in cases if c.id == args.case]
        if args.case
        else [c for c in cases if c.verdict == "machine-paced"]
    )
    if args.case and not pick:
        raise InputError(f"no case {args.case}")
    for c in pick:
        print(json.dumps(bundle(c), indent=2, sort_keys=False))
    return 0


def cmd_posture(args: argparse.Namespace) -> int:
    missing = gaps(load_posture(Path(args.file)))
    for c in missing:
        helps = f"  (evidence meanwhile: {', '.join(c.codes)})" if c.codes else ""
        print(f"- [{c.area}] {c.id}: {c.quote}{helps}")
    print(f"\n{len(missing)} gap(s). Source: FBI PSA I-120526-PSA. {DISCLAIMER}")
    return 1 if missing else 0


def cmd_codes(_: argparse.Namespace) -> int:
    for c in CODES.values():
        print(f"{c.code:<17} {c.family:<12} {c.severity:<7} {c.title}")
        print(f"{'':<17} PSA: {c.quote}")
    return 0


def cmd_iocs(_: argparse.Namespace) -> int:
    lst = load_iocs()
    n = len(lst.addresses)
    print(f"{n} addresses (our count of the IPs on the page; the PSA gives no count)")
    print(f"from {lst.source}, {lst.url}")
    print(lst.caveat)
    return 0


def cmd_synth(args: argparse.Namespace) -> int:
    from .synth import write_jsonl

    n = write_jsonl(args.out, args.seed)
    print(f"wrote {n} synthetic events to {args.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mpace", description=f"Machine-paced intrusion hunt. {DISCLAIMER}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def logs(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("logs", nargs="+", help="log files, or - for stdin")
        sp.add_argument("--format", choices=("jsonl", "combined"), default="jsonl")
        sp.add_argument("--config", help="TOML file with a [hunt] table")
        sp.add_argument("--no-iocs", action="store_true", help="skip the PSA IP list")

    s = sub.add_parser("scan", help="hunt logs and print cases")
    logs(s)
    s.add_argument("--json", action="store_true")
    s.add_argument("--all", action="store_true", help="also print low cases")
    s.set_defaults(func=cmd_scan)
    b = sub.add_parser("bundle", help="evidence bundle in the PSA's reporting headings")
    logs(b)
    b.add_argument("--case", help="case id from scan; default every machine-paced case")
    b.set_defaults(func=cmd_bundle)
    q = sub.add_parser("posture", help="PSA recommendations not yet in place")
    q.add_argument("file")
    q.set_defaults(func=cmd_posture)
    sub.add_parser("codes", help="list finding codes").set_defaults(func=cmd_codes)
    sub.add_parser("iocs", help="describe the bundled PSA IP list").set_defaults(func=cmd_iocs)
    y = sub.add_parser("synth", help="write the synthetic example day as JSONL")
    y.add_argument("out")
    y.add_argument("--seed", type=int, default=7)
    y.set_defaults(func=cmd_synth)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rc: int = args.func(args)
    except (InputError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return rc
