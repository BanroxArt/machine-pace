"""Streaming detectors for the behaviours in FBI PSA I-120526-PSA.

:class:`Hunt` takes one event at a time in timestamp order and keeps only
the state its rules need: sliding windows per source, per principal and per
session, pruned as time moves. ``scan`` sorts a batch and replays it, so the
same rules can run over an exported log or sit on a live stream.

Each rule answers a narrow question and attaches the evidence a responder
needs to check it by hand: the lines, the timing, and for rewritten requests
what was changed between attempts. Rules fire on behaviour, not on
addresses; the PSA's IP list is matched separately and weighted lowest.
"""

from __future__ import annotations

import datetime as dt
import itertools
import re
import statistics
from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, TypeVar

from .codes import CODES
from .ioc import IocList
from .model import Event
from .textdiff import describe_change, name_stem, numeric_slot, relative_distance, template

DEFAULT_LLM_HOSTS = (
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "api.x.ai",
    "api.mistral.ai",
    "api.deepseek.com",
    "openrouter.ai",
    "api.groq.com",
    "api.together.xyz",
    "api.cohere.com",
    "openai.azure.com",
)
# Paths of OpenAI-, Anthropic- and Gemini-compatible APIs. Gateways such as
# CLIProxyAPI and New API expose the same paths on whatever host runs them,
# so an unknown host answering these paths is the signal.
LLM_PATH = re.compile(
    r"^/(?:v1/(?:chat/completions|completions|responses|messages|embeddings|models)"
    r"|v1beta/models/[^/]+:(?:generateContent|streamGenerateContent))(?:$|[/?])"
)
DEFAULT_UA_KEYWORDS = re.compile(r"(?i)(?<![a-z])(authori[sz]ed|security[-_ .]?scan|pen[-_ .]?test)")
ARTEX_UA = re.compile(r"(?i)(?<![a-z])artex(?![a-z])")
DRYRUN_ERRORS = ("dryrunoperation",)
DRYRUN_OPS = frozenset({"validate", "whatif", "what-if", "dryrun", "dry-run"})
IDP_ACTIONS = frozenset(
    {
        "add_credential",
        "add_service_principal",
        "add_application",
        "add_owner",
        "assign_app_role",
        "consent_grant",
        "assign_privileged_role",
        "change_user",
        "change_group",
        "change_auth_method",
        "change_conditional_access",
        "add_ssh_key",
    }
)
WRITE_METHODS = frozenset({"PUT", "PATCH", "DELETE", "POST"})
_T = TypeVar("_T", bound=tuple[Any, ...])
MAX_EVIDENCE = 8
MAX_LINES = 50


@dataclass(frozen=True, slots=True)
class HuntConfig:
    """Thresholds. Every default is the tool's own, not a PSA figure; tune them on your own baseline."""

    burst_window_s: float = 10.0
    burst_count: int = 40
    fanout_window_s: float = 30.0
    fanout_endpoints: int = 12
    think_samples: int = 6
    think_median_s: float = 1.0
    mutate_window_s: float = 120.0
    mutate_min_run: int = 5
    mutate_max_ratio: float = 0.34
    dup_window_s: float = 2.0
    seq_accounts_window_s: float = 60.0
    seq_accounts_min: int = 3
    seq_lookup_min: int = 8
    seq_lookup_max_step: int = 10
    records_window_s: float = 3600.0
    records_ceiling: int = 500
    storage_probe_s: float = 1.0
    dryrun_window_s: float = 300.0
    dryrun_min_types: int = 3
    notify_targets: tuple[str, ...] = ()
    notify_window_s: float = 600.0
    notify_ceiling: int = 1000
    spray_window_s: float = 1800.0
    spray_min_accounts: int = 8
    fresh_window_s: float = 600.0
    fresh_min_endpoints: int = 8
    ua_switch_window_s: float = 600.0
    ua_switch_min: int = 3
    ua_switch_min_failures: int = 5
    own_domains: tuple[str, ...] = ()
    allowed_scanner_srcs: tuple[str, ...] = ()
    llm_hosts: tuple[str, ...] = DEFAULT_LLM_HOSTS
    llm_allowed_srcs: tuple[str, ...] = ()
    episode_gap_s: float = 900.0


@dataclass(slots=True)
class Finding:
    code: str
    actor: str
    first: dt.datetime
    last: dt.datetime
    count: int = 1
    srcs: set[str] = field(default_factory=set)
    principals: set[str] = field(default_factory=set)
    evidence: list[str] = field(default_factory=list)
    lines: list[int] = field(default_factory=list)

    @property
    def severity(self) -> str:
        return CODES[self.code].severity

    @property
    def family(self) -> str:
        return CODES[self.code].family

    def as_dict(self) -> dict[str, object]:
        c = CODES[self.code]
        return {
            "code": self.code,
            "title": c.title,
            "family": c.family,
            "severity": c.severity,
            "actor": self.actor,
            "first": self.first.isoformat(),
            "last": self.last.isoformat(),
            "count": self.count,
            "srcs": sorted(self.srcs),
            "principals": sorted(self.principals),
            "evidence": list(self.evidence),
            "lines": list(self.lines),
            "source": c.source,
        }


def _secs(a: dt.datetime, b: dt.datetime) -> float:
    return (b - a).total_seconds()


@dataclass(slots=True)
class _FailState:
    last_fail: Event | None = None
    run: list[Event] = field(default_factory=list)
    gaps: deque[tuple[float, bool]] = field(default_factory=lambda: deque(maxlen=64))


@dataclass(slots=True)
class _LookupRun:
    last: int
    step: int
    length: int
    first: Event
    lines: list[int]


class Hunt:
    """Feed events in time order with :meth:`observe`; read :attr:`findings`."""

    def __init__(self, config: HuntConfig | None = None, iocs: IocList | None = None) -> None:
        self.cfg = config or HuntConfig()
        self.iocs = iocs
        self.findings: list[Finding] = []
        self._open: dict[tuple[str, str], Finding] = {}
        self._last_ts: dt.datetime | None = None
        self._last_sweep: dt.datetime | None = None
        self._n = 0
        self._req: dict[str, deque[Event]] = {}
        self._fan: dict[str, deque[tuple[dt.datetime, str]]] = {}
        self._fail: dict[str, _FailState] = {}
        self._dup: dict[tuple[str, str, str, str], deque[tuple[dt.datetime, str, int]]] = {}
        self._writes: dict[tuple[str, str], deque[tuple[dt.datetime, str, str, int]]] = {}
        self._accounts: dict[str, deque[tuple[dt.datetime, int, Event]]] = {}
        self._lookups: dict[tuple[str, str], _LookupRun] = {}
        self._records: dict[str, deque[tuple[dt.datetime, int]]] = {}
        self._puts: dict[tuple[str, str], Event] = {}
        self._dryrun: dict[str, deque[tuple[dt.datetime, str, int]]] = {}
        self._notify: dict[str, deque[tuple[dt.datetime, int, int]]] = {}
        self._spray: dict[str, deque[tuple[dt.datetime, str, int]]] = {}
        self._validated: dict[str, tuple[dt.datetime, str]] = {}
        self._fresh_fan: dict[str, deque[tuple[dt.datetime, str]]] = {}
        self._ua: dict[str, deque[tuple[dt.datetime, str, bool]]] = {}
        self._scanners = frozenset(self.cfg.allowed_scanner_srcs)
        self._llm_ok = frozenset(self.cfg.llm_allowed_srcs)
        self._domains = tuple(d.casefold() for d in self.cfg.own_domains if d)

    # -- plumbing -----------------------------------------------------------

    def _emit(
        self,
        code: str,
        e: Event,
        evidence: str,
        lines: Iterable[int] = (),
        first: dt.datetime | None = None,
        actor: str | None = None,
        always: bool = False,
    ) -> None:
        key = actor or (f"src:{e.src}" if e.src else e.actor())
        start = first or e.ts
        f = self._open.get((code, key))
        if f is not None and _secs(f.last, start) <= self.cfg.episode_gap_s:
            f.last = max(f.last, e.ts)
            f.first = min(f.first, start)
            f.count += 1
        else:
            f = Finding(code, key, start, e.ts)
            self._open[(code, key)] = f
            self.findings.append(f)
        if e.src:
            f.srcs.add(e.src)
        if e.principal:
            f.principals.add(e.principal)
        # Evidence at the 1st, 2nd, 4th, 8th... firing of an episode: enough to
        # show how it grew without a line per event.
        # ``always`` is for evidence that changes the meaning of the finding.
        milestone = always or (f.count & (f.count - 1)) == 0
        if evidence and milestone and len(f.evidence) < MAX_EVIDENCE and evidence not in f.evidence:
            f.evidence.append(evidence)
        for ln in (*lines, e.line):
            if ln and ln not in f.lines and len(f.lines) < MAX_LINES:
                f.lines.append(ln)

    def observe(self, e: Event) -> None:
        if self._last_ts is not None and e.ts < self._last_ts:
            raise ValueError(f"line {e.line}: events must be in time order (use scan() for a batch)")
        self._last_ts = e.ts
        self._n += 1
        if self._last_sweep is None:
            self._last_sweep = e.ts
        elif self._n % 50_000 == 0 or _secs(self._last_sweep, e.ts) >= 3600:
            self._sweep(e.ts)
        self._check_ua(e)
        self._check_ioc(e)
        if e.kind == "http":
            self._check_rate(e)
            self._check_failures(e)
            self._check_dups(e)
            self._check_lookup(e)
            self._check_records(e)
            self._check_notify(e)
            self._check_fresh(e)
        elif e.kind == "auth":
            self._check_failures(e)
            self._check_spray(e)
            self._check_fresh(e)
        elif e.kind == "account_create":
            self._check_accounts(e)
        elif e.kind == "storage":
            self._check_storage(e)
        elif e.kind == "cloud":
            self._check_dryrun(e)
            self._check_notify(e)
            self._check_fresh(e)
        elif e.kind == "egress":
            self._check_llm(e)
        elif e.kind == "audit":
            self._check_idp(e)

    def _sweep(self, now: dt.datetime) -> None:
        """Drop per-key state that no window can reach any more.

        Called every 50,000 events and at least once per hour of log time, so
        memory follows the number of active keys, not the length of the log.
        """
        self._last_sweep = now
        horizon = max(
            self.cfg.spray_window_s,
            self.cfg.records_window_s,
            self.cfg.fresh_window_s,
            self.cfg.episode_gap_s,
            self.cfg.ua_switch_window_s,
            self.cfg.mutate_window_s,
        )
        cutoff = now - dt.timedelta(seconds=horizon)

        def live(q: deque[Any]) -> bool:
            if not q:
                return False
            last = q[-1]
            ts = last.ts if isinstance(last, Event) else last[0]
            return bool(ts >= cutoff)

        self._req = {k: v for k, v in self._req.items() if live(v)}
        self._fan = {k: v for k, v in self._fan.items() if live(v)}
        self._dup = {k: v for k, v in self._dup.items() if live(v)}
        self._writes = {k: v for k, v in self._writes.items() if live(v)}
        self._accounts = {k: v for k, v in self._accounts.items() if live(v)}
        self._records = {k: v for k, v in self._records.items() if live(v)}
        self._dryrun = {k: v for k, v in self._dryrun.items() if live(v)}
        self._notify = {k: v for k, v in self._notify.items() if live(v)}
        self._spray = {k: v for k, v in self._spray.items() if live(v)}
        self._ua = {k: v for k, v in self._ua.items() if live(v)}
        self._fail = {
            k: v
            for k, v in self._fail.items()
            if (v.last_fail is not None and v.last_fail.ts >= cutoff) or v.run
        }
        self._puts = {k: v for k, v in self._puts.items() if v.ts >= cutoff}
        self._lookups = {k: v for k, v in self._lookups.items() if v.first.ts >= cutoff}
        self._validated = {k: v for k, v in self._validated.items() if v[0] >= cutoff}
        self._fresh_fan = {k: v for k, v in self._fresh_fan.items() if k in self._validated}
        self._open = {k: v for k, v in self._open.items() if v.last >= cutoff}

    def state_size(self) -> int:
        """Number of per-key entries held, for tests and monitoring."""
        maps: tuple[dict[Any, Any], ...] = (
            self._req,
            self._fan,
            self._fail,
            self._dup,
            self._writes,
            self._accounts,
            self._lookups,
            self._records,
            self._puts,
            self._dryrun,
            self._notify,
            self._spray,
            self._validated,
            self._fresh_fan,
            self._ua,
            self._open,
        )
        return sum(len(m) for m in maps)

    # -- fingerprints -------------------------------------------------------

    def _check_ua(self, e: Event) -> None:
        if not e.ua or e.src in self._scanners:
            return
        if ARTEX_UA.search(e.ua):
            self._emit("MP-UA-ARTEX", e, f"ua {e.ua[:120]!r}")
        elif DEFAULT_UA_KEYWORDS.search(e.ua):
            self._emit("MP-UA-FRIENDLY", e, f"ua {e.ua[:120]!r}")
        low = e.ua.casefold()
        for d in self._domains:
            if d in low:
                self._emit("MP-UA-DOMAIN", e, f"ua {e.ua[:120]!r} contains {d}")
                break
        if not e.src:
            return
        q = self._ua.setdefault(e.src, deque())
        q.append((e.ts, e.ua, e.failed))
        _trim(q, e.ts, self.cfg.ua_switch_window_s)
        uas = {u for _, u, _ in q}
        fails = sum(1 for _, _, f in q if f)
        if len(uas) >= self.cfg.ua_switch_min and fails >= self.cfg.ua_switch_min_failures:
            shown = ", ".join(repr(u[:40]) for u in sorted(uas)[:4])
            self._emit("MP-UA-SWITCH", e, f"{len(uas)} user agents and {fails} failures in window: {shown}")

    def _check_ioc(self, e: Event) -> None:
        if self.iocs is None or not self.iocs.match(e.src):
            return
        where = "inside" if self.iocs.in_window(e.ts) else "outside"
        self._emit(
            "MP-IOC-IP",
            e,
            f"{e.src} on {self.iocs.source} list, {where} the PSA's activity window; vet before blocking",
        )

    # -- speed --------------------------------------------------------------

    def _check_rate(self, e: Event) -> None:
        key = e.src or e.actor()
        if e.src in self._scanners:
            return
        q = self._req.setdefault(key, deque())
        q.append(e)
        _trim_events(q, e.ts, self.cfg.burst_window_s)
        if len(q) >= self.cfg.burst_count:
            span = max(_secs(q[0].ts, e.ts), 1e-3)
            self._emit(
                "MP-BURST",
                e,
                f"{len(q)} requests in {span:.1f} s ({len(q) / span:.0f}/s)",
                (x.line for x in list(q)[:5]),
                first=q[0].ts,
            )
        f = self._fan.setdefault(key, deque())
        f.append((e.ts, f"{e.method} {template(e.target)}"))
        _trim(f, e.ts, self.cfg.fanout_window_s)
        distinct = {t for _, t in f}
        if len(distinct) >= self.cfg.fanout_endpoints:
            unauth = sum(1 for x in q if x.status in (401, 403))
            self._emit(
                "MP-API-FANOUT",
                e,
                f"{len(distinct)} distinct endpoints in {self.cfg.fanout_window_s:.0f} s"
                + (f", {unauth} answered 401/403" if unauth else ""),
                first=f[0][0],
            )

    # -- iteration ----------------------------------------------------------

    def _check_failures(self, e: Event) -> None:
        key = e.src or e.actor()
        if e.src in self._scanners:
            return
        st = self._fail.setdefault(key, _FailState())
        req = f"{e.method} {e.target}" if e.kind == "http" else f"auth {e.principal}"
        prev = st.last_fail
        changed = False
        if prev is None:
            st.run = []
        else:
            prev_req = f"{prev.method} {prev.target}" if prev.kind == "http" else f"auth {prev.principal}"
            gap = _secs(prev.ts, e.ts)
            changed = req != prev_req
            if gap <= self.cfg.mutate_window_s:
                st.gaps.append((gap, changed))
            if e.failed and e.kind == "http" and prev.kind == "http" and changed:
                ratio = relative_distance(prev_req, req, self.cfg.mutate_max_ratio)
                if ratio is not None and gap <= self.cfg.mutate_window_s:
                    if not st.run:
                        st.run.append(prev)
                    st.run.append(e)
                else:
                    st.run = []
            elif e.failed and not changed:
                pass  # identical retry: neither extends nor breaks a mutation run
            else:
                st.run = []
        if len(st.run) >= self.cfg.mutate_min_run:
            span = _secs(st.run[0].ts, st.run[-1].ts)
            steps = [
                describe_change(a.target, b.target) for a, b in zip(st.run[-4:-1], st.run[-3:], strict=True)
            ]
            self._emit(
                "MP-FAIL-MUTATE",
                e,
                f"{len(st.run)} failed requests in {span:.1f} s, each an edit of the last: "
                + " | ".join(steps),
                (x.line for x in st.run[:10]),
                first=st.run[0].ts,
            )
        recent = [g for g, ch in st.gaps if ch]
        if len(recent) >= self.cfg.think_samples:
            sample = recent[-self.cfg.think_samples :]
            med = statistics.median(sample)
            if med < self.cfg.think_median_s:
                self._emit(
                    "MP-THINK-TIME",
                    e,
                    f"median {med * 1000:.0f} ms from a failure to a changed request "
                    f"over {len(sample)} failures",
                )
                st.gaps.clear()
        st.last_fail = e if e.failed else None

    # -- parallelism --------------------------------------------------------

    def _check_dups(self, e: Event) -> None:
        if not e.session:
            return
        owner = e.principal or e.src
        w = self.cfg.dup_window_s
        key = (owner, e.method, e.target, e.body_hash)
        q = self._dup.setdefault(key, deque())
        _trim(q, e.ts, w)
        others = {s for _, s, _ in q if s != e.session}
        if others:
            self._emit(
                "MP-DUP-SUBAGENT",
                e,
                f"same {e.method} {e.target[:80]} from {len(others) + 1} sessions within {w:g} s",
                (ln for _, _, ln in q),
            )
        q.append((e.ts, e.session, e.line))
        if e.method in WRITE_METHODS and e.ok:
            wk = (owner, template(e.target) if e.method == "POST" else e.target)
            wq = self._writes.setdefault(wk, deque())
            _trim(wq, e.ts, w)
            clash = [(s, h) for _, s, h, _ in wq if s != e.session and h != e.body_hash]
            if clash:
                self._emit(
                    "MP-DUP-SUBAGENT",
                    e,
                    f"{e.method} {e.target[:80]} overwritten by {len(clash) + 1} sessions "
                    f"with different bodies within {w:g} s",
                    (ln for _, _, _, ln in wq),
                    always=True,
                )
            wq.append((e.ts, e.session, e.body_hash, e.line))

    # -- automation artefacts ----------------------------------------------

    def _check_accounts(self, e: Event) -> None:
        parsed = name_stem(e.name)
        if parsed is None:
            return
        stem, num = parsed
        q = self._accounts.setdefault(stem, deque())
        q.append((e.ts, num, e))
        _trim(q, e.ts, self.cfg.seq_accounts_window_s)
        if len(q) < self.cfg.seq_accounts_min:
            return
        nums = sorted({n for _, n, _ in q})
        if len(nums) < self.cfg.seq_accounts_min:
            return
        tail = nums[-self.cfg.seq_accounts_min :]
        steps = {b - a for a, b in itertools.pairwise(tail)}
        if len(steps) == 1 and 0 < next(iter(steps)) <= 10:
            span = _secs(q[0][0], e.ts)
            names = ", ".join(x.name[:40] for _, _, x in list(q)[-4:])
            self._emit(
                "MP-SEQ-ACCOUNTS",
                e,
                f"{len(q)} accounts with stem {stem!r} in {span:.1f} s: {names}",
                (x.line for _, _, x in q),
                first=q[0][0],
                actor=f"stem:{stem}",
            )

    def _check_lookup(self, e: Event) -> None:
        if e.method not in ("GET", "") or not e.ok:
            return
        slot = numeric_slot(e.target)
        if slot is None:
            return
        tpl, value = slot
        who = e.session or e.principal or e.src
        key = (who, tpl)
        run = self._lookups.get(key)
        if run is None:
            self._lookups[key] = _LookupRun(value, 0, 1, e, [e.line])
            return
        step = value - run.last
        if step == 0:
            return
        if step != 0 and abs(step) <= self.cfg.seq_lookup_max_step and (run.step in (0, step)):
            run.step = step
            run.length += 1
            run.last = value
            if len(run.lines) < 10:
                run.lines.append(e.line)
        elif step != 0:
            self._lookups[key] = _LookupRun(value, 0, 1, e, [e.line])
            return
        if run.length >= self.cfg.seq_lookup_min:
            self._emit(
                "MP-SEQ-LOOKUP",
                e,
                f"{run.length} lookups on {tpl} stepping by {run.step} (now at {value})",
                run.lines,
                first=run.first.ts,
                actor=f"session:{who}" if e.session else None,
            )

    def _check_records(self, e: Event) -> None:
        if e.records <= 0:
            return
        who = e.session or e.principal or e.src
        q = self._records.setdefault(who, deque())
        q.append((e.ts, e.records))
        _trim(q, e.ts, self.cfg.records_window_s)
        total = sum(r for _, r in q)
        if total > self.cfg.records_ceiling:
            self._emit(
                "MP-RECORDS-HIGH",
                e,
                f"{total} records to {who[:60]} in {self.cfg.records_window_s / 60:.0f} min "
                f"(ceiling {self.cfg.records_ceiling})",
                first=q[0][0],
            )

    def _check_storage(self, e: Event) -> None:
        who = e.principal or e.src
        key = (who, e.target)
        if e.op in ("put", "write", "putobject", "create"):
            self._puts[key] = e
        elif e.op in ("delete", "deleteobject", "remove"):
            put = self._puts.pop(key, None)
            if put is not None and _secs(put.ts, e.ts) <= self.cfg.storage_probe_s:
                self._emit(
                    "MP-STORAGE-PROBE",
                    e,
                    f"{e.target[:80]} written and deleted {_secs(put.ts, e.ts) * 1000:.0f} ms apart",
                    (put.line,),
                    first=put.ts,
                    actor=f"principal:{e.principal}" if e.principal else None,
                )

    def _check_dryrun(self, e: Event) -> None:
        if not (any(m in e.error.casefold() for m in DRYRUN_ERRORS) or e.op in DRYRUN_OPS):
            return
        who = e.principal or e.src
        q = self._dryrun.setdefault(who, deque())
        q.append((e.ts, e.resource_type or e.target, e.line))
        _trim(q, e.ts, self.cfg.dryrun_window_s)
        types = sorted({t for _, t, _ in q if t})
        if len(types) >= self.cfg.dryrun_min_types:
            self._emit(
                "MP-CLOUD-DRYRUN",
                e,
                f"dry-runs across {len(types)} resource types in {self.cfg.dryrun_window_s / 60:.0f} min: "
                + ", ".join(t[:40] for t in types[:6]),
                (ln for _, _, ln in q),
                first=q[0][0],
                actor=f"principal:{e.principal}" if e.principal else None,
            )

    def _check_notify(self, e: Event) -> None:
        if not self.cfg.notify_targets:
            return
        tgt = e.target if e.kind == "cloud" else template(e.target)
        if not any(tgt.startswith(p) for p in self.cfg.notify_targets):
            return
        who = e.principal or e.src
        q = self._notify.setdefault(who, deque())
        q.append((e.ts, max(e.records, 1), e.line))
        _trim(q, e.ts, self.cfg.notify_window_s)
        total = sum(r for _, r, _ in q)
        if total > self.cfg.notify_ceiling:
            self._emit(
                "MP-MASS-NOTIFY",
                e,
                f"{total} recipients via {tgt[:60]} in {self.cfg.notify_window_s / 60:.0f} min "
                f"(ceiling {self.cfg.notify_ceiling})",
                first=q[0][0],
                actor=f"principal:{e.principal}" if e.principal else None,
            )

    # -- credentials --------------------------------------------------------

    def _check_spray(self, e: Event) -> None:
        if not e.src or not e.principal:
            return
        q = self._spray.setdefault(e.src, deque())
        _trim(q, e.ts, self.cfg.spray_window_s)
        failed = {p for _, p, _ in q}
        if e.failed:
            q.append((e.ts, e.principal, e.line))
            failed.add(e.principal)
            if len(failed) >= self.cfg.spray_min_accounts:
                self._emit(
                    "MP-SPRAY",
                    e,
                    f"{len(failed)} accounts failed from {e.src} in {self.cfg.spray_window_s / 60:.0f} min",
                    first=q[0][0],
                )
        elif len(failed) >= self.cfg.spray_min_accounts:
            self._emit(
                "MP-SPRAY",
                e,
                f"{e.principal[:60]} signed in from {e.src} after {len(failed)} accounts failed from it; "
                "treat the credential as validated by the attacker",
                first=q[0][0],
                always=True,
            )
            self._validated[e.principal] = (e.ts, e.src)

    def _check_fresh(self, e: Event) -> None:
        if not e.principal or e.principal not in self._validated:
            return
        when, src = self._validated[e.principal]
        if _secs(when, e.ts) > self.cfg.fresh_window_s:
            del self._validated[e.principal]
            self._fresh_fan.pop(e.principal, None)
            return
        actor = f"principal:{e.principal}"
        if e.src and e.src != src:
            self._emit(
                "MP-FRESH-CRED",
                e,
                f"{e.principal[:60]} used from {e.src} {_secs(when, e.ts):.0f} s "
                f"after it was validated from {src}",
                actor=actor,
            )
        if e.kind in ("http", "cloud"):
            q = self._fresh_fan.setdefault(e.principal, deque())
            q.append((e.ts, f"{e.method} {template(e.target)}" if e.kind == "http" else e.target))
            distinct = {t for _, t in q}
            if len(distinct) >= self.cfg.fresh_min_endpoints:
                self._emit(
                    "MP-FRESH-CRED",
                    e,
                    f"{e.principal[:60]} reached {len(distinct)} endpoints within "
                    f"{_secs(when, e.ts):.0f} s of being validated",
                    actor=actor,
                )

    def _check_idp(self, e: Event) -> None:
        if e.op not in IDP_ACTIONS:
            return
        actor = f"principal:{e.principal}" if e.principal else None
        self._emit("MP-IDP-CHANGE", e, f"{e.op} on {e.target[:80] or '-'}", actor=actor)

    # -- infrastructure -----------------------------------------------------

    def _check_llm(self, e: Event) -> None:
        if e.src in self._llm_ok:
            return
        host = e.host
        known = any(host == h or host.endswith("." + h) for h in self.cfg.llm_hosts)
        path_hit = bool(LLM_PATH.match(e.target or ""))
        if known or path_hit:
            why = (
                "known LLM API host"
                if known
                else "OpenAI/Anthropic/Gemini-compatible path on an unlisted host"
            )
            self._emit("MP-LLM-EGRESS", e, f"{e.src or '-'} -> {host or '-'}{(e.target or '')[:60]} ({why})")


def _trim(q: deque[_T], now: dt.datetime, window: float) -> None:
    cutoff = now - dt.timedelta(seconds=window)
    while q and q[0][0] < cutoff:
        q.popleft()


def _trim_events(q: deque[Event], now: dt.datetime, window: float) -> None:
    cutoff = now - dt.timedelta(seconds=window)
    while q and q[0].ts < cutoff:
        q.popleft()


def scan(
    events: Iterable[Event], config: HuntConfig | None = None, iocs: IocList | None = None
) -> list[Finding]:
    """Sort a batch by time (stable, so same-timestamp lines keep file order) and replay it."""
    hunt = Hunt(config, iocs)
    for e in sorted(events, key=lambda x: x.ts):
        hunt.observe(e)
    return sorted(hunt.findings, key=lambda f: (f.first, f.code))


def code_counts(findings: Iterable[Finding]) -> Counter[str]:
    return Counter(f.code for f in findings)
