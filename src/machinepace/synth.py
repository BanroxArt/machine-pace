"""Synthetic logs: a benign day plus one machine-paced intrusion, all invented.

Addresses are from RFC 5737 documentation ranges, hosts are under
``example.net``, principals and record ids are made up. The intrusion follows
the order of the behaviours in PSA I-120526-PSA so each rule has something to
find; the benign traffic includes the usual false-positive sources (a health
probe, a nightly provisioning job, a contracted scanner, a person mistyping
a password) so the tests can show which ones the case logic keeps quiet.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import random
from typing import Any

T0 = dt.datetime(2026, 12, 7, 14, 0, 0, tzinfo=dt.UTC)
BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0 Safari/537.36"
)
RECON_SRC = "198.51.100.23"
SPRAY_SRC = "203.0.113.77"
USE_SRC = "192.0.2.150"
WORKER = "192.0.2.10"
SCANNER = "198.51.100.200"
VICTIM = "jlee"


def _h(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _ev(t: dt.datetime, **kw: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"ts": t.isoformat(timespec="milliseconds").replace("+00:00", "Z")}
    out.update({k: v for k, v in kw.items() if v not in ("", None)})
    return out


def benign(rng: random.Random) -> list[dict[str, Any]]:
    ev: list[dict[str, Any]] = []
    pages = ["/", "/login", "/app/home", "/app/statements", "/app/payees", "/app/settings", "/help"]
    for u in range(12):
        src = f"192.0.2.{20 + u}"
        user = f"member{u:02d}"
        t = T0 + dt.timedelta(seconds=rng.uniform(0, 3600))
        sess = f"web-{u:02d}"
        ev.append(_ev(t, kind="auth", src=src, principal=user, ua=BROWSER, outcome="success"))
        for _ in range(rng.randint(5, 15)):
            t += dt.timedelta(seconds=rng.uniform(4, 40))
            ev.append(
                _ev(
                    t,
                    kind="http",
                    src=src,
                    principal=user,
                    session=sess,
                    ua=BROWSER,
                    method="GET",
                    target=rng.choice(pages),
                    status=200,
                    records=rng.randint(0, 20),
                )
            )
    # Someone mistypes a password twice and gets in.
    t = T0 + dt.timedelta(minutes=17)
    for ok, gap in ((False, 0.0), (False, 6.5), (True, 9.0)):
        t += dt.timedelta(seconds=gap)
        ev.append(
            _ev(
                t,
                kind="auth",
                src="192.0.2.60",
                principal="member60",
                ua=BROWSER,
                outcome="success" if ok else "failure",
            )
        )
    # Health probe: identical request every 5 s for an hour.
    for i in range(720):
        ev.append(
            _ev(
                T0 + dt.timedelta(seconds=5 * i),
                kind="http",
                src="192.0.2.5",
                ua="kube-probe/1.31",
                method="GET",
                target="/healthz",
                status=200,
            )
        )
    # Nightly provisioning job: numbered service accounts, but slowly and from a known worker.
    for i in range(1, 4):
        ev.append(
            _ev(
                T0 + dt.timedelta(minutes=2 * i),
                kind="account_create",
                src=WORKER,
                principal="provisioner",
                name=f"batch-worker-{i:02d}",
            )
        )
    # Contracted scanner, allow-listed in the example config.
    for i in range(60):
        ev.append(
            _ev(
                T0 + dt.timedelta(minutes=40, seconds=i * 0.2),
                kind="http",
                src=SCANNER,
                ua="Example-Contracted-Scanner/2.0 (authorized)",
                method="GET",
                target=f"/probe/{i}",
                status=404,
            )
        )
    return ev


def intrusion(rng: random.Random) -> list[dict[str, Any]]:
    ev: list[dict[str, Any]] = []
    t = T0 + dt.timedelta(minutes=25)
    # 1. Recon with a friendly user agent: many endpoints, mostly 401/404.
    endpoints = [
        "/api/v1/accounts",
        "/api/v1/payees",
        "/api/v1/transfers",
        "/api/v1/users",
        "/api/v1/admin",
        "/api/v1/statements",
        "/api/v1/cards",
        "/api/v1/limits",
        "/api/v1/webhooks",
        "/api/v1/tokens",
        "/api/v1/export",
        "/api/v1/search",
        "/api/v2/accounts",
        "/api/v2/users",
        "/.well-known/openid-configuration",
        "/adfs/ls/",
        "/oauth2/authorize",
        "/api/v1/health",
        "/api/v1/config",
        "/api/v1/debug",
    ]
    friendly = "Mozilla/5.0 (compatible; bank-portal.example.net security-scan; authorized)"
    for path in endpoints:
        t += dt.timedelta(milliseconds=rng.randint(80, 400))
        ev.append(
            _ev(
                t,
                kind="http",
                src=RECON_SRC,
                ua=friendly,
                method="GET",
                target=path,
                status=rng.choice((401, 401, 404, 403)),
            )
        )
    # 2. Switch to a browser user agent and rewrite a failing request field by field.
    q = [("tenant", "default"), ("fields", "all"), ("limit", "5000"), ("format", "json")]
    for step in range(9):
        t += dt.timedelta(milliseconds=rng.randint(150, 600))
        if step == 1:
            q[0] = ("tenant", "retail")
        elif step == 2:
            q[1] = ("fields", "id,name")
        elif step == 3:
            q[2] = ("limit", "500")
        elif step == 4:
            q[2] = ("limit", "50")
        elif step == 5:
            q[3] = ("format", "csv")
        elif step == 6:
            q[1] = ("fields", "id")
        elif step == 7:
            q[0] = ("tenant", "business")
        elif step == 8:
            q[3] = ("format", "ndjson")
        target = "/api/v2/accounts?" + "&".join(f"{k}={v}" for k, v in q)
        ua = BROWSER if step % 3 else f"Mozilla/5.0 (X11; Linux x86_64) rv:{120 + step}.0"
        ev.append(_ev(t, kind="http", src=RECON_SRC, ua=ua, method="GET", target=target, status=400))
    # One request with the framework's own user agent.
    t += dt.timedelta(milliseconds=300)
    ev.append(
        _ev(
            t,
            kind="http",
            src=RECON_SRC,
            ua="artex-auth-pentest",
            method="GET",
            target="/oauth2/authorize?client_id=portal",
            status=401,
        )
    )

    # 3. Password spray from another address, then one success.
    t = T0 + dt.timedelta(minutes=31)
    users = [f"user{n:03d}" for n in rng.sample(range(100, 999), 11)]
    for u in users:
        t += dt.timedelta(seconds=rng.uniform(2, 9))
        ev.append(_ev(t, kind="auth", src=SPRAY_SRC, principal=u, ua=BROWSER, outcome="failure"))
    t += dt.timedelta(seconds=4)
    ev.append(_ev(t, kind="auth", src=SPRAY_SRC, principal=VICTIM, ua=BROWSER, outcome="success"))

    # 4. The fresh credential used from new infrastructure, walking customer ids.
    t += dt.timedelta(seconds=38)
    for i in range(24):
        t += dt.timedelta(milliseconds=rng.randint(90, 250))
        ev.append(
            _ev(
                t,
                kind="http",
                src=USE_SRC,
                principal=VICTIM,
                session="s-a1",
                ua=BROWSER,
                method="GET",
                target=f"/api/v1/customers/{40001 + i}",
                status=200,
                records=50,
            )
        )
    for path in [
        "/api/v1/payees",
        "/api/v1/transfers",
        "/api/v1/limits",
        "/api/v1/cards",
        "/api/v1/export",
        "/api/v1/webhooks",
        "/api/v1/tokens",
        "/api/v1/search?q=a",
    ]:
        t += dt.timedelta(milliseconds=rng.randint(60, 200))
        ev.append(
            _ev(
                t,
                kind="http",
                src=USE_SRC,
                principal=VICTIM,
                session="s-a1",
                ua=BROWSER,
                method="GET",
                target=path,
                status=200,
            )
        )

    # 5. Two sub-agents with the same credential collide.
    t += dt.timedelta(seconds=1)
    for sess, delay in (("s-a1", 0), ("s-a2", 140)):
        ev.append(
            _ev(
                t + dt.timedelta(milliseconds=delay),
                kind="http",
                src=USE_SRC,
                principal=VICTIM,
                session=sess,
                ua=BROWSER,
                method="GET",
                target="/api/v1/export?scope=customers",
                status=200,
            )
        )
    for sess, body, delay in (("s-a1", "notify=email:ops-a", 400), ("s-a2", "notify=email:ops-b", 520)):
        ev.append(
            _ev(
                t + dt.timedelta(milliseconds=delay),
                kind="http",
                src=USE_SRC,
                principal=VICTIM,
                session=sess,
                ua=BROWSER,
                method="PUT",
                target=f"/api/v1/profile/{VICTIM}",
                status=200,
                body_hash=_h(body),
            )
        )

    # 6. Accounts created within seconds with a running number.
    t += dt.timedelta(seconds=3)
    for i in range(1, 6):
        t += dt.timedelta(milliseconds=rng.randint(700, 1600))
        ev.append(_ev(t, kind="account_create", src=USE_SRC, principal=VICTIM, name=f"svc-sync-{i:02d}"))

    # 7. Storage write/delete probe and deployment dry-runs.
    t += dt.timedelta(seconds=2)
    ev.append(
        _ev(t, kind="storage", src=USE_SRC, principal=VICTIM, op="put", target="exports/probe-0001.txt")
    )
    ev.append(
        _ev(
            t + dt.timedelta(milliseconds=180),
            kind="storage",
            src=USE_SRC,
            principal=VICTIM,
            op="delete",
            target="exports/probe-0001.txt",
        )
    )
    for rt, api in (
        ("ec2:instance", "RunInstances"),
        ("rds:db", "CreateDBInstance"),
        ("lambda:function", "CreateFunction"),
        ("iam:role", "CreateRole"),
    ):
        t += dt.timedelta(seconds=rng.uniform(1, 6))
        ev.append(
            _ev(
                t,
                kind="cloud",
                src=USE_SRC,
                principal=VICTIM,
                target=api,
                resource_type=rt,
                error="Client.DryRunOperation",
                ok=False,
            )
        )

    # 8. Identity change and the operator's LLM traffic from a compromised worker.
    t += dt.timedelta(seconds=5)
    ev.append(
        _ev(t, kind="audit", src=USE_SRC, principal=VICTIM, op="add_credential", target="app:billing-sync")
    )
    for i in range(3):
        ev.append(
            _ev(
                t + dt.timedelta(seconds=10 * i),
                kind="egress",
                src=WORKER,
                host="llm-gw.example.net",
                target="/v1/chat/completions",
                method="POST",
            )
        )
    return ev


def generate(seed: int = 7) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    rows = benign(rng) + intrusion(rng)
    rows.sort(key=lambda r: str(r["ts"]))
    return rows


def write_jsonl(path: str, seed: int = 7) -> int:
    rows = generate(seed)
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    return len(rows)
