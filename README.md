# machine-pace

Hunt your web, API, identity and cloud logs for the machine-paced behaviours the FBI describes for
"Super Intelligence (SI)"-enabled attacks: the request rewritten 200 ms after it failed (a synthetic
example), the record ids walked one by one, the duplicate requests from several sub-agents, the
accounts created within seconds, the storage test object written and deleted with sub-second
timing.

Built and maintained by Art Akopian, CEO of [Banrox](https://banrox.com).

Engineering checklist, not legal advice.

## Why

On 5 December 2026 the FBI published
[PSA I-120526-PSA](https://www.ic3.gov/PSA/2026/PSA261205), "Cyber Actors Use Super Intelligence to
Automate Attacks Against US Government and Private Sector". It says it should be read in conjunction with
the FBI's 13 November product on ARTEX, which it names as one SI framework, and says that "Since at
least October 2026, malicious cyber actors have conducted SI-enabled campaigns targeting
organizations globally across multiple critical infrastructure sectors, including government and law
enforcement." It encourages organisations "particularly those operating internet-exposed
applications, self-service portals, cloud infrastructure, and partner/supplier systems" to act on
its recommendations. The PSA does not name banks or lenders; this package is written for the teams
that run such systems, including bank and fintech security and fraud teams, and nothing here says a
bank was a victim.

The PSA lists IP addresses (102 distinct ones on the page as we counted them; the FBI gives no
count), but warns that they are "historically observed infrastructure" on cloud ranges that get
reassigned, and asks recipients to vet them before blocking. What lasts longer is its description
of behaviour: "higher speed decisions, rapid modifications of failed requests, and use of newly
discovered credentials", "Quick (within seconds) creation of account names", "sequential numerical
markers across multiple names", "sequential lookups", "test object write/delete operations in cloud
storage with sub-second timing", "multiple sub-agents overwriting each other or generating
duplicate requests". Those are things a log can show. The PSA says SI-enabled attacks "operate at
greater speed, which is significantly faster than human enabled activity"; it gives no threshold
for that, apart from "sub-second timing" on the storage write/delete test. Every number in this
package's rules (the 1-second think time, 8 lookups, 3 accounts in 60 seconds) is the tool's own
default, set by us and adjustable, not a figure from the FBI. This package turns each behaviour
into a rule with a stated threshold and joins what the rules find into cases.

The exact PSA sentence behind every rule is in [docs/psa-excerpts.md](docs/psa-excerpts.md).

## What it does

| command | input | output |
|---|---|---|
| `mpace scan` | JSONL events or combined access logs, optional `[hunt]` thresholds | cases with verdict `machine-paced` / `review` / `low`, each finding with evidence and line numbers |
| `mpace bundle` | same | per case, the evidence filed under the eight headings the PSA's "Report It" section asks for, with gaps marked |
| `mpace posture` | TOML of controls in place | each PSA recommendation not yet in place, with its sentence and the code that gives evidence meanwhile |
| `mpace codes` | | every finding code and its PSA sentence |
| `mpace iocs` | | the bundled IP list and its caveat |

Standard library only, Python 3.11+, no network calls. Exit code 1 when a case is machine-paced, 2 on
bad input.

```sh
pip install git+https://github.com/BanroxArt/machine-pace
mpace synth day.jsonl          # the synthetic day used below
mpace scan examples/day.jsonl --config examples/hunt.toml
mpace bundle examples/day.jsonl --config examples/hunt.toml --case case-002
mpace posture examples/posture.toml
```

On the synthetic day in `examples/` (1,007 events: a dozen members using the portal, a health probe,
a nightly provisioning job, a contracted scanner, one mistyped password, and one intrusion), the scan
prints two machine-paced cases and nothing for the benign traffic. With `--all` it also lists a
third, `low`, case: the compromised worker's calls to an LLM gateway, which no other finding links to
the intrusion.

```text
case-001  machine-paced score 23  ...  families: automation, credential, parallelism
    14:31:02.906 MP-SPRAY          x5    8 accounts failed from 203.0.113.77 in 30 min
    14:32:39.327 MP-FRESH-CRED     x50   jlee used from 192.0.2.150 38 s after it was validated from 203.0.113.77
    14:32:39.327 MP-SEQ-LOOKUP     x17   8 lookups on /api/v1/customers/{} stepping by 1 (now at 40008)
    14:32:44.969 MP-DUP-SUBAGENT   x2    same GET /api/v1/export?scope=customers from 2 sessions within 2 s
    14:32:49.072 MP-SEQ-ACCOUNTS   x3    3 accounts with stem 'svc-sync-' in 2.4 s: ...
    14:32:55.611 MP-STORAGE-PROBE  x1    exports/probe-0001.txt written and deleted 180 ms apart
    14:32:59.111 MP-CLOUD-DRYRUN   x2    dry-runs across 3 resource types in 5 min: ...
case-002  machine-paced score 17  ...  families: fingerprint, iteration, speed
    14:25:00.292 MP-FAIL-MUTATE    x6    5 failed requests in 0.9 s, each an edit of the last: ...
    14:25:01.344 MP-THINK-TIME     x4    median 165 ms from a failure to a changed request over 6 failures
    14:25:08.094 MP-UA-ARTEX       x1    ua 'artex-auth-pentest'
```

## How the rules work

Twenty codes in seven families. Full rules and defaults are in [docs/codes.md](docs/codes.md);
the input format is in [docs/format.md](docs/format.md).

| family | codes | what it measures |
|---|---|---|
| speed | `MP-BURST`, `MP-API-FANOUT`, `MP-THINK-TIME` | rate, breadth, and time from an error to the next *different* request (default threshold: median under 1 second, the tool's default and not a PSA figure) |
| iteration | `MP-FAIL-MUTATE` | runs of failed requests where each is a small edit of the last |
| parallelism | `MP-DUP-SUBAGENT` | same request from parallel sessions; conflicting writes |
| automation | `MP-SEQ-ACCOUNTS`, `MP-SEQ-LOOKUP`, `MP-RECORDS-HIGH`, `MP-STORAGE-PROBE`, `MP-CLOUD-DRYRUN`, `MP-MASS-NOTIFY` | artefacts a script tends to leave and a person rarely does; `MP-SEQ-ACCOUNTS` combines two separate PSA items (see [docs/codes.md](docs/codes.md)) |
| credential | `MP-SPRAY`, `MP-FRESH-CRED`, `MP-IDP-CHANGE` | password spraying and credential validation; then use of a credential the source just validated (the tool's reading of "newly discovered credentials"); identity-platform changes |
| fingerprint | `MP-UA-ARTEX`, `MP-UA-FRIENDLY`, `MP-UA-DOMAIN`, `MP-UA-SWITCH` | user-agent traits the PSA names |
| infra | `MP-LLM-EGRESS`, `MP-IOC-IP` | your hosts calling LLM APIs or gateways; the PSA's address list |

Three rules carry most of the weight, because they measure decisions rather than volume:

- **Think time.** After a failed request, how long until the same source sends a request that is
  different? The 1-second limit is this tool's default (`think_median_s`), not a
  figure from the PSA, which says only "rapid modifications of failed requests". A client library
  resends the same bytes, which the rule ignores. The rule fires on the median of the last six such
  gaps, so one quick retry does not count.
- **Mutation runs.** Each failed request is compared with the previous one using a banded
  Levenshtein distance that stops as soon as the bound is exceeded (O(k * n), with n capped at 512
  characters). The evidence says what changed between attempts: `limit '500'->'50'`,
  `format 'csv'->'ndjson'`.
- **Newly discovered credentials.** The PSA lists "use of newly discovered credentials" among the
  characteristics of agentic SI behaviour, and separately lists password-spraying and
  credential-validation operations. The tool reads them in sequence: a source that fails sign-in
  for eight or more accounts and then succeeds has validated that credential (`MP-SPRAY`); use of it
  from another address, or across eight endpoints, within ten minutes is `MP-FRESH-CRED`. The
  thresholds and the sequence are the tool's, not the PSA's.

`Hunt.observe` takes one event at a time; `scan` sorts a batch and replays it. State is per source,
principal and session, in sliding windows that are trimmed as time moves, with a sweep every 50,000
events for keys that went quiet. The same object can run behind a log shipper.

### Cases

A single rule often has an innocent explanation: load tests burst, provisioning jobs
number accounts, CI writes and deletes a probe object. Findings are therefore joined into cases
(connected components over addresses and principals) and a case is called `machine-paced` only
when at least three families agree, or when two families agree and one of them is fingerprint or
iteration. An IP-list match (`MP-IOC-IP`) never counts as a family. A case with a single high-severity finding is `review`.

## What it does not do

- It does not block anything. Containment is yours; the PSA recommends that "Core containment
  actions, like revoking compromised credentials and isolating affected systems, should be
  configured to execute automatically", and `mpace scan --json` is meant to feed that.
- It does not detect web shells, BLOODALCHEMY, WISP, vshell or AdaptixC2, which the PSA also lists.
  Use your EDR and the vendors' published indicators.
- Thresholds are defaults, not a baseline. Run it over a quiet week of your own logs first and
  raise anything that fires on known automation; put contracted scanners in `allowed_scanner_srcs`
  and approved LLM callers in `llm_allowed_srcs`.
- Tested on synthetic data only. Its false-positive rate on real traffic is unknown.

## Development

```sh
pip install -e '.[dev]'
ruff check . && ruff format --check . && python scripts/check.py && mypy && pytest -q
python bench/run.py
```

Tests include hypothesis properties: the banded distance agrees with a full Levenshtein within the
bound, readers raise nothing but `InputError` on arbitrary input, and shuffling a batch with
distinct timestamps does not change the findings.

## Licence

MIT, Copyright (c) 2026 Banrox Inc. See [LICENSE](LICENSE). Cite with [CITATION.cff](CITATION.cff).
