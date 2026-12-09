# Finding codes

Each code, the PSA sentence it comes from, and exactly what the rule checks. Defaults are in brackets; every threshold is a `[hunt]` setting (see `examples/hunt.toml`).

## MP-UA-ARTEX

User agent contains the word artex. Family `fingerprint`, severity `high`.

PSA: "May include the word "artex" in: User Agents"

Rule: `ua` matches `artex` not preceded or followed by a letter (`artex-auth-pentest`, `ARTEX/2`; not `cartext`). Skipped for `allowed_scanner_srcs`.

## MP-UA-FRIENDLY

User agent carries a friendly keyword such as authorized or security-scan. Family `fingerprint`, severity `medium`.

PSA: "Network telemetry may contain anomalous User Agent strings with copied domain names and friendly keywords ("authorized", "security-scan" etc.)."

Rule: `ua` contains `authorized`/`authorised`, `security-scan` (any of `-_. ` or nothing between) or `pentest`/`pen-test`. Your own contracted scanner goes in `allowed_scanner_srcs`.

## MP-UA-DOMAIN

User agent contains one of your own domain names. Family `fingerprint`, severity `medium`.

PSA: "Network telemetry may contain anomalous User Agent strings with copied domain names"

Rule: `ua` contains one of `own_domains`, case-insensitive.

## MP-UA-SWITCH

One source changed user agent after a reconnaissance phase. Family `fingerprint`, severity `medium`.

PSA: "Threat actors using SI enhanced attack tools may modify or spoof User Agents after initial domain enumeration or reconnaissance."

Rule: One source sends at least `ua_switch_min` (3) distinct user agents and at least `ua_switch_min_failures` (5) failed requests within `ua_switch_window_s` (600 s).

## MP-BURST

Request rate from one actor above the configured burst threshold. Family `speed`, severity `medium`.

PSA: "Rapid burst of network traffic"

Rule: At least `burst_count` (40) requests from one source within `burst_window_s` (10 s). The numbers are the tool's defaults, not figures from the PSA. A health probe sends one request per interval and does not reach them; a load test or a script may.

## MP-API-FANOUT

Many distinct API endpoints queried in a short window. Family `speed`, severity `medium`.

PSA: "Querying multiple APIs in rapid succession"

Rule: At least `fanout_endpoints` (12) distinct method + path templates from one source within `fanout_window_s` (30 s). Templates replace numeric, UUID, long hex and token-like path segments with `{}`, so walking ids does not count as fan-out (that is `MP-SEQ-LOOKUP`).

## MP-THINK-TIME

Failed requests answered by a changed request faster than the configured think time. Family `speed`, severity `high`.

PSA: "Common characteristics identifying agentic SI behavior include higher speed decisions, rapid modifications of failed requests, and use of newly discovered credentials."

Rule: For each failed request, the time until the same source sends a *different* request. When the median of the last `think_samples` (6) such gaps is under `think_median_s` (1 s), the code fires. The 1-second figure is this tool's default, not a PSA figure: the PSA says "rapid modifications of failed requests" and gives no time. Identical retries are ignored: client libraries retry the same bytes, often fast, and that is not a decision.

## MP-FAIL-MUTATE

Run of failed requests, each a small edit of the one before. Family `iteration`, severity `high`.

PSA: "high volumes of failed attempts with iterative, incremental changes"

Rule: A run of at least `mutate_min_run` (5) failed HTTP requests from one source, each within `mutate_window_s` (120 s) of the last and each within `mutate_max_ratio` (0.34) normalised edit distance of the previous request line. Identical retries neither extend nor break the run; a success or a large change breaks it. Evidence lists what changed between attempts (`limit '500'->'50'`, `path[3] 'users'->'admin'`). The edit distance is a banded Levenshtein that stops once the bound is exceeded.

## MP-DUP-SUBAGENT

Same request from parallel sessions, or conflicting writes to one resource. Family `parallelism`, severity `medium`.

PSA: "evidence of multiple sub-agents overwriting each other or generating duplicate requests"

Rule: Same principal (or source), method, target and body hash from two or more sessions within `dup_window_s` (2 s); or a successful write (`PUT`, `PATCH`, `DELETE`, `POST`) to the same resource from different sessions with different bodies within the same window. Requires a `session` field.

## MP-SEQ-ACCOUNTS

Accounts created within seconds whose names share a stem and a running number. Family `automation`, severity `high`.

PSA: "Quick (within seconds) creation of account names"

The PSA lists this under "ARTEX fingerprints", and lists "Related naming patterns, which may also include sequential numerical markers across multiple names" as a separate item, under file names. This code is the tool's rule that requires both together (accounts created within seconds, with names that differ by a running number); neither item alone fires it, and the 3-in-60-seconds thresholds are the tool's defaults, not PSA figures.

Rule: At least `seq_accounts_min` (3) `account_create` events within `seq_accounts_window_s` (60 s) whose names share a stem and end in numbers forming an arithmetic progression with step 1 to 10 (`svc-sync-01`, `-02`, `-03`).

## MP-SEQ-LOOKUP

Record identifiers walked in order within one session. Family `automation`, severity `high`.

PSA: "Alert on sequential lookups and unusually high numbers of records accessed per session."

Rule: Successful `GET`s in one session (or principal, or source) on a path with exactly one numeric identifier, stepping by the same non-zero amount (at most `seq_lookup_max_step`, 10) at least `seq_lookup_min` (8) times in a row. A query value is used when the path has no number (`?id=1042`).

## MP-RECORDS-HIGH

Records returned to one session above the configured ceiling. Family `automation`, severity `medium`.

PSA: "Alert on sequential lookups and unusually high numbers of records accessed per session."

Rule: Sum of `records` for one session (or principal, or source) over `records_window_s` (1 h) above `records_ceiling` (500). Set the ceiling from your own per-session distribution.

## MP-STORAGE-PROBE

Object written and deleted within the configured window (default 1 second). Family `automation`, severity `medium`.

PSA: "test object write/delete operations in cloud storage with sub-second timing"

Rule: A storage `put` and a `delete` of the same object by the same principal (or source) within `storage_probe_s` (1 s). Of the PSA's cloud items, only this write/delete test has sub-second timing in the PSA.

## MP-CLOUD-DRYRUN

Deployment dry-runs across several resource types (the PSA gives no timing for these). Family `automation`, severity `high`.

PSA: "cloud resource deployment validation dry-runs across multiple resource types"

Rule: Cloud events that are dry-runs (error containing `DryRunOperation`, as AWS returns, or `op` of `validate`/`whatif`/`dryrun`) across at least `dryrun_min_types` (3) resource types by one principal within `dryrun_window_s` (5 min).

## MP-MASS-NOTIFY

Notification or email volume from one application far above its ceiling. Family `automation`, severity `high`.

PSA: "mass notification/email broadcasts from compromised applications"

Rule: Only when `notify_targets` is set: recipients (`records`, at least 1 per call) sent through those targets by one principal within `notify_window_s` (10 min) above `notify_ceiling` (1000).

## MP-SPRAY

One source failing sign-in against many accounts, then succeeding (password spraying and credential validation). Family `credential`, severity `high`.

PSA: "Conduct password-spraying and credential-validation operations using proxy infrastructure"

Rule: One source fails sign-in for at least `spray_min_accounts` (8) distinct principals within `spray_window_s` (30 min). If a sign-in then succeeds from that source, the principal is marked as validated by the attacker.

## MP-FRESH-CRED

Credential used soon after this source validated it, from new infrastructure or across many APIs. Family `credential`, severity `high`.

PSA: "Common characteristics identifying agentic SI behavior include higher speed decisions, rapid modifications of failed requests, and use of newly discovered credentials."

The PSA's phrase is "use of newly discovered credentials". Password-spraying and credential-validation operations are a separate item in the PSA; this code is the tool's reading of how the two look in a log, and its windows and counts are the tool's defaults.

Rule: Within `fresh_window_s` (10 min) of a principal being validated by `MP-SPRAY`: any use from a different source, or at least `fresh_min_endpoints` (8) distinct endpoints reached.

## MP-IDP-CHANGE

Identity-platform change of the kind the PSA asks you to review. Family `credential`, severity `medium`.

PSA: "Application or service principal credential additions"

Rule: `audit` events with `op` one of: add_credential, add_service_principal, add_application, add_owner, assign_app_role, consent_grant, assign_privileged_role, change_user, change_group, change_auth_method, change_conditional_access, add_ssh_key. Medium on its own; it matters when it joins a case.

## MP-LLM-EGRESS

Outbound call to an LLM API or an OpenAI-compatible gateway from a host not allowed to. Family `infra`, severity `medium`.

PSA: "outbound connections to LLM API endpoints and self-hosted LLM gateway or reseller software (CLIProxyAPI, New API)"

Rule: `egress` events to a host in `llm_hosts` (or a subdomain), or to any host on an OpenAI-, Anthropic- or Gemini-compatible path (`/v1/chat/completions`, `/v1/messages`, `/v1/responses`, `/v1beta/models/...:generateContent` and a few more). Gateways such as CLIProxyAPI and New API expose those paths on whatever host runs them, so the path is the signal. Sources in `llm_allowed_srcs` are skipped.

## MP-IOC-IP

Source address is on the PSA's historical IP list; corroborate before acting. Family `infra`, severity `low`.

PSA: "The FBI recommends organizations investigate or vet IOCs prior to taking action, such as blocking IP addresses."

Rule: Source address on the PSA's list (102 distinct addresses on the page as we counted them, bundled; the FBI gives no count). Evidence says whether the event falls inside the activity window the PSA gives (October 2026 onward). It never makes a case machine-paced by itself; see the case rules.

## Cases

Findings are joined into cases: the connected components of a graph whose nodes are source addresses and principals and whose edges are findings that saw both. A case is `machine-paced` when at least three families agree, or two families of which one is `fingerprint` or `iteration`. `MP-IOC-IP` does not count as a family for this. Otherwise a case with a high-severity finding is `review`, and the rest are `low`.

`mpace scan` exits 1 when any case is machine-paced.
