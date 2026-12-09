---
name: machine-pace
description: Hunt exported web, API, sign-in, cloud audit and egress logs for the machine-paced intrusion behaviours in FBI PSA I-120526-PSA ("Super Intelligence (SI)"-enabled agentic attacks, ARTEX being one named framework), group the findings into cases, build the evidence bundle under the PSA's reporting headings, and list PSA recommendations not yet in place. Use when someone asks whether an AI-driven or automated intrusion hit their portal or APIs, wants to check logs against the December 2026 FBI PSA, or needs to prepare a report to the FBI or IC3. Engineering checklist, not legal advice.
---

# machine-pace

Use when a security, fraud or incident-response team wants to know whether logs show an
automated, agent-driven intrusion, or needs evidence organised the way the FBI asked for it.

1. Ask which logs exist for the window: web or API access logs, sign-in logs, account creation,
   storage access, cloud audit (CloudTrail or equivalent), egress or proxy logs, identity audit.
   Map each to the JSONL in `docs/format.md` (combined access logs can be read directly with
   `--format combined`). Timestamps must carry a zone.
2. Write a `[hunt]` table: `own_domains`, `allowed_scanner_srcs` for contracted scanners,
   `llm_allowed_srcs` for hosts allowed to call LLM APIs, `notify_targets` for email or SMS send
   endpoints. Leave thresholds at their defaults on the first run.
3. Run `mpace scan <logs> --config hunt.toml`. Start with `machine-paced` cases, then `review`.
   For each, read the evidence and the line numbers back in the raw logs before saying anything
   about intent.
4. For a confirmed case, `mpace bundle <logs> --config hunt.toml --case case-00N` gives the
   evidence under the PSA's eight reporting headings and says which ones need material from
   elsewhere (console screenshots, losses, time to containment).
5. `mpace posture controls.toml` lists the PSA's recommendations not yet in place.

Rules for the agent: the tool reads files and changes nothing; it never blocks or revokes. An
IP-list match alone is not evidence of compromise; the PSA says to vet addresses before acting.
Say which log sources were missing, because several codes need them (sessions for duplicate
detection, egress logs for LLM traffic). Do not paste customer data or credentials into chat or
tickets. A finding is a lead for people to check, not proof. Engineering checklist, not legal
advice.
