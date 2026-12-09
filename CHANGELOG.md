# Changelog

## 0.1.0 (2026-12-08)

- Streaming hunt (`Hunt.observe`, `scan`) with twenty finding codes taken from FBI PSA I-120526-PSA (5 December 2026), each quoting its sentence.
- Think time from a failed request to a changed one; runs of incrementally edited failed requests using a banded Levenshtein distance with a description of each edit.
- Duplicate requests and conflicting writes from parallel sessions, accounts created within seconds with running numbers (the PSA lists those as two items; `MP-SEQ-ACCOUNTS` needs both), sequential lookups and record ceilings, storage write/delete probes (the PSA gives sub-second timing for this test only), deployment dry-runs (no timing in the PSA), notification volume, password spraying and use of the credential it validated (the tool's reading of "newly discovered credentials"), identity-platform changes, LLM API and gateway egress, user-agent fingerprints, and the PSA's historical addresses (102 distinct on the page, our count) at the lowest weight.
- Cases joined over addresses and principals, with a verdict of `machine-paced` when at least three evidence families agree, or two when one of them is fingerprint or iteration.
- `mpace bundle` maps a case to the PSA's eight reporting headings; `mpace posture` lists missing PSA recommendations.
- JSONL and NCSA combined log readers; synthetic example day.
