# Contributing

Useful contributions:

- Mappings from a real log source (WAF, API gateway, identity provider sign-in and audit logs,
  cloud audit trails, egress proxies) to the JSONL shape in `docs/format.md`, as a documented `jq`
  filter with a synthetic sample.
- Benign automation that trips a rule at default thresholds, with a synthetic reproduction and
  the change that keeps it quiet without hiding the intrusion in `examples/day.jsonl`.
- A behaviour from a later FBI, CISA or vendor publication on agentic intrusions, with the
  sentence quoted and the link.

Code changes:

- `ruff check .`, `ruff format --check .`, `python scripts/check.py`, `mypy` and `pytest -q` must pass.
- Standard library only at runtime. No network calls.
- Every code goes in `src/machinepace/codes.py` and `docs/codes.md`, and its quote in
  `docs/psa-excerpts.md`; a test keeps them in step. Quote only what you have read.
- Readers need a hypothesis test that they raise nothing but `InputError` on arbitrary input.
- Tests and examples use synthetic data only: RFC 5737 and RFC 3849 addresses, `example.net`
  hosts, invented principals. Never commit a real log.
