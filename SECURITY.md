# Security

Report a vulnerability privately through GitHub's "Report a vulnerability" button on this repository
(Security tab). Please do not open a public issue for it.

In scope:

- Input that makes a reader or the hunt crash with anything other than an input error, hang, or
  use memory that grows without bound on a long stream.
- An event sequence that hides a behaviour the rules claim to catch, for example a way to space
  rewritten requests so `MP-FAIL-MUTATE` never fires while staying under a second per attempt.

Never attach real logs, customer data or credentials to a report. Reproduce with
`mpace synth` and hand-written JSONL.
