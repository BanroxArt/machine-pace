"""Hunt web, API, identity and cloud logs for machine-paced intrusions.

Built from the behaviours the FBI lists in PSA I-120526-PSA (5 December 2026)
for "Super Intelligence (SI)"-enabled agentic attacks (ARTEX is one framework
it names): bursts, fan-out across APIs, failed requests that are rewritten
(the tool's default flags a changed request within 1 second, which is not a
PSA figure), duplicate requests from parallel sub-agents, accounts created
within seconds with running numbers (two separate PSA items), storage
write/delete tests with sub-second timing, deployment dry-runs (no timing in
the PSA), traffic to LLM gateways, and use of a credential soon after it was
validated, the tool's reading of "newly discovered credentials".

Engineering checklist, not legal advice.
"""

from .codes import CODES, Code
from .detect import Finding, Hunt, HuntConfig
from .model import Event, InputError, parse_combined, parse_jsonl

__all__ = [
    "CODES",
    "Code",
    "Event",
    "Finding",
    "Hunt",
    "HuntConfig",
    "InputError",
    "parse_combined",
    "parse_jsonl",
]

__version__ = "0.1.0"
DISCLAIMER = "Engineering checklist, not legal advice."
