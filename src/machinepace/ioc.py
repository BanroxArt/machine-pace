"""The PSA's historical IP list, matched with its caveats attached.

The FBI says to vet these before acting and that cloud addresses get
reassigned. A match is therefore the lowest-severity code in the package and
never makes a case on its own; it only adds weight to behaviour seen from
the same address.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True, slots=True)
class IocList:
    source: str
    url: str
    published: dt.date
    activity_since: str
    caveat: str
    addresses: frozenset[IPAddress]

    def match(self, src: str) -> bool:
        if not src:
            return False
        try:
            return ipaddress.ip_address(src) in self.addresses
        except ValueError:
            return False

    def in_window(self, ts: dt.datetime) -> bool:
        """True when ``ts`` falls in the activity window the PSA describes."""
        year, month = (int(x) for x in self.activity_since.split("-")[:2])
        return ts.date() >= dt.date(year, month, 1)


def load_iocs(path: Path | None = None) -> IocList:
    if path is None:
        text = resources.files("machinepace").joinpath("data/psa-i-120526-ips.json").read_text("utf-8")
    else:
        text = path.read_text("utf-8")
    doc = json.loads(text)
    addrs = frozenset(ipaddress.ip_address(a) for a in doc["addresses"])
    return IocList(
        source=str(doc["source"]),
        url=str(doc["url"]),
        published=dt.date.fromisoformat(doc["published"]),
        activity_since=str(doc["activity_since"]),
        caveat=str(doc["caveat"]),
        addresses=addrs,
    )
