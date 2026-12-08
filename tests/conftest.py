from __future__ import annotations

import datetime as dt
from typing import Any

from machinepace.model import Event

T0 = dt.datetime(2026, 12, 7, 15, 0, 0, tzinfo=dt.UTC)


def ev(sec: float, **kw: Any) -> Event:
    """Event at T0 + sec seconds. ``ok`` follows ``status`` unless given."""
    status = kw.get("status", 0)
    kw.setdefault("ok", not status or status < 400)
    kw.setdefault("kind", "http")
    return Event(ts=T0 + dt.timedelta(seconds=sec), **kw)
