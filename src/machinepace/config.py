"""Read ``[hunt]`` thresholds from TOML into :class:`HuntConfig`, with type checks."""

from __future__ import annotations

import dataclasses
import tomllib
from pathlib import Path
from typing import Any

from .detect import HuntConfig
from .model import InputError

_FIELDS = {f.name: f for f in dataclasses.fields(HuntConfig)}
_DEFAULTS = HuntConfig()


def config_from_dict(table: dict[str, Any], where: str = "config") -> HuntConfig:
    values: dict[str, Any] = {}
    for key, raw in table.items():
        if key not in _FIELDS:
            raise InputError(f"{where}: unknown setting {key!r}")
        default = getattr(_DEFAULTS, key)
        if isinstance(default, tuple):
            if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
                raise InputError(f"{where}: {key} must be a list of strings")
            values[key] = tuple(raw)
        elif isinstance(default, bool) or isinstance(raw, bool):
            raise InputError(f"{where}: {key} must be a number")
        elif isinstance(default, int):
            if not isinstance(raw, int) or raw < 1:
                raise InputError(f"{where}: {key} must be a positive integer")
            values[key] = raw
        elif isinstance(default, float):
            if not isinstance(raw, int | float) or raw <= 0:
                raise InputError(f"{where}: {key} must be a positive number")
            values[key] = float(raw)
    if "mutate_max_ratio" in values and not 0 < values["mutate_max_ratio"] < 1:
        raise InputError(f"{where}: mutate_max_ratio must be between 0 and 1")
    return dataclasses.replace(_DEFAULTS, **values)


def load_config(path: Path) -> HuntConfig:
    try:
        doc = tomllib.loads(path.read_text("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise InputError(f"{path.name}: not valid TOML") from exc
    table = doc.get("hunt", {})
    if not isinstance(table, dict):
        raise InputError(f"{path.name}: [hunt] must be a table")
    return config_from_dict(table, path.name)
