"""Load the labelled alert corpus (seed alerts + gold triage labels)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from soc.schemas import Alert


def _data_file() -> Path:
    here = Path(__file__).resolve()
    for parent in [here.parent, *here.parents]:
        candidate = parent / "data" / "alerts.jsonl"
        if candidate.exists():
            return candidate
    raise FileNotFoundError("data/alerts.jsonl not found")


@lru_cache(maxsize=1)
def _rows() -> list[dict]:
    with _data_file().open() as fh:
        return [json.loads(line) for line in fh if line.strip()]


def load_alerts() -> list[Alert]:
    return [Alert(**row["alert"]) for row in _rows()]


def load_labelled() -> list[tuple[Alert, dict]]:
    return [(Alert(**row["alert"]), row["gold"]) for row in _rows()]
