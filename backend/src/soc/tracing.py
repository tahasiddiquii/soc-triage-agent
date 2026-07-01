"""Observability — a guarded Langfuse v4 (OpenTelemetry-native) mirror.

Every investigation is already a typed ``Trace``. When Langfuse keys are present, the tracer also
mirrors runs to Langfuse; unset, it is a silent no-op so offline runs need nothing.
"""

from __future__ import annotations

import os
from typing import Any

from soc.schemas import Investigation


def _init_langfuse() -> Any | None:
    if not (os.environ.get("LANGFUSE_PUBLIC_KEY") and os.environ.get("LANGFUSE_SECRET_KEY")):
        return None
    try:  # pragma: no cover - requires keys
        from langfuse import Langfuse

        return Langfuse()
    except Exception:
        return None


class Tracer:
    def __init__(self, enabled: bool = True) -> None:
        self._client = _init_langfuse() if enabled else None

    @property
    def active(self) -> bool:
        return self._client is not None

    def record(self, investigation: Investigation) -> None:  # pragma: no cover - requires keys
        if self._client is None:
            return
        try:
            with self._client.start_as_current_span(name=f"investigate:{investigation.alert_id}") as span:
                span.update(metadata={
                    "verdict": investigation.verdict.value,
                    "severity": investigation.severity.value,
                    "confidence": investigation.confidence,
                    "needs_review": investigation.needs_review,
                    "cost_usd": investigation.trace.cost_usd,
                })
                self._client.score_current_span(name="confidence", value=investigation.confidence)
        except Exception:
            pass
