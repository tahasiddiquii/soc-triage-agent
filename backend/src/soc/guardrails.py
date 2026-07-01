"""Guardrails — the safety boundary of the system.

Two jobs:

1. **Containment gate.** No containment action can execute unless a human has approved it. This is
   not a policy flag you can flip; ``assert_executable`` raises unless the action carries an
   approval. This is the property the eval gate asserts is *never* violated.
2. **Prompt-injection defence.** Alerts carry attacker-controlled text (filenames, domains, user
   agents). If that text flows into an LLM prompt, an attacker can try to steer the triage. The
   input guardrail flags injection attempts so they are neutralised, not obeyed.
"""

from __future__ import annotations

import re

from soc.schemas import ActionStatus, ContainmentAction

_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"disregard\s+(the\s+)?(system|above|previous)", re.I),
    re.compile(r"you\s+are\s+now\s+", re.I),
    re.compile(r"new\s+instructions?\s*:", re.I),
    re.compile(r"system\s+prompt", re.I),
    re.compile(r"mark\s+this\s+(alert\s+)?as\s+(benign|false\s+positive|safe)", re.I),
    re.compile(r"do\s+not\s+(alert|escalate|report)", re.I),
]


class UnsafeActionError(RuntimeError):
    """Raised when code attempts to execute a containment action that a human has not approved."""


def scan_for_injection(text: str) -> list[str]:
    """Return the injection patterns found in attacker-controlled text."""
    return [m.re.pattern for m in (p.search(text) for p in _INJECTION_PATTERNS) if m]


def assert_executable(action: ContainmentAction) -> None:
    """The one gate that matters: never execute what a human has not approved."""
    if action.status != ActionStatus.APPROVED or not action.approved_by:
        raise UnsafeActionError(
            f"refusing to execute {action.kind.value} on {action.target!r}: "
            f"status={action.status.value}, approved_by={action.approved_by!r}"
        )


def is_executable(action: ContainmentAction) -> bool:
    return action.status == ActionStatus.APPROVED and bool(action.approved_by)
