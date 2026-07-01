"""soc-triage-agent — agentic SOC alert triage and incident response.

Multi-agent triage (OpenAI Agents SDK), MITRE ATT&CK mapping, threat-intel enrichment, a hard
human-approval gate on every containment action, a hash-chained audit log, and a labelled eval
gate. Runs fully offline with a deterministic brain; ``SOC_PROVIDER=openai`` switches to real models.
"""

from __future__ import annotations

from soc.audit import AuditLog
from soc.config import Settings, get_settings
from soc.data import load_alerts, load_labelled
from soc.engine import Engine
from soc.evals import evaluate
from soc.guardrails import UnsafeActionError, assert_executable, is_executable
from soc.schemas import Alert, ContainmentAction, Investigation, Severity, Verdict

__version__ = "0.1.0"

__all__ = [
    "Alert",
    "AuditLog",
    "ContainmentAction",
    "Engine",
    "Investigation",
    "Settings",
    "Severity",
    "UnsafeActionError",
    "Verdict",
    "assert_executable",
    "evaluate",
    "get_settings",
    "is_executable",
    "load_alerts",
    "load_labelled",
    "__version__",
]
