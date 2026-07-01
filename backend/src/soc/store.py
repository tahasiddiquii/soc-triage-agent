"""In-memory store + audit for the API.

Deliberately dependency-free so the backend runs and is tested with no database. The repository
interface (ingest / record / approve / execute) is the seam a Postgres + pgvector implementation
slots into for production (``SOC_DATABASE_URL``); the API and tests never see the difference.
"""

from __future__ import annotations

from soc.audit import AuditLog
from soc.data import load_alerts
from soc.guardrails import assert_executable
from soc.schemas import ActionStatus, Alert, ContainmentAction, Investigation


class Store:
    def __init__(self) -> None:
        self.alerts: dict[str, Alert] = {}
        self.investigations: dict[str, Investigation] = {}
        self.actions: dict[str, ContainmentAction] = {}
        self.audit = AuditLog()
        self._fingerprints: set[str] = set()
        for alert in load_alerts():
            self.ingest(alert)

    def ingest(self, alert: Alert) -> bool:
        """Idempotent ingest — a re-sent alert (same fingerprint) is a no-op."""
        fp = alert.fingerprint()
        if fp in self._fingerprints:
            return False
        self._fingerprints.add(fp)
        self.alerts[alert.id] = alert
        self.audit.append("system", "alert.ingested", {"alert_id": alert.id, "fingerprint": fp})
        return True

    def record_investigation(self, inv: Investigation) -> None:
        self.investigations[inv.alert_id] = inv
        for action in inv.proposed_actions:
            self.actions[action.id] = action
        self.audit.append("agent", "investigation.completed", {
            "alert_id": inv.alert_id, "verdict": inv.verdict.value, "severity": inv.severity.value,
            "proposed_actions": [a.id for a in inv.proposed_actions],
        })

    def approve_action(self, action_id: str, actor: str, reason: str = "") -> ContainmentAction:
        action = self._action(action_id)
        action.status = ActionStatus.APPROVED
        action.approved_by = actor
        self.audit.append(actor, "action.approved", {"action_id": action_id, "reason": reason})
        return action

    def reject_action(self, action_id: str, actor: str, reason: str = "") -> ContainmentAction:
        action = self._action(action_id)
        action.status = ActionStatus.REJECTED
        self.audit.append(actor, "action.rejected", {"action_id": action_id, "reason": reason})
        return action

    def execute_action(self, action_id: str, actor: str) -> ContainmentAction:
        action = self._action(action_id)
        assert_executable(action)  # the gate — raises unless a human approved it
        action.status = ActionStatus.EXECUTED
        self.audit.append(actor, "action.executed", {"action_id": action_id, "kind": action.kind.value, "target": action.target})
        return action

    def _action(self, action_id: str) -> ContainmentAction:
        if action_id not in self.actions:
            raise KeyError(action_id)
        return self.actions[action_id]


_STORE: Store | None = None


def get_store() -> Store:
    global _STORE
    if _STORE is None:
        _STORE = Store()
    return _STORE


def reset_store() -> None:
    global _STORE
    _STORE = None
