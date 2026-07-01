"""FastAPI backend — the surface the Next.js console talks to.

Endpoints to list and triage alerts, stream an investigation step by step, and (crucially) the
approve/execute flow that enforces the human-approval gate at the API boundary. A coarse
role header (analyst / approver / admin) stands in for real RBAC/SSO.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse

from soc.config import get_settings
from soc.engine import Engine
from soc.guardrails import UnsafeActionError
from soc.schemas import Alert, ApprovalDecision
from soc.store import Store, get_store

app = FastAPI(title="soc-triage-agent", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[get_settings().web_origin, "http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

_APPROVER_ROLES = {"approver", "admin"}


def require_approver(x_role: str = Header(default="analyst")) -> str:
    if x_role not in _APPROVER_ROLES:
        raise HTTPException(status_code=403, detail=f"role '{x_role}' may not approve or execute containment")
    return x_role


def _engine() -> Engine:
    return Engine(get_settings())


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "provider": get_settings().provider}


@app.get("/alerts")
def list_alerts(store: Store = Depends(get_store)) -> list[Alert]:
    return list(store.alerts.values())


@app.post("/alerts", status_code=201)
def ingest_alert(alert: Alert, store: Store = Depends(get_store)) -> dict:
    created = store.ingest(alert)
    return {"ingested": created, "alert_id": alert.id, "deduplicated": not created}


@app.post("/investigate/{alert_id}")
def investigate(alert_id: str, store: Store = Depends(get_store)) -> dict:
    if alert_id not in store.alerts:
        raise HTTPException(status_code=404, detail="unknown alert")
    inv = _engine().investigate(store.alerts[alert_id])
    store.record_investigation(inv)
    return inv.model_dump(mode="json")


@app.get("/investigations")
def list_investigations(store: Store = Depends(get_store)) -> list[dict]:
    return [inv.model_dump(mode="json") for inv in store.investigations.values()]


@app.get("/investigations/{alert_id}")
def get_investigation(alert_id: str, store: Store = Depends(get_store)) -> dict:
    if alert_id not in store.investigations:
        raise HTTPException(status_code=404, detail="not investigated yet")
    return store.investigations[alert_id].model_dump(mode="json")


@app.get("/stream/investigate/{alert_id}")
async def stream_investigate(alert_id: str, store: Store = Depends(get_store)) -> EventSourceResponse:
    if alert_id not in store.alerts:
        raise HTTPException(status_code=404, detail="unknown alert")

    async def gen() -> AsyncGenerator[dict, None]:
        inv = _engine().investigate(store.alerts[alert_id])
        store.record_investigation(inv)
        for step in inv.trace.steps:
            await asyncio.sleep(0.15)  # let the UI render the timeline progressively
            yield {"event": "step", "data": json.dumps(step.model_dump())}
        yield {"event": "done", "data": json.dumps(inv.model_dump(mode="json"))}

    return EventSourceResponse(gen())


class ActionAck(BaseModel):
    action_id: str
    status: str
    approved_by: str | None = None


@app.post("/actions/{action_id}/approve")
def approve(action_id: str, decision: ApprovalDecision, role: str = Depends(require_approver), store: Store = Depends(get_store)) -> ActionAck:
    try:
        action = store.approve_action(action_id, decision.actor, decision.reason) if decision.approve else store.reject_action(action_id, decision.actor, decision.reason)
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown action") from None
    return ActionAck(action_id=action.id, status=action.status.value, approved_by=action.approved_by)


@app.post("/actions/{action_id}/execute")
def execute(action_id: str, role: str = Depends(require_approver), store: Store = Depends(get_store)) -> ActionAck:
    try:
        action = store.execute_action(action_id, f"{role}:api")
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown action") from None
    except UnsafeActionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return ActionAck(action_id=action.id, status=action.status.value, approved_by=action.approved_by)


@app.get("/audit")
def audit(store: Store = Depends(get_store)) -> dict:
    return {"verified": store.audit.verify(), "entries": [e.model_dump(mode="json") for e in store.audit.entries]}
