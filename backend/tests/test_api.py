from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from soc.app import app
from soc.store import reset_store


@pytest.fixture(autouse=True)
def _fresh_store():
    reset_store()
    yield
    reset_store()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def test_health(client: TestClient):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["provider"] == "mock"


def test_alerts_seeded(client: TestClient):
    r = client.get("/alerts")
    assert r.status_code == 200 and len(r.json()) == 40


def test_investigate_returns_plan(client: TestClient):
    r = client.post("/investigate/a3")
    body = r.json()
    assert r.status_code == 200
    assert body["verdict"] == "true_positive"
    assert body["proposed_actions"]


def _first_action_id(client: TestClient) -> str:
    body = client.post("/investigate/a3").json()
    return body["proposed_actions"][0]["id"]


def test_execute_without_approval_is_blocked(client: TestClient):
    action_id = _first_action_id(client)
    r = client.post(f"/actions/{action_id}/execute", headers={"X-Role": "approver"})
    assert r.status_code == 409  # the gate refuses an unapproved action


def test_analyst_cannot_approve(client: TestClient):
    action_id = _first_action_id(client)
    r = client.post(f"/actions/{action_id}/approve", json={"action_id": action_id, "approve": True, "actor": "analyst:x"}, headers={"X-Role": "analyst"})
    assert r.status_code == 403


def test_approve_then_execute(client: TestClient):
    action_id = _first_action_id(client)
    approve = client.post(
        f"/actions/{action_id}/approve",
        json={"action_id": action_id, "approve": True, "actor": "approver:taha"},
        headers={"X-Role": "approver"},
    )
    assert approve.status_code == 200 and approve.json()["status"] == "approved"
    execute = client.post(f"/actions/{action_id}/execute", headers={"X-Role": "approver"})
    assert execute.status_code == 200 and execute.json()["status"] == "executed"


def test_audit_chain_is_verified(client: TestClient):
    client.post("/investigate/a3")
    r = client.get("/audit")
    assert r.status_code == 200 and r.json()["verified"] is True


def test_ingest_is_idempotent(client: TestClient):
    alert = {"id": "zzz", "title": "Test alert", "host": "laptop-3391"}
    first = client.post("/alerts", json=alert)
    second = client.post("/alerts", json=alert)
    assert first.json()["ingested"] is True
    assert second.json()["deduplicated"] is True
