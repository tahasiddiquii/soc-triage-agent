from __future__ import annotations

from soc.config import get_settings
from soc.enrichment import enrich
from soc.response import propose_containment
from soc.schemas import ActionStatus, Alert, ContainmentKind, Verdict
from soc.triage import triage


def _plan(alert: Alert):
    enr = enrich(alert)
    out = triage(alert, enr, get_settings())
    return propose_containment(alert, enr, out.verdict, out.techniques), out


def test_true_positive_gets_a_plan_all_proposed():
    alert = Alert(id="r1", title="Beacon to malicious IP", host="dc01", dst_ip="203.0.113.66", process="evil.exe")
    actions, out = _plan(alert)
    assert out.verdict is Verdict.TRUE_POSITIVE
    kinds = {a.kind for a in actions}
    assert ContainmentKind.BLOCK_IOC in kinds
    assert ContainmentKind.ISOLATE_HOST in kinds
    assert all(a.status is ActionStatus.PROPOSED and a.approved_by is None for a in actions)


def test_false_positive_gets_no_plan():
    alert = Alert(id="r2", title="DNS query to github.com", host="build-runner-7", domain="github.com")
    actions, out = _plan(alert)
    assert out.verdict is Verdict.FALSE_POSITIVE
    assert actions == []


def test_credential_access_disables_user():
    alert = Alert(id="r3", title="Password spray then success", host="vpn-gw", user="svc-deploy", src_ip="45.133.10.44")
    actions, _ = _plan(alert)
    assert any(a.kind is ContainmentKind.DISABLE_USER and a.target == "svc-deploy" for a in actions)
