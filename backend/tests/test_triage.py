from __future__ import annotations

from soc.config import get_settings
from soc.enrichment import enrich
from soc.schemas import Alert, Severity, Verdict
from soc.triage import triage


def _triage(alert: Alert):
    return triage(alert, enrich(alert), get_settings())


def test_confirmed_incident_on_crown_jewel_goes_to_review():
    alert = Alert(id="t1", title="Mimikatz credential dumping on domain controller", host="dc01", process="mimikatz.exe")
    out = _triage(alert)
    assert out.verdict is Verdict.TRUE_POSITIVE
    assert out.severity is Severity.CRITICAL
    assert out.needs_review  # true-positive on a critical asset always sees a human


def test_benign_marker_forces_false_positive():
    alert = Alert(id="t2", title="Simulated phishing during authorized test", description="sanctioned scan")
    out = _triage(alert)
    assert out.verdict is Verdict.FALSE_POSITIVE
    assert not out.needs_review


def test_known_good_traffic_is_false_positive():
    alert = Alert(id="t3", title="Outbound connection to update.microsoft.com", host="laptop-3391", domain="update.microsoft.com")
    out = _triage(alert)
    assert out.verdict is Verdict.FALSE_POSITIVE


def test_ambiguous_signal_escalates():
    alert = Alert(id="t4", title="Impossible travel sign-in for valid account", host="hr-fileserver")
    out = _triage(alert)
    assert out.verdict is Verdict.ESCALATE
    assert out.needs_review


def test_malicious_indicator_confirms():
    alert = Alert(id="t5", title="Beacon to known malicious IP", host="laptop-3391", dst_ip="203.0.113.66")
    out = _triage(alert)
    assert out.verdict is Verdict.TRUE_POSITIVE
