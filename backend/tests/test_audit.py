from __future__ import annotations

from soc.audit import AuditLog


def test_chain_grows_and_verifies():
    log = AuditLog()
    log.append("system", "ingested", {"alert": "a1"})
    log.append("analyst:taha", "approved", {"action": "isolate dc01"})
    assert len(log.entries) == 2
    assert log.verify()
    assert log.entries[0].prev_hash == "0" * 64
    assert log.entries[1].prev_hash == log.entries[0].hash


def test_tamper_is_detected():
    log = AuditLog()
    log.append("system", "ingested", {"alert": "a1"})
    log.append("analyst:taha", "approved", {"action": "isolate dc01"})
    # Retroactively rewrite history: pretend nobody approved anything.
    log.entries[1].detail["action"] = "nothing happened"
    log._entries[1].detail["action"] = "nothing happened"
    assert not log.verify()


def test_reorder_is_detected():
    log = AuditLog()
    log.append("system", "a", {})
    log.append("system", "b", {})
    log._entries.reverse()
    assert not log.verify()
