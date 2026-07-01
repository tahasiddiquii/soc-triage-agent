from __future__ import annotations

from soc.mitre import map_techniques, technique


def test_maps_known_keywords():
    ids = {t.id for t in map_techniques("powershell -enc beaconing to command and control")}
    assert "T1059" in ids and "T1071" in ids


def test_ransomware_maps_to_impact():
    techs = map_techniques("ransomware encrypting files, vssadmin delete shadow copy")
    ids = {t.id for t in techs}
    assert "T1486" in ids and "T1490" in ids


def test_no_false_map_on_benign_text():
    assert map_techniques("routine antivirus signature update completed") == []


def test_technique_lookup():
    assert technique("T1566").name == "Phishing"
    assert technique("T9999") is None
