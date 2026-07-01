"""Asset context — a mock CMDB so triage knows whether a host is a crown jewel or a laptop.

The same alert on a domain controller and on a guest laptop are not the same incident. Asset
criticality and internet exposure are first-class inputs to severity and to whether a
true-positive must go to a human.
"""

from __future__ import annotations

from soc.schemas import AssetContext, Severity

_CMDB: dict[str, AssetContext] = {
    "dc01": AssetContext(host="dc01", owner="platform", criticality=Severity.CRITICAL, internet_facing=False, tags=["domain-controller", "crown-jewel"]),
    "payments-api-1": AssetContext(host="payments-api-1", owner="payments", criticality=Severity.CRITICAL, internet_facing=True, tags=["pci", "prod"]),
    "vpn-gw": AssetContext(host="vpn-gw", owner="netops", criticality=Severity.HIGH, internet_facing=True, tags=["edge"]),
    "hr-fileserver": AssetContext(host="hr-fileserver", owner="hr", criticality=Severity.HIGH, internet_facing=False, tags=["pii"]),
    "build-runner-7": AssetContext(host="build-runner-7", owner="devex", criticality=Severity.MEDIUM, internet_facing=False, tags=["ci"]),
    "laptop-3391": AssetContext(host="laptop-3391", owner="sales", criticality=Severity.LOW, internet_facing=False, tags=["workstation"]),
    "laptop-1187": AssetContext(host="laptop-1187", owner="marketing", criticality=Severity.LOW, internet_facing=False, tags=["workstation"]),
    "kiosk-lobby": AssetContext(host="kiosk-lobby", owner="facilities", criticality=Severity.INFO, internet_facing=False, tags=["kiosk"]),
}


def get_asset_context(host: str | None) -> AssetContext | None:
    if not host:
        return None
    return _CMDB.get(host.lower()) or AssetContext(host=host, criticality=Severity.MEDIUM)
