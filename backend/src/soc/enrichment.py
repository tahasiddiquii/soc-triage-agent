"""Enrichment — turn a bare alert into a context-rich one.

Looks up every indicator's reputation, attaches asset context for the affected host, and pulls
similar past incidents. This is the "enrichment agent's" work, factored into deterministic code
so it is testable and reproducible whether a model or the mock brain drives it.
"""

from __future__ import annotations

from soc.assets import get_asset_context
from soc.intel import lookup_ioc
from soc.rag import similar_incidents
from soc.schemas import Alert, Enrichment


def enrich(alert: Alert) -> Enrichment:
    verdicts = [lookup_ioc(ioc) for ioc in alert.iocs()]
    asset = get_asset_context(alert.host)
    similar = similar_incidents(f"{alert.title} {alert.description}")
    return Enrichment(ioc_verdicts=verdicts, asset=asset, similar_incidents=similar)
