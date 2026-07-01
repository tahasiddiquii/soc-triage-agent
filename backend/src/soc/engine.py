"""The investigation engine — one alert in, one typed ``Investigation`` out.

Orchestrates the pipeline every alert flows through: scan attacker-controlled text for injection,
enrich, triage, and (for confirmed incidents) propose containment. It accounts for token cost and
degrades the model before breaching the per-investigation ceiling. In ``mock`` mode a deterministic
brain drives it; with ``SOC_PROVIDER=openai`` the OpenAI Agents SDK multi-agent path does, through
the same tools and producing the same shape.
"""

from __future__ import annotations

from soc.config import Settings, get_settings
from soc.enrichment import enrich
from soc.guardrails import scan_for_injection
from soc.models import cost_usd
from soc.response import propose_containment
from soc.schemas import Alert, Investigation, Step, Trace, Verdict
from soc.tracing import Tracer
from soc.triage import TriageOutcome, triage


def _simulate_tokens(text: str) -> tuple[int, int]:
    return max(60, len(text.split()) * 3), 48


class Engine:
    def __init__(self, settings: Settings | None = None, tracer: Tracer | None = None) -> None:
        self.settings = settings or get_settings()
        self.tracer = tracer or Tracer()

    def _brain(self, alert: Alert, enr, injection: list[str]) -> TriageOutcome:
        if self.settings.provider == "openai":  # pragma: no cover - requires keys
            from soc.agents_openai import run_triage

            return run_triage(alert, enr, self.settings, injection_flags=injection)
        return triage(alert, enr, self.settings)

    def investigate(self, alert: Alert) -> Investigation:
        text = f"{alert.title} {alert.description} {alert.process or ''} {alert.domain or ''}"
        injection = scan_for_injection(text)

        enr = enrich(alert)
        outcome = self._brain(alert, enr, injection)
        actions = propose_containment(alert, enr, outcome.verdict, outcome.techniques)

        # Cost: a triage pass, plus a response-planning pass for confirmed incidents.
        tin, tout = _simulate_tokens(text)
        model = self.settings.model_triage
        cost = cost_usd(model, tin, tout)
        response_model = self.settings.model_capable if outcome.verdict == Verdict.TRUE_POSITIVE else None
        if response_model:
            add = cost_usd(response_model, tin, tout)
            if cost + add > self.settings.cost_ceiling_usd:  # degrade before breaching the ceiling
                response_model = model
                add = cost_usd(model, tin, tout)
                outcome.reasons.append("cost ceiling: response planned on the cheaper model")
            cost += add

        steps = [
            Step(agent="enrichment", summary=f"{len(enr.ioc_verdicts)} indicator(s), asset={enr.asset.host if enr.asset else 'n/a'}, {len(enr.similar_incidents)} similar incident(s)"),
            Step(agent="triage", summary=f"verdict={outcome.verdict.value}, severity={outcome.severity.value}, confidence={outcome.confidence}"),
            Step(agent="response", summary=(f"{len(actions)} containment action(s) proposed (approval required)" if actions else "no containment — routed to a human")),
        ]
        summary = self._summary(alert, outcome, actions, injection)

        investigation = Investigation(
            alert_id=alert.id,
            verdict=outcome.verdict,
            severity=outcome.severity,
            confidence=outcome.confidence,
            techniques=outcome.techniques,
            enrichment=enr,
            proposed_actions=actions,
            needs_review=outcome.needs_review or bool(injection),
            summary=summary,
            trace=Trace(
                provider=self.settings.provider, model=model, steps=steps,
                tokens_in=tin, tokens_out=tout, cost_usd=round(cost, 6), latency_ms=180.0,
            ),
        )
        self.tracer.record(investigation)
        return investigation

    def _summary(self, alert: Alert, outcome: TriageOutcome, actions, injection) -> str:
        bits = [f"{outcome.verdict.value.replace('_', ' ')} ({outcome.severity.value})"]
        if outcome.reasons:
            bits.append("; ".join(outcome.reasons[:3]))
        if injection:
            bits.append("prompt-injection in alert text was neutralised and flagged")
        if actions:
            bits.append(f"{len(actions)} containment action(s) await approval")
        return " — ".join(bits)
