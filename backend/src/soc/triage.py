"""Triage — decide what an alert *is*, and how sure we are.

Combines the deterministic signals (indicator reputation, ATT&CK techniques, asset criticality,
internet exposure, benign markers) into a verdict, a severity, and a calibrated confidence. Low
confidence or a true-positive on a crown-jewel asset routes to a human rather than auto-closing.
This is the "brain" the mock provider uses; the real Agents SDK path reaches the same shape.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from soc.config import Settings
from soc.mitre import map_techniques
from soc.schemas import Alert, Enrichment, MitreTechnique, Severity, Verdict

_HIGH_IMPACT_TACTICS = {"Impact", "Command and Control", "Exfiltration", "Credential Access", "Lateral Movement"}
_MODERATE_TACTICS = {"Initial Access", "Defense Evasion", "Persistence", "Execution"}
_BENIGN_MARKERS = (
    "authorized test", "authorised test", "pentest", "red team exercise", "red-team exercise",
    "approved change", "expected maintenance", "known scanner", "simulation exercise", "sanctioned scan",
)
_IMPACT_TECHNIQUES = {"T1486", "T1490"}
# Techniques serious enough to confirm on their own, whatever the asset or indicators.
_SERIOUS_TECHNIQUES = {"T1003", "T1486", "T1490"}

_TP_THRESHOLD = 55
_ESCALATE_FLOOR = 30


@dataclass
class TriageOutcome:
    verdict: Verdict
    severity: Severity
    confidence: float
    techniques: list[MitreTechnique]
    needs_review: bool
    reasons: list[str] = field(default_factory=list)


def _severity(score: int, mal: bool, techniques: list[MitreTechnique], enr: Enrichment) -> Severity:
    impact = any(t.id in _IMPACT_TECHNIQUES for t in techniques)
    high_impact = any(t.tactic in _HIGH_IMPACT_TACTICS for t in techniques)
    crit = enr.asset.criticality if enr.asset else Severity.MEDIUM
    if impact and crit.rank >= Severity.HIGH.rank:
        return Severity.CRITICAL
    if (mal or high_impact) and crit == Severity.CRITICAL:
        return Severity.CRITICAL
    if mal or high_impact or crit.rank >= Severity.HIGH.rank:
        return Severity.HIGH
    if techniques or score >= _ESCALATE_FLOOR:
        return Severity.MEDIUM
    return Severity.LOW


def triage(alert: Alert, enr: Enrichment, settings: Settings) -> TriageOutcome:
    text = f"{alert.title} {alert.description}".lower()
    techniques = map_techniques(text)
    reasons: list[str] = []

    # A clearly-labelled authorised activity is a false positive regardless of scary keywords.
    if any(marker in text for marker in _BENIGN_MARKERS):
        return TriageOutcome(Verdict.FALSE_POSITIVE, Severity.INFO, 0.85, techniques, False, ["benign marker present"])

    mal_iocs = [v for v in enr.ioc_verdicts if v.malicious]
    high_impact = [t for t in techniques if t.tactic in _HIGH_IMPACT_TACTICS]
    moderate = [t for t in techniques if t.tactic in _MODERATE_TACTICS]

    score = 0
    if mal_iocs:
        score += 45 + (enr.worst_ioc_score - 70) // 3
        reasons.append(f"{len(mal_iocs)} malicious indicator(s)")
    score += 25 * min(2, len(high_impact))
    if high_impact:
        reasons.append(f"high-impact technique(s): {', '.join(t.id for t in high_impact)}")
    if any(t.id in _SERIOUS_TECHNIQUES for t in techniques):
        score += 35  # credential dumping / ransomware is serious on any host
        reasons.append("intrinsically-serious technique")
    if moderate and not high_impact:
        score += 12
    if enr.asset:
        score += {Severity.INFO: 0, Severity.LOW: 0, Severity.MEDIUM: 5, Severity.HIGH: 12, Severity.CRITICAL: 18}[enr.asset.criticality]
        important = enr.asset.criticality.rank >= Severity.HIGH.rank
        if important and high_impact:
            score += 15  # a high-impact technique on an important asset is decisive
        elif important and moderate:
            score += 12  # a notable technique on an important asset is worth a human look
        if important:
            reasons.append(f"{enr.asset.criticality.value} asset")
        if enr.asset.internet_facing:
            score += 5

    signals = sum([bool(mal_iocs), bool(high_impact), bool(enr.asset and enr.asset.criticality.rank >= Severity.HIGH.rank)])
    if score >= _TP_THRESHOLD:
        verdict = Verdict.TRUE_POSITIVE
        confidence = min(0.96, 0.6 + 0.12 * signals)
    elif score >= _ESCALATE_FLOOR:
        verdict = Verdict.ESCALATE
        confidence = 0.45
        reasons.append("ambiguous — insufficient signal to auto-close")
    else:
        verdict = Verdict.FALSE_POSITIVE
        confidence = min(0.9, 0.65 + 0.05 * (30 - score) / 30)

    severity = _severity(score, bool(mal_iocs), techniques, enr) if verdict != Verdict.FALSE_POSITIVE else Severity.INFO

    escalate_rank = Severity(settings.escalate_criticality).rank
    needs_review = (
        verdict == Verdict.ESCALATE
        or confidence < settings.review_confidence
        or (verdict == Verdict.TRUE_POSITIVE and enr.asset is not None and enr.asset.criticality.rank >= escalate_rank)
    )
    if needs_review and verdict == Verdict.TRUE_POSITIVE:
        reasons.append("true-positive on protected asset -> human review")
    return TriageOutcome(verdict, severity, round(confidence, 3), techniques, needs_review, reasons)
