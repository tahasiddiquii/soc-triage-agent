"""Typed domain model for SOC triage and incident response.

Everything the system produces is a typed, serialisable record: the alert that came in, the
investigation the agents ran, the MITRE techniques they mapped, the containment actions they
*proposed* (never executed without a human), and the tamper-evident audit trail behind it all.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(UTC)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Verdict(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    ESCALATE = "escalate"  # genuinely ambiguous — a human must decide


class IocType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    SHA256 = "sha256"
    EMAIL = "email"


class Ioc(BaseModel):
    value: str
    type: IocType


class Alert(BaseModel):
    """A raw detection from a SIEM/EDR, before any human or agent has looked at it."""

    id: str
    source: str = "siem"  # e.g. "edr", "siem", "email-gw"
    title: str
    description: str = ""
    severity_reported: Severity = Severity.MEDIUM  # the tool's own guess, often wrong
    user: str | None = None
    host: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    process: str | None = None
    sha256: str | None = None
    domain: str | None = None
    ts: datetime = Field(default_factory=_now)
    raw: dict = Field(default_factory=dict)

    def fingerprint(self) -> str:
        """Stable identity for idempotent ingestion + dedup of near-identical alerts."""
        import hashlib

        parts = [self.source, self.title, self.user or "", self.host or "", self.sha256 or "", self.domain or ""]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]

    def iocs(self) -> list[Ioc]:
        out: list[Ioc] = []
        if self.src_ip:
            out.append(Ioc(value=self.src_ip, type=IocType.IP))
        if self.dst_ip:
            out.append(Ioc(value=self.dst_ip, type=IocType.IP))
        if self.sha256:
            out.append(Ioc(value=self.sha256, type=IocType.SHA256))
        if self.domain:
            out.append(Ioc(value=self.domain, type=IocType.DOMAIN))
        return out


class MitreTechnique(BaseModel):
    id: str  # e.g. "T1566"
    name: str  # e.g. "Phishing"
    tactic: str  # e.g. "Initial Access"


class IocVerdict(BaseModel):
    ioc: Ioc
    malicious: bool
    score: int = Field(ge=0, le=100)  # reputation, 100 = certainly bad
    source: str = "intel"
    note: str = ""


class AssetContext(BaseModel):
    host: str
    owner: str | None = None
    criticality: Severity = Severity.MEDIUM  # crown-jewel hosts raise the stakes
    internet_facing: bool = False
    tags: list[str] = Field(default_factory=list)


class Enrichment(BaseModel):
    ioc_verdicts: list[IocVerdict] = Field(default_factory=list)
    asset: AssetContext | None = None
    similar_incidents: list[str] = Field(default_factory=list)  # ids of past incidents (RAG)

    @property
    def worst_ioc_score(self) -> int:
        return max((v.score for v in self.ioc_verdicts), default=0)

    @property
    def any_malicious(self) -> bool:
        return any(v.malicious for v in self.ioc_verdicts)


class ContainmentKind(str, Enum):
    ISOLATE_HOST = "isolate_host"
    DISABLE_USER = "disable_user"
    BLOCK_IOC = "block_ioc"
    KILL_PROCESS = "kill_process"


class ActionStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"


class ContainmentAction(BaseModel):
    """A containment step the agent *proposes*. It is inert until a human approves it."""

    id: str
    kind: ContainmentKind
    target: str
    rationale: str
    reversible: bool = True
    status: ActionStatus = ActionStatus.PROPOSED
    approved_by: str | None = None


class Step(BaseModel):
    agent: str  # "triage" | "enrichment" | "response"
    summary: str


class Trace(BaseModel):
    provider: str = "mock"
    model: str = "mock"
    steps: list[Step] = Field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0


class Investigation(BaseModel):
    """The full result of triaging one alert."""

    alert_id: str
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    techniques: list[MitreTechnique] = Field(default_factory=list)
    enrichment: Enrichment = Field(default_factory=Enrichment)
    proposed_actions: list[ContainmentAction] = Field(default_factory=list)
    needs_review: bool = False
    summary: str = ""
    trace: Trace = Field(default_factory=Trace)
    created_at: datetime = Field(default_factory=_now)


class ApprovalDecision(BaseModel):
    action_id: str
    approve: bool
    actor: str
    reason: str = ""


class AuditEntry(BaseModel):
    seq: int
    ts: datetime
    actor: str
    action: str
    detail: dict = Field(default_factory=dict)
    prev_hash: str
    hash: str
