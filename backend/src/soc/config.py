"""Configuration — provider selection, model tiers, cost ceilings, and safety policy.

The default provider is ``mock``: a deterministic offline brain so the whole system runs, tests,
and gates CI with no API keys. Set ``SOC_PROVIDER=openai`` to run the real OpenAI Agents SDK
multi-agent pipeline. The one policy that is *not* configurable is auto-containment — it is always
off; a human approves every containment action.
"""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SOC_", env_file=".env", extra="ignore")

    # "mock" (offline deterministic, default) | "openai" (real Agents SDK).
    provider: str = "mock"

    # Pinned model IDs per tier (never an unpinned *-latest alias).
    model_triage: str = "gpt-5.4-mini"  # cheap classifier for triage/enrichment
    model_capable: str = "gpt-5.2"  # nuanced response planning

    # Cost ceiling per investigation (USD). The engine stops escalating models past this.
    cost_ceiling_usd: float = 0.50

    # Below this confidence, the investigation is flagged for human review.
    review_confidence: float = 0.60

    # A true-positive on a host at or above this criticality always goes to human review.
    escalate_criticality: str = "high"

    # Persistence. Offline/CI uses SQLite; production points this at Postgres.
    database_url: str = "sqlite+aiosqlite:///./soc.db"

    # CORS origin for the Next.js frontend.
    web_origin: str = "http://localhost:3000"


_CACHE: dict[str, Settings] = {}


def get_settings(name: str = "default") -> Settings:
    if name not in _CACHE:
        _CACHE[name] = Settings()
    return _CACHE[name]


def reset_settings(name: str = "default") -> None:
    _CACHE.pop(name, None)
