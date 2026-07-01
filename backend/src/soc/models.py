"""Model price sheet — the token/cost math behind the per-investigation cost ceiling."""

from __future__ import annotations

from pydantic import BaseModel


class ModelSpec(BaseModel):
    name: str
    input_per_mtok: float
    output_per_mtok: float

    def cost(self, tokens_in: int, tokens_out: int) -> float:
        return tokens_in / 1e6 * self.input_per_mtok + tokens_out / 1e6 * self.output_per_mtok


# Order-of-magnitude realistic 2026 prices (USD per 1M tokens). Pinned IDs, never a *-latest alias.
PRICE_SHEET: dict[str, ModelSpec] = {
    "gpt-5.4-mini": ModelSpec(name="gpt-5.4-mini", input_per_mtok=0.25, output_per_mtok=2.00),
    "gpt-5.2": ModelSpec(name="gpt-5.2", input_per_mtok=1.25, output_per_mtok=10.00),
    "mock": ModelSpec(name="mock", input_per_mtok=0.25, output_per_mtok=2.00),
}


def cost_usd(model_id: str, tokens_in: int, tokens_out: int) -> float:
    spec = PRICE_SHEET.get(model_id) or PRICE_SHEET["mock"]
    return round(spec.cost(tokens_in, tokens_out), 6)
